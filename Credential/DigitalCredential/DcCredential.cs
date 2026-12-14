using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

/// <summary>What <see cref="DcCredential.PresentAsync"/> sends to a verifier.</summary>
public sealed record PresentRequest
{
    /// <summary>
    /// Claims path pointers (OpenID4VP 1.0 §7.1.1) of the claims to disclose: a string selects an object key, a
    /// non-negative int an array index, null every element of an array. Empty sends no disclosure.
    /// </summary>
    public IReadOnlyList<IReadOnlyList<object?>>? Reveal { get; init; }
    /// <summary>Asks for a Key Binding JWT; null sends none.</summary>
    public KeyBindingRequest? KeyBinding { get; init; }
}

/// <summary>Content of a Key Binding JWT. The signer must hold the private key of the credential's cnf.jwk.</summary>
public sealed record KeyBindingRequest
{
    public IJwsSigner Signer { get; init; } = null!;
    public string Audience { get; init; } = "";
    public string Nonce { get; init; } = "";
    public DateTimeOffset IssuedAt { get; init; }
    /// <summary>Other claims; must not hold iat, aud, nonce or sd_hash.</summary>
    public IDictionary<string, object?>? Claims { get; init; }
}

/// <summary>
/// One SD-JWT VC (dc+sd-jwt) in compact form, an SD-JWT or an SD-JWT+KB. Immutable; made by <see cref="Parse"/>,
/// <see cref="IssueAsync"/> or <see cref="PresentAsync"/>.
/// </summary>
public sealed partial class DcCredential
{
    private const string TypDcSdJwt = "dc+sd-jwt";

    // draft-ietf-oauth-sd-jwt-vc-19 §2.2.2.3: never in a disclosure, sub-claims included. Ordinal order.
    private static readonly string[] NeverDisclosable = ["aka_vcts", "cnf", "exp", "iss", "nbf", "status", "vct", "vct#integrity"];

    private DcCredential(string compact) => Compact = compact;

    public string Compact { get; }

    /// <summary>The string the credential was made from, exactly.</summary>
    public string Serialize() => Compact;

    /// <summary>
    /// Lowercase hex SHA-256 of the Issuer-signed JWT (the part before the first "~"): one value for every
    /// presentation of a credential. Checks nothing.
    /// </summary>
    public string Hash() =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Compact.Split('~', 2)[0]))).ToLowerInvariant();

    /// <summary>Checks only the SD-JWT structure: no header, payload or signature.</summary>
    public static DcCredential Parse(string compact)
    {
        try
        {
            SelectiveDisclosure.Split(compact);
        }
        catch (JoseException e)
        {
            throw new DigitalCredentialException(DigitalCredentialCode.Malformed, e.Message, e);
        }
        return new DcCredential(compact);
    }

    private static string CompactSdJwt(string issuerJwt, IEnumerable<string> disclosures) =>
        issuerJwt + "~" + string.Concat(disclosures.Select(d => d + "~"));

    /// <summary>
    /// The Issuer-signed JWT with the disclosures <see cref="PresentRequest.Reveal"/> selects and, when asked, a Key
    /// Binding JWT. The issuer signature is not checked here.
    /// </summary>
    public async Task<DcCredential> PresentAsync(PresentRequest request, CancellationToken cancellationToken = default)
    {
        if (request == null) throw Errors.Invalid("dc: nil PresentRequest");
        var (issuerJwt, encoded, kbJwt) = SelectiveDisclosure.Split(Compact);
        if (kbJwt != "") throw Errors.Malformed("dc: Present takes an SD-JWT, not an SD-JWT+KB");
        var payload = JoseJson.DecodeObject(Jws.UnverifiedPayload(issuerJwt));
        var recreated = SelectiveDisclosure.Recreate(payload, encoded);

        var send = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (path, i) in (request.Reveal ?? []).Select((p, i) => (p, i)))
        {
            foreach (var claim in SelectClaims(recreated.Claims, path, i))
            {
                var disclosures = recreated.Disclosures(claim)
                    ?? throw Errors.Invalid($"dc: Reveal[{i}] selects what is not a claim of the credential");
                foreach (var d in disclosures) send.Add(d.Encoded);
            }
        }
        // Each once, in the order of the credential.
        var sdJwt = CompactSdJwt(issuerJwt, encoded.Where(send.Contains));
        var kb = request.KeyBinding;
        if (kb == null) return new DcCredential(sdJwt);

        var holder = HolderKey(payload, recreated)
            ?? throw Errors.Invalid("dc: KeyBinding given, but the credential has no cnf claim; present it with KeyBinding null");
        var binding = await Jose.KeyBinding.CreateAsync(kb.Signer, holder, new KbClaims
        {
            Audience = kb.Audience,
            Nonce = kb.Nonce,
            IssuedAt = kb.IssuedAt,
            SdHash = Jose.KeyBinding.SdHash(sdJwt),
            Extra = kb.Claims,
        }, cancellationToken).ConfigureAwait(false);
        return new DcCredential(sdJwt + binding);
    }

    // The concrete path of every claim the pointer selects.
    private static List<List<object?>> SelectClaims(Dictionary<string, object?> claims, IReadOnlyList<object?>? pointer, int at)
    {
        JoseException Bad(string why) => Errors.Invalid($"dc: Reveal[{at}] {why}");
        if (pointer is not { Count: > 0 }) throw Bad("is empty; a claims path pointer has at least one component");
        var selected = new List<(object? Value, List<object?> Path)> { (claims, []) };
        for (var i = 0; i < pointer.Count; i++)
        {
            var next = new List<(object?, List<object?>)>();
            switch (pointer[i])
            {
                case string key:
                    foreach (var (value, path) in selected)
                    {
                        if (value is not Dictionary<string, object?> obj) throw Bad($"component {i} is a key, and the value is not an object");
                        if (obj.TryGetValue(key, out var child)) next.Add((child, [.. path, key]));
                    }
                    break;
                case null:
                    foreach (var (value, path) in selected)
                    {
                        if (value is not List<object?> list) throw Bad($"component {i} is null, and the value is not an array");
                        for (var j = 0; j < list.Count; j++) next.Add((list[j], [.. path, j]));
                    }
                    break;
                case int index and >= 0:
                    foreach (var (value, path) in selected)
                    {
                        if (value is not List<object?> list) throw Bad($"component {i} is an index, and the value is not an array");
                        if (index < list.Count) next.Add((list[index], [.. path, index]));
                    }
                    break;
                default:
                    throw Bad($"component {i} is not a string, a non-negative int or null");
            }
            selected = next;
        }
        return selected.Count == 0 ? throw Bad("selects no claim of the credential") : selected.Select(s => s.Path).ToList();
    }

    /// <summary>
    /// The holder key of cnf.jwk; null when there is no cnf. Malformed when anything of cnf was disclosed.
    /// </summary>
    private static ECPublicKeyParameters? HolderKey(Dictionary<string, object?> payload, Recreated recreated)
    {
        if (recreated.Disclosed(["cnf"]))
            throw Errors.Malformed("dc: the credential's cnf, or a claim inside it, is in a disclosure, which is not allowed; the Issuer must reissue it with all of cnf in the Issuer-signed JWT");
        return payload.TryGetValue("cnf", out var cnf) ? CnfKey(cnf) : null;
    }

    // RFC 7800 §3. Malformed errors also match BadJwk; KeyBindingUnsupported matches neither.
    private static ECPublicKeyParameters CnfKey(object? cnf)
    {
        var obj = cnf as Dictionary<string, object?>;
        if (obj != null)
        {
            if (new[] { "jwk", "jwe", "jku" }.Count(obj.ContainsKey) > 1)
                throw Errors.Malformed("dc: cnf has more than one of jwk, jwe and jku, and only one is allowed");
            if (!obj.ContainsKey("jwk"))
                throw new KeyBindingUnsupportedException("its cnf has no jwk member, and this SDK binds only to cnf.jwk holding an EC P-256 or secp256k1 key");
        }
        if (obj?["jwk"] is not Dictionary<string, object?> jwk) throw BadCnf("cnf or cnf.jwk is not a JSON object");
        if (jwk.TryGetValue("kty", out var kty) && kty is "oct") throw BadCnf("cnf.jwk is a symmetric key in a JWT that is not encrypted");
        try
        {
            return Jwk.ToPublicKey(jwk);
        }
        catch (JoseException e) when (e.Code == JoseError.UnsupportedKey)
        {
            throw new KeyBindingUnsupportedException("its cnf.jwk holds a key this SDK does not bind (" + e.Message + ")", e);
        }
        catch (JoseException e)
        {
            throw Errors.Malformed("dc: cnf.jwk is not a usable key: " + e.Message, e);
        }

        static JoseException BadCnf(string why) => Errors.Malformed("dc: " + why, new JoseException(JoseError.BadJwk, why));
    }
}
