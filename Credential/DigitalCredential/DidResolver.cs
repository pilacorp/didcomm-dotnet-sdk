using System.Numerics;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

/// <summary>
/// What a DID document says about a verification method, as given to <see cref="DidResolverOptions.AcceptKey"/>.
/// <paramref name="Revoked"/> and <paramref name="Expires"/> are the times the document gives, null when it gives none.
/// </summary>
/// <param name="Id">The absolute URL of the verification method, the kid of its key.</param>
/// <param name="RevocationReason">The revocationReason, such as "superseded" or "keyCompromise" (RFC 5280 §5.3.1); "" when none or not a string.</param>
/// <param name="At">The time the method is judged by.</param>
public sealed record DidKeyInfo(string Id, DateTimeOffset? Revoked, DateTimeOffset? Expires, string RevocationReason, DateTimeOffset At);

/// <summary>Configures <see cref="DidResolver"/>. Exactly one of <see cref="Url"/> and <see cref="Resolve"/> is set.</summary>
public sealed record DidResolverOptions
{
    /// <summary>
    /// The DID resolver HTTP(S) endpoint of DID Resolution §9.1, such as https://resolver.example/1.0/identifiers: the DID
    /// is appended. https with a host, and no userinfo, query or fragment.
    /// </summary>
    public string? Url { get; init; }

    /// <summary>
    /// DID resolution over a transport of the caller's. Returns the JSON of the DID Resolution Result of the DID, or of
    /// its DID document alone. The DID is a conformant one taken from a token whose signature is not verified yet. Throw
    /// <see cref="IssuerNotSupportedException"/> for a DID it does not cover, <see cref="NoUsableKeyException"/> for one
    /// that does not exist or is deactivated, and any other exception, the cause as inner, when the document could not
    /// be found out. Trusted code; it may be called from several threads.
    /// </summary>
    public Func<string, CancellationToken, Task<byte[]>>? Resolve { get; init; }

    /// <summary>
    /// With <see cref="Url"/> only. Null means the safe client, which refuses addresses that are not globally reachable;
    /// a resolver inside the deployment's own network needs a client of the deployment (one that follows no redirect and
    /// does not decompress by itself).
    /// </summary>
    public HttpClient? HttpClient { get; init; }

    /// <summary>
    /// Decides which keys of the document verify tokens; null means <see cref="DidResolver.DefaultAcceptKey"/>. Called
    /// once for each method of assertionMethod that belongs to the document and holds a key this SDK reads; a method
    /// whose revoked or expires time cannot be read is dropped without a call. Trusted code.
    /// </summary>
    public Func<DidKeyInfo, bool>? AcceptKey { get; init; }
}

/// <summary>
/// The keys of an issuer whose iss is a DID, by W3C DID Resolution (Go digitalcredential/didresolver). A DID document
/// is read by its id equal to the DID, not deactivated, and only the verification methods its assertionMethod lists, each
/// belonging to this document (W3C Controlled Identifiers §3.3) and accepted by <see cref="DefaultAcceptKey"/> or
/// <see cref="DidResolverOptions.AcceptKey"/>. An https issuer is read by <see cref="IssuerMetadataResolver"/>;
/// <see cref="IssuerKeys.Chain"/> joins the two. Every call makes one resolution: nothing is cached, so a revocation is
/// seen on the next call.
/// </summary>
public sealed class DidResolver : IIssuerKeyResolver
{
    // Sent as Accept and judging the response: the form asked for to get the metadata first, then the JSON forms of a
    // document alone.
    private static readonly string[] MediaTypes =
        ["application/did-resolution", "application/did", "application/did+json", "application/did+ld+json", "application/ld+json", "application/json"];

    // §9.1 sets no limit, so each is SDK policy; redirects stay on the origin of the configured endpoint.
    private static readonly FetchLimits Limits = new(1 << 20) { Follow = OriginList.SameOrigin };

    private const string DidNamespace = "https://www.w3.org/ns/did#";

    // The table of DID Resolution §9.1: the HTTP status of each error type of §8.
    private static readonly Dictionary<string, int> StatusOf = new()
    {
        ["INVALID_DID"] = 400, ["INVALID_DID_URL"] = 400, ["INVALID_OPTIONS"] = 400, ["NOT_FOUND"] = 404,
        ["REPRESENTATION_NOT_SUPPORTED"] = 406, ["INVALID_DID_DOCUMENT"] = 500, ["METHOD_NOT_SUPPORTED"] = 501,
        ["FEATURE_NOT_SUPPORTED"] = 501, ["INTERNAL_ERROR"] = 500,
    };

    private readonly Func<string, CancellationToken, Task<byte[]>> _resolve;
    private readonly Func<DidKeyInfo, bool> _accept;

    internal Func<DateTimeOffset> Now { get; set; } = () => DateTimeOffset.UtcNow;

    public DidResolver(DidResolverOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrEmpty(options.Url) == (options.Resolve == null))
            throw Errors.Invalid("didresolver: set exactly one of Url and Resolve");
        if (!string.IsNullOrEmpty(options.Url))
        {
            var url = options.Url;
            // DID Resolution §9.1: every HTTPS binding MUST use TLS.
            if (!Uris.Valid(url) || Url.Parse(url) is not { IsHttps: true } || url.IndexOfAny(['?', '#']) >= 0)
                throw Errors.Invalid("didresolver: Url must be https, without userinfo, query or fragment");
            var (endpoint, client) = (url.TrimEnd('/'), options.HttpClient ?? SafeHttp.DefaultClient);
            _resolve = (did, cancellationToken) => ResolveOverHttpAsync(client, endpoint, did, cancellationToken);
        }
        else
        {
            _resolve = options.Resolve!;
        }
        _accept = options.AcceptKey ?? DefaultAcceptKey;
    }

    /// <summary>
    /// The rule of W3C CID §2.2 with one exception. A key verifies until its revoked or expires time, and not at or after
    /// it, but a key revoked for a stated reason other than keyCompromise verifies until it expires: its issuer retired
    /// it and did not lose it, and refusing it would end every credential it signed. The exception goes beyond CID: the
    /// resolver does not see when a token was signed and compares no iat, so such a key also verifies tokens signed after
    /// it was revoked. A key revoked as keyCompromise, or with no reason, fails for every token. The reason is compared as
    /// written. To apply CID with no exception, clear <see cref="DidKeyInfo.RevocationReason"/> and call this.
    /// </summary>
    public static bool DefaultAcceptKey(DidKeyInfo key)
    {
        if (key.Expires is { } expires && key.At >= expires) return false;
        if (key.Revoked is not { } revoked || key.At < revoked) return true;
        return key.RevocationReason != "" && key.RevocationReason != "keyCompromise";
    }

    /// <summary>
    /// The keys the DID document of iss lists under assertionMethod, each with the absolute URL of its verification method
    /// as kid, possibly none. A method is skipped when it does not belong to this document, is not accepted, or holds no
    /// single key this SDK reads (publicKeyMultibase with a P-256 Multikey, publicKeyJwk with a P-256 or secp256k1 public
    /// JWK, or publicKeyHex, read only when the type is EcdsaSecp256k1VerificationKey2019). Throws
    /// <see cref="IssuerNotSupportedException"/> before any request when iss is not a DID, or when the DID resolver refuses
    /// the DID or its method (status 400 or 501, or the error types of §9.1 that give one of those);
    /// <see cref="NoUsableKeyException"/> when the DID does not exist or is deactivated (404, 410), or its document is not
    /// valid; anything else when the document could not be found out, such as a <see cref="FetchException"/> or an
    /// INTERNAL_ERROR in the result. Texts quote no iss and nothing of the document.
    /// </summary>
    public async Task<IReadOnlyList<IssuerPublicKey>> GetKeysAsync(string iss, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(iss)) throw new IssuerNotSupportedException("didresolver: credential has no iss");
        if (!iss.StartsWith("did:", StringComparison.Ordinal))
            throw new IssuerNotSupportedException("didresolver: iss is not a DID; use IssuerMetadataResolver for an https iss");
        if (!ConformantDid(iss)) throw new IssuerNotSupportedException("didresolver: iss is not a valid DID");
        var body = await _resolve(iss, cancellationToken).ConfigureAwait(false);
        return AssertionKeys(ParseResolution(body, iss), iss, Now(), _accept);
    }

    // The did rule of DID Core §3.1. It leaves no "/", "?" or "#", so a DID stays one path segment of a request URL.
    private static bool ConformantDid(string s)
    {
        var rest = s["did:".Length..];
        var colon = rest.IndexOf(':');
        if (colon < 0) return false;
        var (method, id) = (rest[..colon], rest[(colon + 1)..]);
        if (method == "" || id == "" || id[^1] == ':' || !method.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9')) return false;
        for (var i = 0; i < id.Length; i++)
        {
            var c = id[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or ':') continue;
            if (c == '%' && i + 2 < id.Length && char.IsAsciiHexDigit(id[i + 1]) && char.IsAsciiHexDigit(id[i + 2])) i += 2;
            else return false;
        }
        return true;
    }

    // The HTTP(S) binding of DID Resolution §9.1. The "%" of a DID is escaped so the resolver decodes back the exact DID.
    private static async Task<byte[]> ResolveOverHttpAsync(HttpClient client, string endpoint, string did, CancellationToken cancellationToken)
    {
        try
        {
            return (await SafeHttp.GetAsync(client, endpoint + "/" + did.Replace("%", "%25"), MediaTypes, Limits, cancellationToken).ConfigureAwait(false)).Body;
        }
        catch (FetchException e) when (e.Kind == FetchError.Status && Answer(e.StatusCode!.Value, $"status {e.StatusCode}") is { } answer)
        {
            throw answer;
        }
        catch (FetchException e)
        {
            throw e.Wrap("didresolver: resolver request failed: ");
        }
    }

    // The outcome a status of §9.1 gives: 400 and 501 refuse the DID, 404 and 410 say it has no key. Any other status is
    // not an answer, so an outage never reads as a missing key.
    private static Exception? Answer(int status, string said) => status switch
    {
        400 or 501 => new IssuerNotSupportedException($"didresolver: resolver refused this DID ({said})"),
        404 => Fault("DID not found"),
        410 => Fault("DID is deactivated"),
        _ => null,
    };

    private static NoUsableKeyException Fault(string text) => new("didresolver: " + text);

    // The error of a result whose didResolutionMetadata holds error, an object whose type is a URL (§8). The text names a
    // type of §8, or none, never text of the resolver.
    private static Exception ResolutionError(object? error)
    {
        var type = (error as Dictionary<string, object?>)?.GetValueOrDefault("type") as string ?? "";
        if (!type.StartsWith(DidNamespace, StringComparison.Ordinal) || !StatusOf.TryGetValue(type[DidNamespace.Length..], out var status))
            return new InvalidOperationException("didresolver: resolver returned an unknown error");
        var name = type[DidNamespace.Length..];
        return Answer(status, name) ?? new InvalidOperationException("didresolver: resolver returned " + name);
    }

    // The DID document of did held in body, a resolution result or a document alone (§9.1), told by its didDocument
    // member, not by Content-Type, so a transport of any kind is read the same way. didDocumentMetadata is read at the top
    // level of both forms: a result has it there (§7), and some resolvers embed it in the document.
    private static Dictionary<string, object?> ParseResolution(byte[] body, string did)
    {
        Dictionary<string, object?> top;
        try
        {
            top = JoseJson.DecodeObject(body ?? []);
        }
        catch (JoseException)
        {
            // No cause: the decoder's text can quote bytes of the body.
            throw Fault("invalid resolver response: not a valid JSON object");
        }
        // deactivated first (§4.3): §9.1 has its 410 override any other status.
        if (top.GetValueOrDefault("didDocumentMetadata") is Dictionary<string, object?> { } meta && meta.GetValueOrDefault("deactivated") is true)
            throw Answer(410, "")!;
        if (top.GetValueOrDefault("didResolutionMetadata") is Dictionary<string, object?> resolution && resolution.GetValueOrDefault("error") != null)
            throw ResolutionError(resolution["error"]);
        var doc = top;
        if (top.TryGetValue("didDocument", out var value))
            doc = value as Dictionary<string, object?> ?? throw Fault("invalid resolver response: no DID document");
        if (doc.GetValueOrDefault("id") as string != did) throw Fault("invalid DID document: id does not match the DID");
        return doc;
    }

    // assertionMethod in its order. As RFC 7517 §5 does for a JWK, a method this SDK cannot use is skipped so the others
    // still verify, and a document whose structure is wrong is not used at all.
    private static List<IssuerPublicKey> AssertionKeys(Dictionary<string, object?> doc, string did, DateTimeOffset now, Func<DidKeyInfo, bool> accept)
    {
        var methods = MethodsById(doc, did);
        var keys = new List<IssuerPublicKey>();
        if (!doc.TryGetValue("assertionMethod", out var value)) return keys;
        if (value is not List<object?> refs) throw Fault("invalid DID document: assertionMethod is not an array");
        var seen = new Dictionary<string, Dictionary<string, object?>>();
        foreach (var reference in refs)
        {
            string id;
            Dictionary<string, object?>? vm;
            switch (reference)
            {
                case string text:
                    id = AbsoluteId(text, did);
                    vm = methods.GetValueOrDefault(id);
                    break;
                case Dictionary<string, object?> embedded:
                    // CID §2.2.4: an embedded method is read directly, so what verificationMethod holds for this id does not count.
                    id = AbsoluteId(embedded.GetValueOrDefault("id") as string ?? "", did);
                    vm = embedded;
                    break;
                default:
                    throw Fault("invalid DID document: assertionMethod has an entry that is neither a string nor an object");
            }
            // A method is judged once, and only one this SDK can use reaches accept.
            if (vm == null) continue;
            var judged = seen.ContainsKey(id);
            Define(seen, id, vm);
            if (judged || !Belongs(vm, id, did)) continue;
            if (PublicKey(vm) is { } key && KeyInfo(vm, id, now) is { } info && accept(info)) keys.Add(new IssuerPublicKey(id, key));
        }
        return keys;
    }

    private static Dictionary<string, Dictionary<string, object?>> MethodsById(Dictionary<string, object?> doc, string did)
    {
        var methods = new Dictionary<string, Dictionary<string, object?>>();
        if (!doc.TryGetValue("verificationMethod", out var value)) return methods;
        if (value is not List<object?> list) throw Fault("invalid DID document: verificationMethod is not an array");
        foreach (var element in list)
        {
            if (element is not Dictionary<string, object?> vm) throw Fault("invalid DID document: verificationMethod has an entry that is not an object");
            Define(methods, AbsoluteId(vm.GetValueOrDefault("id") as string ?? "", did), vm);
        }
        return methods;
    }

    // CID forbids a repeated id for a service, not for a verification method, so this is stricter than the text: two
    // different definitions of one id leave a reference with no single meaning, and a clean copy could bring back a key
    // the other revokes, so the document is refused rather than one chosen. An equal copy is no conflict.
    private static void Define(Dictionary<string, Dictionary<string, object?>> set, string id, Dictionary<string, object?> vm)
    {
        if (id != "" && set.TryGetValue(id, out var previous) && !JsonEqual(previous, vm)) throw Fault("invalid DID document: two keys have the same id");
        set[id] = vm;
    }

    private static bool JsonEqual(object? a, object? b) => (a, b) switch
    {
        (Dictionary<string, object?> x, Dictionary<string, object?> y) => x.Count == y.Count && x.All(p => y.TryGetValue(p.Key, out var v) && JsonEqual(p.Value, v)),
        (List<object?> x, List<object?> y) => x.Count == y.Count && x.Zip(y).All(p => JsonEqual(p.First, p.Second)),
        _ => Equals(a, b),
    };

    // A relative DID URL "#fragment" is read against the document (DID Core §3.2.2); an absolute one stays as it is.
    private static string AbsoluteId(string id, string did) => id.StartsWith('#') ? did + id : id;

    // CID §3.3: the method lives in this document and names it as controller. One of another document would have to be
    // fetched from there, which this resolver does not do, so it is not trusted on this document's word.
    private static bool Belongs(Dictionary<string, object?> vm, string id, string did) =>
        id.StartsWith(did + "#", StringComparison.Ordinal) && id.Length > did.Length + 1 && vm.GetValueOrDefault("controller") as string == did;

    // What vm says of its key's lifetime (CID §2.2). revoked and expires MUST be a dateTimeStamp, so one this reader cannot
    // read might mean the key is gone: null, and the key is dropped before any accept function sees it. So is Go's zero time
    // (0001-01-01T00:00:00Z), which would show as no time at all and turn a key revoked long ago into one in force.
    // Rfc3339.TryParse clamps what .NET cannot hold (year 0000, or before year 1 in UTC) to MinValue; that is a real past
    // time in Go, kept here as the first tick after MinValue so a soft-revoked key stays as it does there.
    private static DidKeyInfo? KeyInfo(Dictionary<string, object?> vm, string id, DateTimeOffset now)
    {
        var times = new DateTimeOffset?[2];
        for (var i = 0; i < 2; i++)
        {
            if (!vm.TryGetValue(i == 0 ? "revoked" : "expires", out var value)) continue;
            if (!Rfc3339.TryParse(value as string, out var time) || Rfc3339.IsGoZero((string)value!)) return null;
            times[i] = time == DateTimeOffset.MinValue ? time.AddTicks(1) : time;
        }
        return new DidKeyInfo(id, times[0], times[1], vm.GetValueOrDefault("revocationReason") as string ?? "", now);
    }

    // Key material, CID §2.2.1 to §2.2.3, and publicKeyHex of the older EcdsaSecp256k1VerificationKey2019 type. The key is
    // read from its material, which names its curve; type is read only for publicKeyHex, which does not. CID §2.2.1 forbids
    // two material properties for one key, and an empty string counts as absent because some documents write every
    // property and leave the unused ones empty.
    private static AsymmetricKeyParameter? PublicKey(Dictionary<string, object?> vm)
    {
        var jwk = vm.GetValueOrDefault("publicKeyJwk");
        var multibase = vm.GetValueOrDefault("publicKeyMultibase") as string ?? "";
        var hex = vm.GetValueOrDefault("publicKeyHex") as string ?? "";
        if (jwk != null && multibase == "" && hex == "") return JwkKey(jwk);
        if (jwk == null && multibase != "" && hex == "") return MultikeyKey(multibase);
        // The value names no curve, so the type must.
        if (jwk == null && multibase == "" && hex != "" && vm.GetValueOrDefault("type") as string == "EcdsaSecp256k1VerificationKey2019") return HexKey(hex);
        return null;
    }

    private static AsymmetricKeyParameter? JwkKey(object value)
    {
        try
        {
            return Jwk.ToPublicKey(value as Dictionary<string, object?>);
        }
        catch (JoseException)
        {
            return null;
        }
    }

    // A base58-btc Multikey of a P-256 public key: the two-byte header and a compressed point (CID §2.2.2), 35 bytes, which
    // take at most 48 characters. CID has a reader raise an error on any other header; here that skips the method. The
    // length is capped first: decoding is quadratic in it, and the value comes from the document.
    private static AsymmetricKeyParameter? MultikeyKey(string text)
    {
        const string alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        if (!text.StartsWith('z') || text.Length - 1 > 48) return null;
        var n = BigInteger.Zero;
        foreach (var c in text.AsSpan(1))
        {
            var digit = alphabet.IndexOf(c);
            if (digit < 0) return null;
            n = n * 58 + digit;
        }
        if (n.GetBitLength() > 35 * 8) return null;
        var bytes = n.ToByteArray(isUnsigned: true, isBigEndian: true);
        var raw = new byte[35];
        bytes.CopyTo(raw, raw.Length - bytes.Length);
        if (raw[0] != 0x80 || raw[1] != 0x24 || raw[2] is not (2 or 3)) return null;
        return Point(EcKeys.P256, raw[2..]);
    }

    // A secp256k1 public key from SEC 1 hex, compressed or uncompressed, with or without a 0x prefix.
    private static AsymmetricKeyParameter? HexKey(string text)
    {
        if (text.StartsWith("0x", StringComparison.Ordinal)) text = text[2..];
        byte[] b;
        try
        {
            b = Convert.FromHexString(text);
        }
        catch (FormatException)
        {
            return null;
        }
        return b.Length == 33 && b[0] is 2 or 3 || b.Length == 65 && b[0] == 4 ? Point(EcKeys.Secp256k1, b) : null;
    }

    private static AsymmetricKeyParameter? Point(string curve, byte[] encoded)
    {
        var domain = EcKeys.DomainOf(curve);
        try
        {
            return new ECPublicKeyParameters("EC", domain.Curve.DecodePoint(encoded), domain);
        }
        catch (Exception e) when (e is ArgumentException or ArithmeticException)
        {
            return null;
        }
    }
}
