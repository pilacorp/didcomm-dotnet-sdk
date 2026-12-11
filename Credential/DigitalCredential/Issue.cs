using System.Text;
using Org.BouncyCastle.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

/// <summary>The content of one SD-JWT VC to issue.</summary>
public sealed record IssueRequest
{
    /// <summary>iss; null or "" writes none. One holding ":" must be a URI.</summary>
    public string? Issuer { get; init; }
    /// <summary>vct, required.</summary>
    public string Vct { get; init; } = "";
    /// <summary>iat, nbf and exp, written in whole seconds; null writes none. iat alone may be concealed.</summary>
    public DateTimeOffset? IssuedAt { get; init; }
    public DateTimeOffset? NotBefore { get; init; }
    public DateTimeOffset? Expiry { get; init; }
    /// <summary>Written as cnf.jwk.</summary>
    public AsymmetricKeyParameter? HolderKey { get; init; }
    /// <summary>Written as status.status_list {idx, uri}.</summary>
    public StatusRef? Status { get; init; }
    /// <summary>
    /// Every other claim, sub, vct#integrity and aka_vcts included. Never modified. Must not hold iss or vct, nor a
    /// claim whose property above is set.
    /// </summary>
    public IDictionary<string, object?>? Claims { get; init; }
    /// <summary>Claim paths (string keys, int indexes) to conceal.</summary>
    public IReadOnlyList<IReadOnlyList<object?>>? Disclose { get; init; }
    /// <summary>Pad objects and arrays with decoy digests up to this count; needs Disclose.</summary>
    public int MinDigests { get; init; }
    /// <summary>The Type Metadata of Vct; the payload is checked against it and arrays get no decoys.</summary>
    public TypeMetadata? TypeMetadata { get; init; }
}

public sealed partial class DcCredential
{
    /// <summary>
    /// Runs every check of <see cref="IssueAsync"/> without signing, so a bad request costs no signer call.
    /// </summary>
    public static void Validate(IssueRequest request) => Prepare(request);

    /// <summary>
    /// Signs an SD-JWT VC: &lt;jwt&gt;~&lt;d1&gt;~…~&lt;dn&gt;~ with header alg, typ dc+sd-jwt and kid. Sets no size limit,
    /// although readers refuse more than 1 MiB.
    /// </summary>
    public static async Task<DcCredential> IssueAsync(IssueRequest request, IssuerSigningKey key, CancellationToken cancellationToken = default)
    {
        var (payload, disclosures) = Prepare(request);
        if (key == null) throw Errors.Invalid("dc: nil signing key");
        var header = new Dictionary<string, object?> { ["typ"] = TypDcSdJwt };
        if (!string.IsNullOrEmpty(key.Kid)) header["kid"] = key.Kid;
        var token = await Jws.SignAsync(key.Signer, key.PublicKey, header, JoseJson.Encode(payload), cancellationToken).ConfigureAwait(false);
        return new DcCredential(CompactSdJwt(token, disclosures.Select(d => d.Encoded)));
    }

    private static (Dictionary<string, object?> Payload, List<Disclosure> Disclosures) Prepare(IssueRequest request)
    {
        if (request == null) throw Errors.Invalid("dc: nil IssueRequest");
        // A deep copy through JSON: later steps see the types Verify sees, and the caller's map is never touched.
        var claims = SelectiveDisclosure.CopyClaims(request.Claims);
        Check(request, claims);

        if (request.HolderKey != null) claims["cnf"] = new Dictionary<string, object?> { ["jwk"] = Jwk.FromPublicKey(request.HolderKey) };
        if (request.Status != null)
        {
            claims["status"] = new Dictionary<string, object?>
            {
                ["status_list"] = new Dictionary<string, object?> { ["idx"] = request.Status.Index, ["uri"] = request.Status.Uri },
            };
        }
        PutTime("iat", request.IssuedAt);
        if (!string.IsNullOrEmpty(request.Issuer)) claims["iss"] = request.Issuer;
        claims["vct"] = request.Vct;
        PutTime("nbf", request.NotBefore);
        PutTime("exp", request.Expiry);
        if (request.TypeMetadata is { } metadata)
        {
            try
            {
                metadata.ValidateIssuance(claims, request.Disclose);
            }
            catch (TypeMetadataException e)
            {
                throw Errors.Invalid("dc: TypeMetadata: " + e.Message, e);
            }
        }

        // The never-disclosable claims go apart, so Conceal neither conceals them nor pads them with decoys.
        var plain = new Dictionary<string, object?>();
        foreach (var name in NeverDisclosable)
            if (claims.Remove(name, out var v)) plain[name] = v;
        var (payload, disclosures) = SelectiveDisclosure.Conceal(claims, request.Disclose,
            new ConcealOptions { MinDigests = request.MinDigests, NoArrayDecoys = request.TypeMetadata != null });
        // Through Conceal with no path, so the reserved names are refused in these claims too.
        foreach (var (name, v) in SelectiveDisclosure.Conceal(plain, null).Payload) payload[name] = v;
        return (payload, disclosures);

        void PutTime(string name, DateTimeOffset? t)
        {
            if (t is { } time) claims[name] = time.ToUnixTimeSeconds();
        }
    }

    private static void Check(IssueRequest request, Dictionary<string, object?> claims)
    {
        if (string.IsNullOrEmpty(request.Vct)) throw Errors.Invalid("dc: Vct is required");
        var issuer = request.Issuer ?? "";
        if (!IsUtf8(request.Vct) || !IsUtf8(issuer)) throw Errors.Invalid("dc: Vct or Issuer is not valid Unicode");
        if (!Uris.StringOrUri(issuer)) throw Errors.Invalid("dc: Issuer holds \":\" and is not a URI; use a URI, or a name with no \":\"");
        // Each claim has one source.
        foreach (var (name, fieldSet) in new[]
        {
            ("iss", true), ("vct", true), ("iat", request.IssuedAt != null), ("nbf", request.NotBefore != null),
            ("exp", request.Expiry != null), ("cnf", request.HolderKey != null), ("status", request.Status != null),
        })
        {
            if (fieldSet && claims.ContainsKey(name)) throw Errors.Invalid($"dc: Claims holds \"{name}\", which an IssueRequest property sets");
        }
        foreach (var name in new[] { "iat", "nbf", "exp" })
        {
            if (!claims.TryGetValue(name, out var v)) continue;
            try
            {
                Jwt.NumericDate(v);
            }
            catch (JoseException)
            {
                throw Errors.Invalid($"dc: Claims \"{name}\" is not a NumericDate; give a number of seconds, or set the field");
            }
        }
        if (claims.TryGetValue("aka_vcts", out var aka) && CheckAkaVcts(aka, request.Vct) is { } why)
            throw Errors.Invalid("dc: Claims aka_vcts " + why);
        if (claims.TryGetValue("vct#integrity", out var integrity) && !(integrity is string s && Sri.WellFormed(s)))
            throw Errors.Invalid("dc: Claims vct#integrity is not integrity metadata");
        // status, aud and cnf are read as Verify reads them.
        if (claims.ContainsKey("status"))
        {
            StatusClaim status;
            try
            {
                status = ReadStatus(claims);
            }
            catch (JoseException e)
            {
                throw Errors.Invalid("dc: Claims " + e.Message);
            }
            if (status.PastLong) throw Errors.Invalid("dc: Claims status.status_list.idx is past every status list");
        }
        try
        {
            Jwt.CheckAud(claims, "");
        }
        catch (JoseException e) when (e.Code == JoseError.Malformed)
        {
            throw Errors.Invalid("dc: Claims aud is not a string or an array of strings");
        }
        catch (JoseException)
        {
            // Audience: a well-formed aud.
        }
        if (claims.TryGetValue("cnf", out var cnf))
        {
            try
            {
                CnfKey(cnf);
            }
            catch (JoseException e) when (e.Code == JoseError.Malformed)
            {
                throw Errors.Invalid("dc: Claims cnf is one a Verifier reads as malformed (" + e.Message + ")");
            }
            catch (KeyBindingUnsupportedException)
            {
                // Any RFC 7800 confirmation method may be issued.
            }
        }
        request.Status?.Validate();
        foreach (var path in request.Disclose ?? [])
        {
            if (path is { Count: > 0 } && path[0] is string first && NeverDisclosable.Contains(first))
                throw Errors.Invalid($"dc: Disclose: {first} cannot be concealed");
        }
        if (request.Disclose is not { Count: > 0 } && request.MinDigests > 0)
            throw Errors.Invalid("dc: MinDigests with no Disclose path: _sd is not allowed when no claim is selectively disclosable");
        if (request.TypeMetadata is { } metadata)
        {
            if (metadata.Vct != request.Vct) throw Errors.Invalid("dc: TypeMetadata is not the Type Metadata of Vct");
            if (claims.TryGetValue("vct#integrity", out var v) && v is string expected && Sri.Check(metadata.Documents[0], expected) != null)
                throw Errors.Invalid("dc: Claims vct#integrity does not match the document TypeMetadata was loaded from");
        }
        // RFC 7800 §3: iss or sub beside cnf.
        if ((claims.ContainsKey("cnf") || request.HolderKey != null) && !claims.ContainsKey("sub") && issuer == "")
            throw Errors.Invalid("dc: a credential with cnf needs iss or sub; set Issuer, or sub in Claims");
    }

    // Unpaired surrogates are the .NET form of Go's invalid UTF-8: the encoder would sign U+FFFD in their place.
    private static bool IsUtf8(string s)
    {
        try
        {
            new UTF8Encoding(false, true).GetByteCount(s);
            return true;
        }
        catch (EncoderFallbackException)
        {
            return false;
        }
    }

    // draft 19 §2.2.2.2. Null when fine.
    private static string? CheckAkaVcts(object? value, string vct)
    {
        if (value is not List<object?> list) return "is not an array";
        if (list.Count == 0) return "is empty";
        return list.All(e => e is string { Length: > 0 } s && s != vct) ? null : "holds an element that is not a non-empty string other than vct";
    }
}
