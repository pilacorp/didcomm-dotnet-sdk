using Org.BouncyCastle.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

/// <summary>When Verify requires Key Binding; never decided by whether a Key Binding JWT came.</summary>
public enum KeyBindingMode
{
    /// <summary>Exactly when the credential has cnf.</summary>
    IfCnf,
    Required,
    NotRequired,
}

/// <summary>
/// The choices of <see cref="DcCredential.VerifyAsync"/>. A bad combination or value is a
/// <see cref="DcPolicyException"/> before the token is read.
/// </summary>
public sealed record VerifyOptions
{
    /// <summary>For the Issuer-signed JWT and the Key Binding JWT; null means ES256 and ES256K.</summary>
    public IReadOnlyCollection<string>? AllowedAlgs { get; init; }
    public KeyBindingMode KeyBinding { get; init; }
    /// <summary>Accept and ignore a Key Binding JWT that is not required.</summary>
    public bool IgnoreUncheckedKbJwt { get; init; }
    /// <summary>Expected aud and nonce of the Key Binding JWT.</summary>
    public string? Audience { get; init; }
    public string? Nonce { get; init; }
    /// <summary>How old the Key Binding JWT iat may be; null means 5 minutes.</summary>
    public TimeSpan? MaxKbAge { get; init; }
    /// <summary>How this verifier is named in the credential's aud.</summary>
    public string? CredentialAudience { get; init; }
    /// <summary>Leeway on exp, nbf, the KB iat and <see cref="RejectFutureIat"/>; null means 60 seconds, zero means none.</summary>
    public TimeSpan? ClockSkew { get; init; }
    /// <summary>Time of the check; null means now. Not passed to the status checker.</summary>
    public DateTimeOffset? Now { get; init; }
    /// <summary>
    /// Refuse (NotYetValid) a credential whose iat is later than the time of the check plus ClockSkew. RFC 7519 §4.1.6
    /// sets no rule on a future iat, so by default one verifies (Go WithRejectFutureIAT). An absent or concealed iat
    /// passes. An iat that is not a NumericDate is Malformed either way.
    /// </summary>
    public bool RejectFutureIat { get; init; }
    /// <summary>
    /// The caller's own check of iat (Go WithIATCheck), run after every check but status. It gets the iat the
    /// credential shows, null when it shows none (absent, or concealed and not disclosed). Returning passes; throwing a
    /// <see cref="DigitalCredentialException"/> refuses with its code; any other exception means iat could not be
    /// checked: <see cref="DigitalCredentialCode.IatCheckFailed"/>, or cancellation when the token was cancelled.
    /// </summary>
    public Func<DateTimeOffset?, CancellationToken, Task>? IatCheck { get; init; }
    public IStatusChecker? StatusChecker { get; init; }
    /// <summary>Accept a credential with status without checking it.</summary>
    public bool SkipStatusCheck { get; init; }
    /// <summary>Null means 0x00 (VALID) only.</summary>
    public IReadOnlyCollection<byte>? AcceptedStatus { get; init; }
    /// <summary>Exact match on iss; null means not compared.</summary>
    public IReadOnlyCollection<string>? AcceptedIssuers { get; init; }
    /// <summary>Match on vct or an aka_vcts element; null means not compared.</summary>
    public IReadOnlyCollection<string>? AcceptedVcts { get; init; }
    /// <summary>Also match the extends chain of the Type Metadata.</summary>
    public bool ExtendedVctMatch { get; init; }
    /// <summary>Type Metadata is required.</summary>
    public ITypeMetadataResolver? TypeMetadata { get; init; }
    /// <summary>Type Metadata is processed when it can be.</summary>
    public ITypeMetadataResolver? OptionalTypeMetadata { get; init; }
    /// <summary>Holder mode: the caller holds every disclosure the issuer made.</summary>
    public bool AllDisclosures { get; init; }
}

/// <summary>A credential Verify accepted.</summary>
public sealed class VerifyResult
{
    /// <summary>The processed payload; numbers are <see cref="JsonNumber"/>. Must not be modified.</summary>
    public required Dictionary<string, object?> Claims { get; init; }
    /// <summary>The iss the key was resolved for, "" when absent.</summary>
    public required string Issuer { get; init; }
    public string Vct { get; internal set; } = "";
    /// <summary>Null when the credential has no aka_vcts.</summary>
    public IReadOnlyList<string>? AkaVcts { get; internal set; }
    public bool KeyBound => KeyBindingClaims != null;
    /// <summary>All claims of the checked Key Binding JWT; null when none was checked.</summary>
    public Dictionary<string, object?>? KeyBindingClaims { get; internal set; }
    /// <summary>The status value checked; null when there is no status or it was skipped.</summary>
    public byte? Status { get; internal set; }
    public bool StatusSkipped { get; internal set; }
    public TypeMetadata? TypeMetadata { get; internal set; }
    /// <summary>Why optional Type Metadata was skipped.</summary>
    public Exception? TypeMetadataSkipped { get; internal set; }
}

public sealed partial class DcCredential
{
    private static readonly string[] SupportedAlgs = [Jws.ES256, Jws.ES256K];

    private sealed record Policy(VerifyOptions Options, IReadOnlyCollection<string> Algs, TimeSpan MaxKbAge, TimeSpan Skew,
        IReadOnlyCollection<byte> AcceptedStatus, DateTimeOffset Now, ITypeMetadataResolver? Types);

    private static Policy CheckOptions(VerifyOptions o)
    {
        var algs = o.AllowedAlgs?.ToArray();
        if (algs is { Length: 0 }) throw new DcPolicyException("AllowedAlgs needs at least one alg");
        if (algs?.FirstOrDefault(a => !SupportedAlgs.Contains(a)) is { } alg)
            throw new DcPolicyException("AllowedAlgs: this SDK verifies ES256 and ES256K", new JoseException(JoseError.UnsupportedAlg, JoseException.Quote(alg)));
        if (!Enum.IsDefined(o.KeyBinding)) throw new DcPolicyException("KeyBinding is none of IfCnf, Required and NotRequired");
        if (o.MaxKbAge <= TimeSpan.Zero) throw new DcPolicyException("MaxKbAge is not positive");
        if (o.ClockSkew < TimeSpan.Zero) throw new DcPolicyException("ClockSkew is negative");
        if (o.Now == default(DateTimeOffset)) throw new DcPolicyException("Now is the zero time");
        if (o.StatusChecker != null && o.SkipStatusCheck) throw new DcPolicyException("StatusChecker and SkipStatusCheck are both set");
        if (o.AcceptedStatus is { Count: 0 }) throw new DcPolicyException("AcceptedStatus needs at least one value");
        if (o.AcceptedIssuers != null && (o.AcceptedIssuers.Count == 0 || o.AcceptedIssuers.Any(string.IsNullOrEmpty)))
            throw new DcPolicyException("AcceptedIssuers needs at least one issuer and no empty one");
        if (o.AcceptedVcts != null && (o.AcceptedVcts.Count == 0 || o.AcceptedVcts.Any(string.IsNullOrEmpty)))
            throw new DcPolicyException("AcceptedVcts needs at least one type and no empty one");
        if (o.TypeMetadata != null && o.OptionalTypeMetadata != null)
            throw new DcPolicyException("TypeMetadata and OptionalTypeMetadata are both set");
        var types = o.TypeMetadata ?? o.OptionalTypeMetadata;
        if (o.AllDisclosures && types == null) throw new DcPolicyException("AllDisclosures without Type Metadata checks nothing");
        if (o.ExtendedVctMatch && (o.AcceptedVcts == null || types == null))
            throw new DcPolicyException("ExtendedVctMatch needs AcceptedVcts and a Type Metadata resolver");
        if (o.KeyBinding == KeyBindingMode.Required && (string.IsNullOrEmpty(o.Audience) || string.IsNullOrEmpty(o.Nonce)))
            throw new DcPolicyException("KeyBinding Required needs Audience and Nonce");
        return new Policy(o, algs ?? SupportedAlgs, o.MaxKbAge ?? TimeSpan.FromMinutes(5), o.ClockSkew ?? TimeSpan.FromMinutes(1),
            o.AcceptedStatus?.ToArray() ?? [0], o.Now ?? DateTimeOffset.UtcNow, types);
    }

    private static DigitalCredentialException Reject(string code, string message, Exception? cause = null) => new(code, message, cause);

    /// <summary>
    /// Checks the credential (draft-ietf-oauth-sd-jwt-vc-19 §2.4). Order: options, structure and typ, iss and key,
    /// signature, disclosures, exp/nbf/iat/aud, vct and status shape, Key Binding, Type Metadata, IatCheck, status. Failures are
    /// <see cref="DigitalCredentialException"/> (the token is rejected), <see cref="DcPolicyException"/> (the caller
    /// is at fault) or <see cref="OperationCanceledException"/> (cancelled while a dependency ran). A concealed claim
    /// that was withheld (cnf, aud) is simply absent. That this issuer may issue this type is not checked.
    /// </summary>
    public async Task<VerifyResult> VerifyAsync(IIssuerKeyResolver issuers, VerifyOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (issuers == null) throw new DcPolicyException("Verify needs an issuer key resolver for the issuers you accept");
        var policy = CheckOptions(options ?? new VerifyOptions());
        var o = policy.Options;

        string issuerJwt, kbJwt, iss;
        List<string> encoded;
        JwsHeader header;
        bool hasIss;
        try
        {
            (issuerJwt, encoded, kbJwt) = SelectiveDisclosure.Split(Compact);
            header = Jws.UnverifiedHeader(issuerJwt);
            if (!header.TypIs(TypDcSdJwt))
                throw Reject(DigitalCredentialCode.TypInvalid, header.TypIs("vc+sd-jwt")
                    ? "typ is vc+sd-jwt, not dc+sd-jwt: a Verifiable Credential secured with SD-JWT (verify it with credential/vc), or an SD-JWT VC under the old typ, which is no longer allowed (the issuer reissues it as dc+sd-jwt)"
                    : "typ is not dc+sd-jwt");
            // Only a string iss is decoded before the signature.
            var member = JoseJson.DecodeStringMember(Jws.UnverifiedPayload(issuerJwt), "iss");
            hasIss = member != null;
            iss = member ?? "";
        }
        catch (JoseException e)
        {
            throw Reject(DigitalCredentialCode.Malformed, e.Message, e);
        }
        if (!Uris.StringOrUri(iss)) throw Reject(DigitalCredentialCode.Malformed, "iss is not a URI");
        if (o.AcceptedIssuers != null && !o.AcceptedIssuers.Contains(iss, StringComparer.Ordinal))
            throw Reject(DigitalCredentialCode.IssuerNotAccepted, "iss is not an accepted issuer");

        // The key comes from the resolver only, never from the header.
        IReadOnlyList<IssuerPublicKey> keys;
        try
        {
            keys = await issuers.GetKeysAsync(iss, cancellationToken).ConfigureAwait(false);
        }
        // Definite answers win over cancellation.
        catch (Exception e) when (Errors.Find<IssuerNotSupportedException>(e) != null)
        {
            throw Reject(DigitalCredentialCode.IssuerNotSupported, e.Message, e);
        }
        catch (Exception e) when (Errors.Find<NoUsableKeyException>(e) != null)
        {
            throw Reject(DigitalCredentialCode.IssuerKeyNotFound, e.Message, e);
        }
        catch (Exception e) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException("dc: cancelled while resolving the issuer keys", e, cancellationToken);
        }
        catch (Exception e) when (Errors.Is(e, JoseError.InvalidArgument))
        {
            throw new DcPolicyException("the issuer key resolver: " + e.Message);
        }
        catch (Exception e)
        {
            throw Reject(DigitalCredentialCode.IssuerKeyUnavailable, "the resolver could not return the issuer keys: " + e.Message, e);
        }
        AsymmetricKeyParameter key;
        try
        {
            key = IssuerKeys.Select(keys, header);
        }
        catch (InvalidOperationException e)
        {
            throw Reject(DigitalCredentialCode.IssuerKeyNotFound, e.Message, e);
        }

        byte[] signed;
        try
        {
            signed = Jws.Verify(issuerJwt, key, policy.Algs).Payload;
        }
        catch (JoseException e) when (e.Code is JoseError.UnsupportedKey or JoseError.BadKey)
        {
            throw new DcPolicyException("the issuer key resolver returned a key that cannot verify: " + e.Message, e);
        }
        catch (JoseException e)
        {
            var code = e.Code switch
            {
                JoseError.AlgNotAllowed => DigitalCredentialCode.AlgNotAllowed,
                JoseError.AlgKeyMismatch or JoseError.BadSignature => DigitalCredentialCode.SignatureInvalid,
                _ => DigitalCredentialCode.Malformed,
            };
            throw Reject(code, e.Message, e);
        }
        Dictionary<string, object?> payload;
        try
        {
            payload = JoseJson.DecodeObject(signed);
        }
        catch (JoseException e)
        {
            throw Reject(DigitalCredentialCode.Malformed, "Issuer-signed JWT payload: " + e.Message, e);
        }
        if (payload.TryGetValue("iss", out var signedIss) != hasIss || (hasIss && signedIss as string != iss))
            throw Reject(DigitalCredentialCode.Malformed, "iss differs from the one its key was resolved for");

        Recreated recreated;
        try
        {
            recreated = SelectiveDisclosure.Recreate(payload, encoded);
        }
        catch (JoseException e)
        {
            throw Reject(DigitalCredentialCode.DisclosureInvalid, e.Message, e);
        }
        if (NeverDisclosable.FirstOrDefault(n => recreated.Disclosed([n])) is { } disclosed)
            throw Reject(DigitalCredentialCode.DisclosureInvalid, $"claim \"{disclosed}\", or a sub-claim of it, came in a disclosure");
        var claims = recreated.Claims;

        var result = new VerifyResult { Claims = claims, Issuer = iss };
        StatusClaim status;
        DateTimeOffset? iat;
        try
        {
            Jwt.CheckExpNbf(claims, policy.Now, policy.Skew);
            // RFC 7519 §4.1.6: iat is a NumericDate. An absent or concealed iat is no fault.
            iat = Jwt.DateClaim(claims, "iat");
            if (o.RejectFutureIat && iat is { } issuedAt && issuedAt - policy.Now > policy.Skew)
                throw new JoseException(JoseError.NotYetValid, $"iat {issuedAt:O} is later than the time of the check plus the clock skew");
            Jwt.CheckAud(claims, o.CredentialAudience ?? "");
            ReadTypes(claims, result);
            status = ReadStatus(claims);
        }
        catch (JoseException e)
        {
            var code = e.Code switch
            {
                JoseError.Expired => DigitalCredentialCode.Expired,
                JoseError.NotYetValid => DigitalCredentialCode.NotYetValid,
                JoseError.Audience => DigitalCredentialCode.AudienceMismatch,
                _ => DigitalCredentialCode.Malformed,
            };
            throw Reject(code, e.Message, e);
        }
        if (o.AcceptedVcts != null && !o.ExtendedVctMatch && !TypeAccepted(o, result))
            throw Reject(DigitalCredentialCode.VctNotAccepted, "neither vct nor aka_vcts is an accepted type");

        result.KeyBindingClaims = CheckKeyBinding(policy, kbJwt, payload, recreated);
        await CheckTypeMetadataAsync(policy, recreated, kbJwt, result, cancellationToken).ConfigureAwait(false);
        if (o.ExtendedVctMatch && !TypeAccepted(o, result))
            throw Reject(DigitalCredentialCode.VctNotAccepted, "no vct, aka_vcts or extended type is accepted");

        await CheckIatAsync(o, iat, cancellationToken).ConfigureAwait(false);

        if (!status.Present) return result;
        if (o.SkipStatusCheck)
        {
            result.StatusSkipped = true;
            return result;
        }
        var value = await CheckStatusAsync(policy, status, iss, cancellationToken).ConfigureAwait(false);
        if (!policy.AcceptedStatus.Contains(value))
        {
            throw value switch
            {
                1 => Reject(DigitalCredentialCode.Revoked, "the issuer revoked the credential (status 0x01)"),
                2 => Reject(DigitalCredentialCode.Suspended, "the issuer suspended the credential (status 0x02)"),
                _ => Reject(DigitalCredentialCode.StatusNotAccepted, $"status 0x{value:x2} is not accepted"),
            };
        }
        result.Status = value;
        return result;
    }

    private static void ReadTypes(Dictionary<string, object?> claims, VerifyResult result)
    {
        if (claims.GetValueOrDefault("vct") is not string { Length: > 0 } vct) throw Errors.Malformed("vct is absent or not a non-empty string");
        result.Vct = vct;
        if (claims.TryGetValue("aka_vcts", out var aka))
        {
            if (CheckAkaVcts(aka, vct) is { } why) throw Errors.Malformed("aka_vcts " + why);
            result.AkaVcts = ((List<object?>)aka!).Cast<string>().ToList();
        }
        if (claims.TryGetValue("vct#integrity", out var integrity) && !(integrity is string s && Sri.WellFormed(s)))
            throw Errors.Malformed("vct#integrity is not integrity metadata");
    }

    private static bool TypeAccepted(VerifyOptions o, VerifyResult result)
    {
        IEnumerable<string> types = [result.Vct, .. result.AkaVcts ?? []];
        if (o.ExtendedVctMatch) types = types.Concat(result.TypeMetadata?.Chain ?? []);
        return types.Any(t => o.AcceptedVcts!.Contains(t, StringComparer.Ordinal));
    }

    // Returns the claims of the Key Binding JWT it checked, null when it checked none.
    private Dictionary<string, object?>? CheckKeyBinding(Policy policy, string kbJwt, Dictionary<string, object?> payload, Recreated recreated)
    {
        var o = policy.Options;
        var hasCnf = payload.ContainsKey("cnf");
        var required = o.KeyBinding switch { KeyBindingMode.Required => true, KeyBindingMode.NotRequired => false, _ => hasCnf };
        if (!required)
        {
            if (kbJwt == "" || o.IgnoreUncheckedKbJwt) return null;
            throw Reject(DigitalCredentialCode.KbUnexpected, "a Key Binding JWT came that is not checked; set IgnoreUncheckedKbJwt to ignore it");
        }
        // The credential first: when its cnf gives no key, no presentation of it passes.
        if (!hasCnf) throw Reject(DigitalCredentialCode.KbUnsupported, "Key Binding is required and the credential has no cnf claim");
        AsymmetricKeyParameter holder;
        try
        {
            holder = HolderKey(payload, recreated)!;
        }
        catch (KeyBindingUnsupportedException e)
        {
            throw Reject(DigitalCredentialCode.KbUnsupported, e.Message, e);
        }
        catch (JoseException e)
        {
            throw Reject(DigitalCredentialCode.Malformed, e.Message, e);
        }
        if (kbJwt == "") throw Reject(DigitalCredentialCode.KbMissing, "Key Binding is required and no Key Binding JWT came");
        if (string.IsNullOrEmpty(o.Audience) || string.IsNullOrEmpty(o.Nonce))
            throw new DcPolicyException("this presentation has a Key Binding JWT: set Audience and Nonce");
        try
        {
            return Jose.KeyBinding.Verify(kbJwt, holder, new KbVerifyParams
            {
                Audience = o.Audience,
                Nonce = o.Nonce,
                // Over the SD-JWT as received, up to the last ~.
                SdHash = Jose.KeyBinding.SdHash(Compact[..^kbJwt.Length]),
                Now = policy.Now,
                MaxAge = policy.MaxKbAge,
                ClockSkew = policy.Skew,
                AllowedAlgs = policy.Algs,
            });
        }
        catch (JoseException e) when (e.Code == JoseError.InvalidArgument)
        {
            throw new DcPolicyException("checking the Key Binding JWT: " + e.Message);
        }
        catch (JoseException e)
        {
            var code = e.Code switch
            {
                JoseError.KbAudience => DigitalCredentialCode.KbAudienceMismatch,
                JoseError.KbNonce => DigitalCredentialCode.KbNonceMismatch,
                JoseError.KbSdHash => DigitalCredentialCode.KbSdHashMismatch,
                _ => DigitalCredentialCode.KbInvalid,
            };
            throw Reject(code, e.Message, e);
        }
    }

    private static async Task CheckTypeMetadataAsync(Policy policy, Recreated recreated, string kbJwt, VerifyResult result,
        CancellationToken cancellationToken)
    {
        if (policy.Types == null) return;
        var o = policy.Options;
        if (o.AllDisclosures && kbJwt != "")
            throw new DcPolicyException("AllDisclosures with a presentation that has a Key Binding JWT: a verifier never holds every disclosure for sure");
        var integrity = result.Claims.GetValueOrDefault("vct#integrity") as string;
        TypeMetadata metadata;
        try
        {
            // §6: an integrity property that is present must be verified, and an empty one names no hash.
            if (integrity == "") throw new TypeMetadataException(TypeMetadataError.Invalid, "vct#integrity is present and empty");
            metadata = await TypeMetadata.LoadAsync(policy.Types, new TypeMetadataRef(result.Vct, integrity), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException("dc: cancelled while processing the Type Metadata", e, cancellationToken);
        }
        catch (Exception e) when (Errors.Is(e, JoseError.InvalidArgument))
        {
            throw new DcPolicyException("the Type Metadata resolver: " + e.Message);
        }
        catch (Exception e)
        {
            var kind = Errors.Find<TypeMetadataException>(e)?.Kind;
            // Broken claim metadata and cycles reject under either option.
            if (kind is TypeMetadataError.Claims or TypeMetadataError.Cycle)
                throw Reject(DigitalCredentialCode.TypeMetadataInvalid, e.Message, e);
            if (o.OptionalTypeMetadata != null)
            {
                result.TypeMetadataSkipped = e;
                return;
            }
            var code = kind switch
            {
                TypeMetadataError.NotFound => DigitalCredentialCode.TypeMetadataNotFound,
                TypeMetadataError.Invalid => DigitalCredentialCode.TypeMetadataInvalid,
                _ => DigitalCredentialCode.TypeMetadataUnavailable,
            };
            throw Reject(code, e.Message, e);
        }
        try
        {
            metadata.ValidateClaims(recreated.Issued, o.AllDisclosures);
        }
        catch (TypeMetadataException e)
        {
            var code = e.Kind == TypeMetadataError.Claims ? DigitalCredentialCode.TypeMetadataInvalid : DigitalCredentialCode.TypeMetadataViolated;
            throw Reject(code, e.Message, e);
        }
        result.TypeMetadata = metadata;
    }

    private readonly record struct StatusClaim(bool Present, StatusRef? Ref, bool PastLong);

    // draft-ietf-oauth-status-list-21 §6.2. A JoseException (Malformed) is a status of the wrong shape.
    private static StatusClaim ReadStatus(Dictionary<string, object?> claims)
    {
        if (!claims.TryGetValue("status", out var value)) return default;
        if (value is not Dictionary<string, object?> { Count: > 0 } obj)
            throw Errors.Malformed("status is not a JSON object holding a status mechanism");
        if (!obj.TryGetValue("status_list", out var list)) return new StatusClaim(true, null, false);
        var members = list as Dictionary<string, object?>;
        if (members?.GetValueOrDefault("uri") is not string uri)
            throw Errors.Malformed("status.status_list is not a JSON object with a string uri");
        // idx is a value: 1.0, 1e3 and -0 are integers too.
        var number = (members.GetValueOrDefault("idx") as JsonNumber)?.Value ?? "";
        var pastLong = false;
        if (!JsonInt.TryNonNegative(number, out var index, out pastLong) && !pastLong)
            throw Errors.Malformed("status.status_list.idx is absent or not a non-negative integer");
        if (!Uris.Check(uri)) throw Errors.Malformed("status.status_list.uri is not a URI");
        return new StatusClaim(true, new StatusRef(uri, index), pastLong);
    }

    private static async Task CheckIatAsync(VerifyOptions o, DateTimeOffset? iat, CancellationToken cancellationToken)
    {
        if (o.IatCheck == null) return;
        try
        {
            await o.IatCheck(iat, cancellationToken).ConfigureAwait(false);
        }
        // A definite answer, whatever the token says.
        catch (Exception e) when (Errors.Find<DigitalCredentialException>(e) is { } refused)
        {
            // Go errors.As: the rejection, wherever the function wrapped it.
            throw refused;
        }
        catch (Exception e) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException("dc: cancelled while checking iat", e, cancellationToken);
        }
        catch (Exception e)
        {
            throw Reject(DigitalCredentialCode.IatCheckFailed, "IatCheck: " + e.Message, e);
        }
    }

    private static async Task<byte> CheckStatusAsync(Policy policy, StatusClaim status, string iss, CancellationToken cancellationToken)
    {
        if (status.Ref == null)
            throw Reject(DigitalCredentialCode.StatusUnavailable, "status has no status_list, the one mechanism this SDK checks");
        if (status.PastLong)
        {
            const string why = "status_list idx is past every status list";
            throw Reject(DigitalCredentialCode.Malformed, why, new StatusListException(StatusListError.IndexOutOfBounds, why));
        }
        if (policy.Options.StatusChecker is not { } checker)
            throw new DcPolicyException("the credential has a status_list: set StatusChecker or SkipStatusCheck");
        try
        {
            return await checker.GetStatusAsync(status.Ref, iss, cancellationToken).ConfigureAwait(false);
        }
        // A definite answer, whatever the token says.
        catch (Exception e) when (Errors.Find<StatusListException>(e)?.Kind == StatusListError.IndexOutOfBounds)
        {
            throw Reject(DigitalCredentialCode.Malformed, e.Message, e);
        }
        catch (Exception e) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException("dc: cancelled while checking the status", e, cancellationToken);
        }
        catch (Exception e) when (Errors.Is(e, JoseError.InvalidArgument))
        {
            // The policy error matches the key's class when the checker's resolver returned a key it cannot use.
            var cause = Errors.Is(e, JoseError.UnsupportedKey) ? new JoseException(JoseError.UnsupportedKey, "status list issuer key")
                : Errors.Is(e, JoseError.BadKey) ? new JoseException(JoseError.BadKey, "status list issuer key")
                : null;
            throw new DcPolicyException("StatusChecker: " + e.Message, cause);
        }
        catch (Exception e)
        {
            throw Reject(DigitalCredentialCode.StatusUnavailable, "StatusChecker: " + e.Message, e);
        }
    }
}
