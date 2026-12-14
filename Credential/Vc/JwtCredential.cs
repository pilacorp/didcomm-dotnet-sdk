using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.Jwt;
using Pila.CredentialSdk.DidComm.Credential.Common.SdJwt;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Vc;

/// <summary>
/// Selective disclosure was asked of the VC 1.1 JWT path, which does not support it (Go ErrSDJWTRequiresJOSE).
/// </summary>
public sealed class SdJwtRequiresJoseException : InvalidOperationException
{
    public const string Reason =
        "selective disclosure is supported only as vc+sd-jwt; use NewJoseCredential / ParseJoseCredential";

    public SdJwtRequiresJoseException(string? context = null)
        : base(context == null ? Reason : $"{context}: {Reason}")
    {
    }
}

/// <summary>
/// The one signature a JWT or vc+jwt credential holds, and the signing calls both share.
/// </summary>
public abstract class TokenCredential : ICredential
{
    private protected readonly string SigningInput; // base64url(header) "." base64url(payload)
    private protected string Signature;
    private readonly SigningKey _signingKey; // empty for a parsed token: only the signature shape is checked
    private protected CredentialData Document = new(); // the credential the token secures

    private protected TokenCredential(string signingInput, string signature, SigningKey? signingKey)
    {
        SigningInput = signingInput;
        Signature = signature;
        _signingKey = signingKey ?? new SigningKey();
    }

    /// <summary>base64url(header JSON) "." base64url(payload JSON), the header and payload sorted as Go writes them.</summary>
    private protected static string EncodeSigningInput(SigningKey key, string typ, object payload)
    {
        var header = new Dictionary<string, object?> { ["alg"] = key.Alg, ["kid"] = key.Id, ["typ"] = typ };
        return U.Base64UrlEncode(CredentialHelper.GoJson(header)) + "." + U.Base64UrlEncode(CredentialHelper.GoJson(payload));
    }

    /// <summary>Signs with a raw secp256k1 private-key hex. For a P-256 key use <see cref="AddProofByProvider"/>.</summary>
    public void AddProof(string privateKeyHex, params CredentialOpt[] opts) =>
        AddProofByProvider(new DefaultProvider(privateKeyHex), opts);

    /// <summary>
    /// Signs SHA-256 of <see cref="GetSigningInput"/> with <paramref name="signer"/>. The result is checked against
    /// the verification method the header names before it is stored.
    /// </summary>
    public void AddProofByProvider(ISignerProvider signer, params CredentialOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(signer);
        PrepareSigning(opts);
        var digest = System.Security.Cryptography.SHA256.HashData(GetSigningInput());
        Signature = _signingKey.Accept(SigningInput, signer.Sign(digest));
    }

    /// <summary>The ASCII bytes a signature must cover; pair with <see cref="AddCustomProof"/> to sign outside the SDK.</summary>
    public byte[] GetSigningInput() => Encoding.UTF8.GetBytes(SigningInput);

    /// <summary>Attaches <see cref="Proof.Signature"/>, a raw r||s made over <see cref="GetSigningInput"/>.</summary>
    public void AddCustomProof(Proof proof, params CredentialOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(proof);
        if (proof.Signature == null || proof.Signature.Length == 0)
        {
            throw new ArgumentException("proof signature cannot be empty");
        }
        PrepareSigning(opts);
        Signature = _signingKey.Accept(SigningInput, proof.Signature);
    }

    private void PrepareSigning(CredentialOpt[] opts)
    {
        var options = Credential.GetOptions(opts);
        if (options.VerificationMethodKey.Length > 0)
        {
            throw new InvalidOperationException(
                "WithVerificationMethodKey cannot be applied when signing a JWT: the header's kid was fixed when the token was built; pass the option to the constructor");
        }
        if (options.HasSdOptions)
        {
            throw new InvalidOperationException(
                "SD-JWT options cannot be applied when signing: the disclosures were fixed when the token was built; pass them to NewJoseCredential");
        }
        if (Signature.Length > 0 && !options.IsReplaceProof)
        {
            throw new InvalidOperationException(
                "credential is already signed; signing again would replace that signature; pass WithReplaceProof to do so deliberately");
        }
        options.IsVerifyProof = false;
        ExecuteOptions(options);
    }

    public void Verify(params CredentialOpt[] opts)
    {
        var options = Credential.GetOptions(opts);
        options.IsVerifyProof = true;
        ExecuteOptions(options);
    }

    /// <summary>The token. Unsigned, it is header.payload, which the parsers refuse.</summary>
    public virtual object Serialize() => Signature.Length == 0 ? SigningInput : SigningInput + "." + Signature;

    public string Hash() => Signature.Length == 0
        ? throw new InvalidOperationException("credential must be signed before hashing")
        : CredentialHelper.Sha256Hex(Encoding.UTF8.GetBytes((string)Serialize()));

    public byte[] GetContents() => CredentialHelper.GoJson(CredentialHelper.Model(Document));

    public new abstract string GetType();

    public object? ExtractField(string path) => CredentialHelper.ExtractField(Document, path);

    private protected abstract void ExecuteOptions(CredentialOptions options);

    private protected void VerifySignature(CredentialOptions options)
    {
        if (Signature.Length == 0)
        {
            throw new InvalidOperationException("credential is not signed");
        }
        // Only header.payload.signature: disclosures are outside the signature.
        JwtVerifier.Verify(SigningInput + "." + Signature, options.RequireResolver());
    }
}

/// <summary>
/// VC 1.1 JWT credential: the document sits in the "vc" claim (Go vc.JWTCredential).
/// </summary>
public class JwtCredential : TokenCredential
{
    private readonly JsonElement _claims; // the whole payload, for exp / nbf

    private JwtCredential(string signingInput, JsonElement claims, CredentialData document, string signature,
        SigningKey? signingKey) : base(signingInput, signature, signingKey)
    {
        _claims = claims;
        Document = document;
    }

    /// <summary>
    /// Creates an unsigned JWT credential. The issuer's DID is resolved here, so alg and kid name the real key.
    /// </summary>
    public static JwtCredential NewJwtCredential(CredentialContents vcc, params CredentialOpt[] opts)
    {
        var options = Credential.GetOptions(opts);
        // Refused before anything is built or resolved.
        if (options.HasSdOptions)
        {
            throw new SdJwtRequiresJoseException("NewJwtCredential");
        }

        var document = CredentialHelper.SerializeCredentialContents(vcc);
        if (CarriesSdJwt((Dictionary<string, object?>)CredentialHelper.Model(document)!))
        {
            throw new SdJwtRequiresJoseException("NewJwtCredential: contents carry SD-JWT digests");
        }

        var payload = new Dictionary<string, object?> { ["vc"] = CredentialHelper.Model(document) };
        if (!string.IsNullOrEmpty(vcc.Issuer)) payload["iss"] = vcc.Issuer;
        if (vcc.Subject.Count > 0 && !string.IsNullOrEmpty(vcc.Subject[0].Id)) payload["sub"] = vcc.Subject[0].Id;
        if (CredentialHelper.Bound(vcc.ValidUntilAt, vcc.ValidUntil) is { } until) payload["exp"] = until.ToUnixTimeSeconds();
        if (CredentialHelper.Bound(vcc.ValidFromAt, vcc.ValidFrom) is { } from)
        {
            payload["iat"] = payload["nbf"] = from.ToUnixTimeSeconds();
        }
        if (!string.IsNullOrEmpty(vcc.Id)) payload["jti"] = vcc.Id;

        var key = SigningKey.Resolve(vcc.Issuer, "assertionMethod", options.VerificationMethodKey,
            options.RequireResolver("signing"));

        var credential = new JwtCredential(EncodeSigningInput(key, "JWT", payload),
            JsonSerializer.SerializeToElement(payload, GoShape.Deep), document, "", key);
        credential.ExecuteOptions(options);
        return credential;
    }

    /// <summary>
    /// Parses a compact VC 1.1 JWT (header.payload.signature).
    /// </summary>
    public static JwtCredential ParseJwtCredential(string rawJwt, params CredentialOpt[] opts)
    {
        rawJwt = (rawJwt ?? "").Trim('"').Trim();
        // base64url has no "~", so this is the SD-JWT combined form.
        if (rawJwt.Contains('~'))
        {
            throw new SdJwtRequiresJoseException("ParseJwtCredential: token is in SD-JWT combined form");
        }
        if (!Credential.IsJwt(rawJwt))
        {
            throw new ArgumentException("invalid JWT format");
        }
        var parts = rawJwt.Split('.');

        Dictionary<string, object?> payload;
        JsonElement claims;
        try
        {
            var bytes = U.RawUrlDecode(parts[1]);
            payload = CredentialHelper.TryParseObject(bytes)
                ?? throw new ArgumentException($"failed to unmarshal payload: {DidV2.Rfc8785.WhyNotAnObject(bytes)}");
            claims = JsonSerializer.SerializeToElement(payload, GoShape.Deep);
        }
        catch (FormatException e)
        {
            throw new ArgumentException($"failed to decode payload: {e.Message}");
        }

        if (CarriesSdJwt(payload))
        {
            throw new SdJwtRequiresJoseException("ParseJwtCredential: payload carries SD-JWT digests");
        }
        if (!payload.TryGetValue("vc", out var vc))
        {
            throw new ArgumentException("vc claim not found in JWT payload");
        }
        if (vc is not Dictionary<string, object?> document)
        {
            throw new ArgumentException("vc claim is not a valid JSON object");
        }

        var credential = new JwtCredential(parts[0] + "." + parts[1], claims, CredentialHelper.ToData(document),
            parts[2], null);
        credential.ExecuteOptions(Credential.GetOptions(opts));
        return credential;
    }

    /// <summary>A VC 1.1 JWT carries no disclosures, so this is always empty.</summary>
    [Obsolete("Selective disclosure is not supported on VC 1.1 JWT; use JoseCredential.")]
    public List<DecodedDisclosure> DecodedDisclosures() => [];

    /// <summary>Always throws <see cref="SdJwtRequiresJoseException"/>.</summary>
    [Obsolete("Selective disclosure is not supported on VC 1.1 JWT; use JoseCredential.")]
    public ICredential Present(IEnumerable<string> selectedDisclosures) => throw new SdJwtRequiresJoseException();

    public override string GetType() => "JWT";

    private protected override void ExecuteOptions(CredentialOptions options) =>
        CredentialHelper.RunChecks(Document, options, () => VerifySignature(options),
            () => JwtClaims.CheckTimeClaims(_claims, options.Leeway));

    // _sd_alg at the root or under vc, or SD-JWT digests at any depth.
    private static bool CarriesSdJwt(Dictionary<string, object?> payload) =>
        payload.ContainsKey("_sd_alg")
        || (payload.GetValueOrDefault("vc") is Dictionary<string, object?> vc && vc.ContainsKey("_sd_alg"))
        || JoseCredential.CarriesSdMachinery(payload);
}
