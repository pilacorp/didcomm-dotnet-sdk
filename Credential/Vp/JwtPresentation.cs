using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.Jwt;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Vp;

/// <summary>
/// The one signature a JWT or vp+jwt presentation holds, and the signing calls both share.
/// </summary>
public abstract class TokenPresentation : IPresentation
{
    private protected Dictionary<string, object?> Claims; // the whole payload (nonce, aud, exp, ...)
    private string _signingInput; // base64url(header) "." base64url(payload)
    private string _signature;
    private readonly SigningKey _signingKey; // empty for a parsed token: only the signature shape is checked

    private protected TokenPresentation(string signingInput, Dictionary<string, object?> claims, string signature,
        SigningKey? signingKey)
    {
        _signingInput = signingInput;
        Claims = claims;
        _signature = signature;
        _signingKey = signingKey ?? new SigningKey();
    }

    private protected static string EncodeSigningInput(SigningKey key, string typ, Dictionary<string, object?> payload)
    {
        var header = new Dictionary<string, object?> { ["alg"] = key.Alg, ["kid"] = key.Id, ["typ"] = typ };
        return U.Base64UrlEncode(CredentialHelper.GoJson(header)) + "." + U.Base64UrlEncode(CredentialHelper.GoJson(payload));
    }

    /// <summary>The presentation document the token secures.</summary>
    private protected abstract PresentationData Document { get; }

    /// <summary>Signs with a raw secp256k1 private-key hex. For a P-256 key use <see cref="AddProofByProvider"/>.</summary>
    public void AddProof(string privateKeyHex, params PresentationOpt[] opts) =>
        AddProofByProvider(new DefaultProvider(privateKeyHex), opts);

    /// <summary>
    /// Signs with an in-memory private key on the curve the header's key uses, and returns the token.
    /// </summary>
    public object AddProofByKey(string privateKeyHex, params PresentationOpt[] opts)
    {
        if (string.IsNullOrEmpty(privateKeyHex))
        {
            throw new ArgumentException("private key is required", nameof(privateKeyHex));
        }
        AddProofByProvider(_signingKey.Alg switch
        {
            JwtVerifier.AlgES256 => P256Provider.FromHex(privateKeyHex),
            JwtVerifier.AlgES256K => new DefaultProvider(privateKeyHex),
            _ => throw new InvalidOperationException("signing key kind is unknown; build the presentation first"),
        }, opts);
        return Serialize();
    }

    /// <summary>
    /// Signs with <paramref name="signer"/>. WithChallenge / WithDomain replace nonce / aud before signing. Nothing
    /// changes unless the call succeeds.
    /// </summary>
    public void AddProofByProvider(ISignerProvider signer, params PresentationOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(signer);
        var options = Presentation.GetOptions(opts);
        RequireSignable(options, signedOutside: false);

        var claims = Claims;
        var signingInput = _signingInput;
        if (options.Challenge.Length > 0 || options.Domain.Length > 0)
        {
            claims = new Dictionary<string, object?>(Claims);
            if (options.Challenge.Length > 0) claims["nonce"] = options.Challenge;
            if (options.Domain.Length > 0) claims["aud"] = options.Domain;
            signingInput = signingInput[..(signingInput.IndexOf('.') + 1)] + U.Base64UrlEncode(CredentialHelper.GoJson(claims));
        }

        // Content checks before the signer, in every form (Go's vp+jwt signs first and rolls back).
        options.IsVerifyProof = false;
        ExecuteOptions(options);

        var raw = signer.Sign(SHA256.HashData(Encoding.UTF8.GetBytes(signingInput)));
        var signature = _signingKey.Accept(signingInput, raw);
        (Claims, _signingInput, _signature) = (claims, signingInput, signature);
    }

    /// <summary>The ASCII bytes a signature must cover; pair with <see cref="AddCustomProof"/> to sign outside the SDK.</summary>
    public byte[] GetSigningInput() => Encoding.UTF8.GetBytes(_signingInput);

    /// <summary>Attaches <see cref="Proof.Signature"/>, a raw r||s made over <see cref="GetSigningInput"/>.</summary>
    public void AddCustomProof(Proof proof, params PresentationOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(proof);
        if (proof.Signature == null || proof.Signature.Length == 0)
        {
            throw new ArgumentException("proof signature cannot be empty");
        }
        var options = Presentation.GetOptions(opts);
        RequireSignable(options, signedOutside: true);
        options.IsVerifyProof = false;
        ExecuteOptions(options);
        _signature = _signingKey.Accept(_signingInput, proof.Signature);
    }

    private void RequireSignable(PresentationOptions options, bool signedOutside)
    {
        if (options.VerificationMethodKey.Length > 0)
        {
            throw new InvalidOperationException(
                "WithVerificationMethodKey cannot be applied when signing a JWT: the header's kid was fixed when the token was built; pass the option to the constructor");
        }
        if (signedOutside && (options.Challenge.Length > 0 || options.Domain.Length > 0))
        {
            throw new InvalidOperationException(
                "WithChallenge / WithDomain cannot be applied by AddCustomProof: the signature already covers the signing input; pass them to the constructor");
        }
        if (_signature.Length > 0 && !options.IsReplaceProof)
        {
            throw new InvalidOperationException(
                "presentation is already signed; signing again would replace that signature; pass WithReplaceProof to do so deliberately");
        }
    }

    public void Verify(params PresentationOpt[] opts)
    {
        var options = Presentation.GetOptions(opts);
        options.IsVerifyProof = true;
        ExecuteOptions(options);
    }

    /// <summary>The token. Unsigned, it is header.payload, which the parsers refuse.</summary>
    public object Serialize() => _signature.Length == 0 ? _signingInput : _signingInput + "." + _signature;

    private protected string? SignedToken => _signature.Length == 0 ? null : _signingInput + "." + _signature;

    public byte[] GetContents() => CredentialHelper.GoJson(CredentialHelper.Model(Document));

    public new abstract string GetType();

    public object? ExtractField(string path) => CredentialHelper.ExtractField(Document, path);

    private protected abstract void ExecuteOptions(PresentationOptions options);

    private protected void VerifySignature(PresentationOptions options)
    {
        var token = SignedToken ?? throw new InvalidOperationException("presentation is not signed");
        JwtVerifier.Verify(token, options.RequireResolver());
    }

    private protected void CheckTimeClaims(PresentationOptions options) =>
        JwtClaims.CheckTimeClaims(JsonSerializer.SerializeToElement(Claims, GoShape.Deep), options.Leeway);

    // Against the signed nonce and aud, so this runs after the signature check.
    private protected void CheckChallengeAndAudience(PresentationOptions options)
    {
        if (options.ExpectedChallenge.Length > 0)
        {
            var nonce = Claims.GetValueOrDefault("nonce") as string ?? "";
            if (nonce != options.ExpectedChallenge)
            {
                throw new InvalidOperationException(
                    $"nonce \"{nonce}\" does not match expected challenge \"{options.ExpectedChallenge}\"");
            }
        }
        if (options.ExpectedDomain.Length > 0)
        {
            var named = Claims.GetValueOrDefault("aud") switch
            {
                string one => one == options.ExpectedDomain,
                IEnumerable<object?> many => many.Any(a => a as string == options.ExpectedDomain),
                _ => false,
            };
            if (!named)
            {
                throw new InvalidOperationException($"aud does not match expected domain \"{options.ExpectedDomain}\"");
            }
        }
        else if (options.RequireAudience)
        {
            throw new InvalidOperationException(Presentation.ErrAudienceUnbound);
        }
    }

    private protected static Dictionary<string, object?> DecodePart(string segment, string what)
    {
        try
        {
            var bytes = U.RawUrlDecode(segment);
            return CredentialHelper.TryParseObject(bytes)
                ?? throw new ArgumentException($"failed to unmarshal {what}: {DidV2.Rfc8785.WhyNotAnObject(bytes)}");
        }
        catch (FormatException e)
        {
            throw new ArgumentException($"failed to decode {what}: {e.Message}");
        }
    }
}

/// <summary>
/// VC 1.1 JWT presentation: the document sits in the "vp" claim. Mirrors Go
/// credential/vp jwt_presentation.go.
/// </summary>
public class JwtPresentation : TokenPresentation
{
    private readonly PresentationData _document;

    private JwtPresentation(string signingInput, Dictionary<string, object?> claims, PresentationData document,
        string signature, SigningKey? signingKey) : base(signingInput, claims, signature, signingKey) =>
        _document = document;

    private protected override PresentationData Document => _document;

    /// <summary>Creates an unsigned presentation. The holder's DID is resolved here, so alg and kid name the real key.</summary>
    public static JwtPresentation NewJwtPresentation(PresentationContents vpc, params PresentationOpt[] opts)
    {
        var document = PresentationHelper.SerializePresentationContents(vpc);
        var options = Presentation.GetOptions(opts);

        var payload = new Dictionary<string, object?> { ["vp"] = CredentialHelper.Model(document) };
        if (!string.IsNullOrEmpty(vpc.Holder)) payload["iss"] = payload["sub"] = vpc.Holder;
        if (CredentialHelper.Bound(vpc.ValidUntilAt, vpc.ValidUntil) is { } until) payload["exp"] = until.ToUnixTimeSeconds();
        if (CredentialHelper.Bound(vpc.ValidFromAt, vpc.ValidFrom) is { } from)
        {
            payload["iat"] = payload["nbf"] = from.ToUnixTimeSeconds();
        }
        if (!string.IsNullOrEmpty(vpc.Id)) payload["jti"] = vpc.Id;
        if (options.Challenge.Length > 0) payload["nonce"] = options.Challenge;
        if (options.Domain.Length > 0) payload["aud"] = options.Domain;

        var key = SigningKey.Resolve(vpc.Holder, "authentication", options.VerificationMethodKey,
            options.RequireResolver("signing"));

        var presentation = new JwtPresentation(EncodeSigningInput(key, "JWT", payload), payload, document, "", key);
        presentation.ExecuteOptions(options);
        return presentation;
    }

    public static JwtPresentation ParseJwtPresentation(string rawJwt, params PresentationOpt[] opts)
    {
        if (rawJwt == null || !Presentation.IsJwtPresentation(rawJwt))
        {
            throw new ArgumentException("invalid JWT format");
        }
        var parts = rawJwt.Trim('"').Split('.');
        var payload = DecodePart(parts[1], "payload");

        if (!payload.TryGetValue("vp", out var vp))
        {
            throw new ArgumentException("vp claim not found in JWT payload");
        }
        if (vp is not Dictionary<string, object?> document)
        {
            throw new ArgumentException("vp claim is not a valid JSON object");
        }

        var presentation = new JwtPresentation(parts[0] + "." + parts[1], payload,
            PresentationHelper.ToData(document), parts[2], null);
        presentation.ExecuteOptions(Presentation.GetOptions(opts));
        return presentation;
    }

    public override string GetType() => "JWT";

    private protected override void ExecuteOptions(PresentationOptions options)
    {
        if (options.IsValidateVC) PresentationHelper.VerifyCredentials(Document, options);
        if (options.IsCheckExpiration)
        {
            Vcdm.CheckValidityPeriod(Document, "presentation", options.Leeway);
            CheckTimeClaims(options);
        }
        if (!options.IsVerifyProof) return;
        VerifySignature(options);
        CheckChallengeAndAudience(options);
    }
}
