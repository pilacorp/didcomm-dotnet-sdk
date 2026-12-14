using Pila.CredentialSdk.DidComm.Credential.Common.Jwt;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using SdJwtLib = Pila.CredentialSdk.DidComm.Credential.Common.SdJwt.SdJwt;

namespace Pila.CredentialSdk.DidComm.Credential.Vp;

/// <summary>
/// VC 2.0 presentation secured with JOSE (vp+jwt): the document itself is the JWS payload and its credentials are
/// enveloped. Mirrors Go credential/vp jose_presentation.go.
/// </summary>
public class JosePresentation : TokenPresentation
{
    public const string TypeVpJwt = "vp+jwt";

    /// <summary>What <see cref="GetType"/> reports.</summary>
    public const string TypeJose = "JOSE";

    private const string VerifiablePresentation = "VerifiablePresentation";

    private JosePresentation(string signingInput, Dictionary<string, object?> payload, string signature,
        SigningKey? signingKey) : base(signingInput, payload, signature, signingKey)
    {
    }

    private protected override PresentationData Document => PresentationHelper.ToData(Claims);

    /// <summary>
    /// Creates an unsigned vp+jwt. Only vc-jose-cose credentials can be carried; each is wrapped as an
    /// EnvelopedVerifiableCredential. An empty context defaults to the v2 one, which must otherwise come first.
    /// </summary>
    public static JosePresentation NewJosePresentation(PresentationContents vpc, params PresentationOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(vpc);
        var context = vpc.Context.Count == 0 ? [Vcdm.ContextV2] : vpc.Context;
        var payload = (Dictionary<string, object?>)CredentialHelper.Model(
            PresentationHelper.SerializePresentationContents(vpc, context))!;
        var options = Presentation.GetOptions(opts);
        RequireJosePresentation(payload); // the same check the parser runs

        if (vpc.VerifiableCredentials.Count > 0)
        {
            payload["verifiableCredential"] = vpc.VerifiableCredentials.Select(Envelope).ToList();
        }
        if (options.Challenge.Length > 0) payload["nonce"] = options.Challenge;
        if (options.Domain.Length > 0) payload["aud"] = options.Domain;
        payload.Remove("vc");
        payload.Remove("vp");
        payload["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        var key = SigningKey.Resolve(vpc.Holder, "authentication", options.VerificationMethodKey,
            options.RequireResolver("signing"));

        var presentation = new JosePresentation(EncodeSigningInput(key, TypeVpJwt, payload), payload, "", key);
        presentation.ExecuteOptions(options);
        return presentation;
    }

    public static JosePresentation ParseJosePresentation(string rawJwt, params PresentationOpt[] opts)
    {
        rawJwt = (rawJwt ?? "").Trim('"').Trim();
        if (!Presentation.IsJwtPresentation(rawJwt))
        {
            throw new ArgumentException("invalid JWT format");
        }
        var parts = rawJwt.Split('.'); // quotes left here fail to decode, as in Go

        var typ = DecodePart(parts[0], "header").GetValueOrDefault("typ") as string ?? "";
        if (!IsPresentationTyp(typ))
        {
            throw new ArgumentException($"invalid typ header for JosePresentation: got \"{typ}\", want \"{TypeVpJwt}\"");
        }

        var payload = DecodePart(parts[1], "payload");
        foreach (var claim in new[] { "vc", "vp" })
        {
            if (payload.ContainsKey(claim))
            {
                throw new ArgumentException($"invalid vc-jose-cose: '{claim}' claim MUST NOT be present in payload");
            }
        }
        // Shape checks, never gated behind WithVCValidation.
        RequireJosePresentation(payload);
        RequireEnvelopedCredentials(payload);

        var presentation = new JosePresentation(parts[0] + "." + parts[1], payload, parts[2], null);
        presentation.ExecuteOptions(Presentation.GetOptions(opts));
        return presentation;
    }

    /// <summary>Lowercase hex SHA-256 of the token. Not a replay key: a signature has more than one spelling.</summary>
    public string Hash() => SignedToken is { } token
        ? CredentialHelper.Sha256Hex(System.Text.Encoding.UTF8.GetBytes(token))
        : throw new InvalidOperationException("presentation must be signed before hashing");

    public override string GetType() => TypeJose;

    private protected override void ExecuteOptions(PresentationOptions options)
    {
        if (options.IsValidateVC) PresentationHelper.VerifyCredentials(Document, options);
        if (options.IsVerifyProof)
        {
            VerifySignature(options);
            // exp and nbf bound the signature, so they belong to this check, not to the optional window.
            CheckTimeClaims(options);
            CheckChallengeAndAudience(options);
        }
        if (options.IsCheckExpiration) Vcdm.CheckValidityPeriod(Document, "presentation", options.Leeway);
    }

    internal static bool IsPresentationTyp(string typ) => typ is TypeVpJwt or "application/" + TypeVpJwt;

    private static Dictionary<string, object?> Envelope(ICredential credential, int index)
    {
        if (credential is not JoseCredential jose)
        {
            throw new InvalidOperationException(
                $"credential at index {index} is {credential.GetType()}: a vp+jwt presentation can only carry " +
                "enveloping-secured credentials; use a JSON presentation for Data Integrity credentials");
        }
        var token = (string)jose.Serialize();
        var parts = token.Split('~')[0].Split('.');
        if (parts.Length != 3 || parts[2].Length == 0)
        {
            throw new InvalidOperationException(
                $"credential at index {index}: credential is not signed; sign it before putting it in a presentation");
        }
        var mediaType = SdJwtLib.IsSdJwt(token) ? JoseCredential.TypeVcSdJwt : JoseCredential.TypeVcJwt;
        return new Dictionary<string, object?>
        {
            ["@context"] = new List<object?> { Vcdm.ContextV2 },
            ["type"] = new List<object?> { JoseCredential.TypeEnvelopedVc },
            ["id"] = $"data:application/{mediaType},{token}",
        };
    }

    private static void RequireJosePresentation(Dictionary<string, object?> payload)
    {
        var first = Vcdm.FirstContext(payload.GetValueOrDefault("@context"));
        if (first != Vcdm.ContextV2)
        {
            throw new ArgumentException(
                $"{TypeVpJwt} payload must name \"{Vcdm.ContextV2}\" first in @context, got \"{first}\"");
        }
        if (!Vcdm.HasType(payload.GetValueOrDefault("type"), VerifiablePresentation))
        {
            throw new ArgumentException($"{TypeVpJwt} payload must have type {VerifiablePresentation}");
        }
    }

    private static void RequireEnvelopedCredentials(Dictionary<string, object?> payload)
    {
        var items = payload.GetValueOrDefault("verifiableCredential") switch
        {
            null => new List<object?>(),
            List<object?> list => list,
            var one => [one],
        };
        for (var i = 0; i < items.Count; i++)
        {
            if (items[i] is not Dictionary<string, object?> entry
                || !Vcdm.HasType(entry.GetValueOrDefault("type"), JoseCredential.TypeEnvelopedVc))
            {
                throw new ArgumentException(
                    $"credential at index {i} must be an {JoseCredential.TypeEnvelopedVc}; a {TypeVpJwt} carries credentials enveloped, not bare");
            }
        }
    }
}
