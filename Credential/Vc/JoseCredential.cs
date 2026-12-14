using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Jwt;
using Pila.CredentialSdk.DidComm.Credential.Common.SdJwt;
using SdJwtLib = Pila.CredentialSdk.DidComm.Credential.Common.SdJwt.SdJwt;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Vc;

/// <summary>
/// VC 2.0 credential secured with JOSE (vc+jwt, vc+sd-jwt): the document itself is the JWS payload
/// (Go vc.JOSECredential).
/// </summary>
public class JoseCredential : TokenCredential
{
    public const string TypeVcJwt = "vc+jwt";
    public const string TypeVcSdJwt = "vc+sd-jwt";
    public const string TypeEnvelopedVc = "EnvelopedVerifiableCredential";

    /// <summary>What <see cref="GetType"/> reports.</summary>
    public const string TypeJose = "JOSE";

    private const string Subject = "credentialSubject";

    // Properties a verifier decides on: each must be part of the signed payload.
    private static readonly string[] SecuredClaims =
    [
        "@context", "type", "issuer", "validFrom", "validUntil", "issuanceDate", "expirationDate", "credentialStatus",
    ];

    private readonly List<string> _disclosures;
    private readonly bool _disclosable; // an SD-JWT, even when this holder reveals nothing

    private JoseCredential(string signingInput, CredentialData document, string signature, List<string> disclosures,
        bool disclosable, SigningKey? signingKey) : base(signingInput, signature, signingKey)
    {
        Document = document;
        _disclosures = disclosures;
        _disclosable = disclosable;
    }

    /// <summary>
    /// Creates an unsigned vc+jwt, or vc+sd-jwt when the SD options hide claims inside credentialSubject. An empty
    /// context defaults to the v2 one, which must otherwise come first.
    /// </summary>
    public static JoseCredential NewJoseCredential(CredentialContents vcc, params CredentialOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(vcc);
        var context = vcc.Context;
        if (context.Count == 0)
        {
            context = [Vcdm.ContextV2];
        }
        else
        {
            RequireV2Context(CredentialHelper.Model(context));
        }

        var document = CredentialHelper.SerializeCredentialContents(vcc, context);
        var options = Credential.GetOptions(opts);
        RequireJoseCredential(document); // the same check the parser runs

        var payload = (Dictionary<string, object?>)CredentialHelper.Model(document)!;
        var disclosures = new List<string>();
        try
        {
            var built = SdJwtLib.BuildDisclosures(new BuildDisclosuresInput
            {
                Vc = payload,
                SelectivePaths = options.SdSelectivePaths,
                HashAlgorithm = options.SdHashAlgorithm,
                Shuffle = options.SdShuffle,
                Decoys = options.SdDecoys,
            });
            payload = built.ProcessedVc;
            disclosures.AddRange(built.Disclosures);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to build SD-JWT disclosures: {e.Message}", e);
        }

        // Disclosures the caller built against digests it put in the contents.
        disclosures.AddRange(options.SdDisclosures);
        if (options.SdDisclosures.Count > 0 && !payload.ContainsKey("_sd_alg"))
        {
            payload["_sd_alg"] = options.SdHashAlgorithm.Length > 0
                ? options.SdHashAlgorithm
                : SdJwtLib.DefaultHashAlgorithm;
        }

        RequireDisclosableOnlyInSubject(payload, subjectMayDisclose: true);
        try
        {
            SdJwtLib.Reconstruct(payload, disclosures, true); // every disclosure matches exactly one digest
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"invalid SD-JWT disclosures: {e.Message}", e);
        }

        // Read from the payload, the question the parser asks of the same bytes (decoys alone count).
        var disclosable = payload.ContainsKey("_sd_alg");
        payload.Remove("vc");
        payload.Remove("vp");
        payload["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        var key = SigningKey.Resolve(vcc.Issuer, "assertionMethod", options.VerificationMethodKey,
            options.RequireResolver("signing"));

        var credential = new JoseCredential(
            EncodeSigningInput(key, disclosable ? TypeVcSdJwt : TypeVcJwt, payload),
            CredentialHelper.ToData(payload), "", disclosures, disclosable, key);
        credential.ExecuteOptions(options);
        return credential;
    }

    /// <summary>Parses a vc+jwt or vc+sd-jwt token; disclosures are folded back into the document.</summary>
    public static JoseCredential ParseJoseCredential(string rawJwt, params CredentialOpt[] opts)
    {
        rawJwt = (rawJwt ?? "").Trim('"').Trim();
        var combined = SdJwtLib.IsSdJwt(rawJwt);
        var issuerJwt = rawJwt;
        var disclosures = new List<string>();
        if (combined)
        {
            var parsed = SdJwtLib.Parse(rawJwt);
            issuerJwt = parsed.BaseJwt;
            disclosures = parsed.Disclosures;
        }
        else if (!Credential.IsJwt(rawJwt))
        {
            throw new ArgumentException("invalid JWT or SD-JWT format");
        }

        var parts = issuerJwt.Split('.');
        var header = DecodePart(parts[0], "header");
        var typ = header.GetValueOrDefault("typ") as string ?? "";
        if (!IsCredentialTyp(typ))
        {
            throw new ArgumentException(
                $"invalid typ header for JoseCredential: got \"{typ}\", want \"{TypeVcJwt}\" or \"{TypeVcSdJwt}\"");
        }

        var payload = DecodePart(parts[1], "payload");
        foreach (var claim in new[] { "vc", "vp" })
        {
            if (payload.ContainsKey(claim))
            {
                throw new ArgumentException($"invalid vc-jose-cose: '{claim}' claim MUST NOT be present in payload");
            }
        }

        // SD is read from the media type and the combined form; _sd_alg is optional (RFC 9901 §4.1.1).
        var hasSdAlg = payload.ContainsKey("_sd_alg");
        var declared = typ is TypeVcSdJwt or "application/" + TypeVcSdJwt;
        if (!declared && (combined || hasSdAlg))
        {
            throw new ArgumentException($"typ \"{typ}\" does not match the SD-JWT format");
        }

        // Before Reconstruct, which removes the evidence.
        RequireDisclosableOnlyInSubject(payload, declared);

        var document = payload;
        var disclosable = declared || combined || hasSdAlg;
        if (disclosable || disclosures.Count > 0)
        {
            try
            {
                document = SdJwtLib.Reconstruct(payload, disclosures, true);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"failed to reconstruct SD-JWT payload: {e.Message}", e);
            }
        }

        RequireSecuredClaimsSigned(typ, payload, document);
        var data = CredentialHelper.ToData(document);
        RequireJoseCredential(data);

        var credential = new JoseCredential(parts[0] + "." + parts[1], data, parts.Length == 3 ? parts[2] : "",
            disclosures, disclosable, null);
        credential.ExecuteOptions(Credential.GetOptions(opts));
        return credential;
    }

    /// <summary>The token; an SD-JWT carries the disclosures this holder reveals, each followed by "~".</summary>
    public override object Serialize()
    {
        var token = (string)base.Serialize();
        // Terminated even with nothing to reveal: the payload still holds the digests.
        return _disclosable ? SdJwtLib.BuildSdJwtPresentation(token, _disclosures) : token;
    }

    /// <summary>The disclosures this token still carries.</summary>
    public List<DecodedDisclosure> DecodedDisclosures() => SdJwtLib.DecodeDisclosures(_disclosures);

    /// <summary>
    /// The same issuer-signed JWT carrying only <paramref name="selectedDisclosures"/>, parsed as a new credential.
    /// Nothing is verified.
    /// </summary>
    public JoseCredential Present(IEnumerable<string>? selectedDisclosures)
    {
        if (Signature.Length == 0)
        {
            throw new InvalidOperationException("cannot present an unsigned credential");
        }
        if (!_disclosable)
        {
            throw new InvalidOperationException("credential carries no disclosures; nothing to present selectively");
        }
        return ParseJoseCredential(
            SdJwtLib.BuildSdJwtPresentation(SigningInput + "." + Signature, selectedDisclosures ?? []));
    }

    public override string GetType() => TypeJose;

    private protected override void ExecuteOptions(CredentialOptions options) =>
        CredentialHelper.RunChecks(Document, options, () =>
        {
            VerifySignature(options);
            // exp and nbf bound the signature, so they belong to this check, not to the optional window.
            JwtClaims.CheckTimeClaims(JsonSerializer.SerializeToElement(Document, GoShape.Deep), options.Leeway);
        });

    internal static bool IsCredentialTyp(string typ) =>
        typ is TypeVcJwt or "application/" + TypeVcJwt or TypeVcSdJwt or "application/" + TypeVcSdJwt;

    /// <summary>An _sd member at any depth, or a {"...": digest} array element.</summary>
    internal static bool CarriesSdMachinery(object? value) => value switch
    {
        IDictionary<string, object?> map => map.ContainsKey("_sd") || map.Values.Any(CarriesSdMachinery),
        IEnumerable<object?> list => list.Any(item =>
            (item is IDictionary<string, object?> { Count: 1 } e && e.ContainsKey("...")) || CarriesSdMachinery(item)),
        _ => false,
    };

    private static Dictionary<string, object?> DecodePart(string segment, string what)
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

    private static void RequireV2Context(object? context)
    {
        var first = Vcdm.FirstContext(context);
        if (first != Vcdm.ContextV2)
        {
            throw new ArgumentException(
                $"credential must name \"{Vcdm.ContextV2}\" first in @context, got \"{first}\"");
        }
    }

    private static void RequireJoseCredential(CredentialData credential)
    {
        CredentialHelper.RequireCredentialProperties(credential);
        RequireV2Context(credential["@context"]);
        if (!Vcdm.HasType(credential["type"], "VerifiableCredential"))
        {
            throw new ArgumentException("credential type must include VerifiableCredential");
        }
    }

    // Everything outside credentialSubject is metadata a verifier decides on, so none of it may be withheld.
    private static void RequireDisclosableOnlyInSubject(Dictionary<string, object?> payload, bool subjectMayDisclose)
    {
        if (payload.ContainsKey("_sd"))
        {
            throw new ArgumentException(
                "the payload carries _sd at the root; selective disclosure belongs to claims inside credentialSubject");
        }
        foreach (var (name, value) in payload)
        {
            if (name == Subject && subjectMayDisclose) continue;
            if (CarriesSdMachinery(value))
            {
                throw new ArgumentException(
                    $"selective disclosure is not permitted in \"{name}\"; only claims inside {Subject} may be withheld");
            }
        }
    }

    private static void RequireSecuredClaimsSigned(string typ, Dictionary<string, object?> signed,
        Dictionary<string, object?> reconstructed)
    {
        foreach (var claim in SecuredClaims)
        {
            if (!signed.ContainsKey(claim) && reconstructed.ContainsKey(claim))
            {
                throw new ArgumentException(
                    $"invalid {typ} payload: \"{claim}\" was selectively disclosed; a verifier decides on it, so it must be part of the signed payload");
            }
        }
    }
}
