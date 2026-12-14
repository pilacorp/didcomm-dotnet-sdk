using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using JsonMapType = Pila.CredentialSdk.DidComm.Credential.Common.JsonMap.JsonMap;

namespace Pila.CredentialSdk.DidComm.Credential.Vp;

/// <summary>
/// Package-level configuration for presentations. Mirrors Go credential/vp Init.
/// </summary>
public static class PresentationConfig
{
    public static string BaseUrl { get; private set; } = "https://api.ndadid.vn/api/v1/did";

    public static void Init(string baseUrl)
    {
        if (!string.IsNullOrEmpty(baseUrl))
        {
            BaseUrl = baseUrl;
        }
    }
}

/// <summary>
/// Presentation data in JSON form (suitable for both JWT and JSON-LD presentations).
/// Equivalent to Go's type PresentationData jsonmap.JSONMap.
/// </summary>
public class PresentationData : JsonMapType
{
}

/// <summary>
/// Structured contents of a Verifiable Presentation.
/// </summary>
public class PresentationContents
{
    public List<object> Context { get; set; } = new();
    public string Id { get; set; } = string.Empty;
    public List<string> Types { get; set; } = new();
    public string Holder { get; set; } = string.Empty;

    /// <summary>A Local time keeps its offset; any other kind is read as UTC.</summary>
    public DateTime ValidFrom { get; set; }

    public DateTime ValidUntil { get; set; }

    /// <summary>
    /// <see cref="ValidFrom"/> with an offset of its own, as Go's time.Time in any zone: written as RFC 3339 with that
    /// offset. When set, it is used and <see cref="ValidFrom"/> is not; the instant 0001-01-01T00:00:00Z means none.
    /// </summary>
    public DateTimeOffset? ValidFromAt { get; set; }

    /// <summary>As <see cref="ValidFromAt"/>, for <see cref="ValidUntil"/>.</summary>
    public DateTimeOffset? ValidUntilAt { get; set; }

    /// <summary>Embedded credentials (already-signed ICredential instances).</summary>
    public List<ICredential> VerifiableCredentials { get; set; } = new();
}

/// <summary>Interface for Verifiable Presentations.</summary>
public interface IPresentation
{
    /// <summary>Verifies the proof or signature, plus whatever the options ask for. Throws when a check fails.</summary>
    void Verify(params PresentationOpt[] opts);

    /// <summary>The JSON object (JSON-LD) or the token string.</summary>
    object Serialize();

    /// <summary>The document as JSON bytes (VC 1.1 JWT: the vp claim; vp+jwt: the payload).</summary>
    byte[] GetContents();

    /// <summary>"JSON", "JWT" or "JOSE".</summary>
    string GetType();

    /// <summary>The value at a dot path through objects; null when absent. Arrays are not indexed.</summary>
    object? ExtractField(string path);
}

/// <summary>Presentation option function type.</summary>
public delegate void PresentationOpt(PresentationOptions options);

/// <summary>Configuration options for presentation processing.</summary>
public class PresentationOptions
{
    public bool IsValidateVC { get; set; }

    /// <summary>Forwarded to every embedded credential's Verify when IsValidateVC is set.</summary>
    public List<CredentialOpt> VcOpts { get; set; } = new();

    public bool IsVerifyProof { get; set; }
    public bool IsCheckExpiration { get; set; }
    public TimeSpan Leeway { get; set; }
    public string DidBaseUrl { get; set; } = PresentationConfig.BaseUrl;
    public string VerificationMethodKey { get; set; } = string.Empty;
    public IDidDocumentResolver? Resolver { get; set; }
    public bool IsOffline { get; set; }
    public string ProofVerificationMethod { get; set; } = string.Empty;

    // Signing: written into proof.challenge / proof.domain (JSON-LD) or nonce / aud (JWT).
    public string Challenge { get; set; } = string.Empty;
    public string Domain { get; set; } = string.Empty;

    // Verifying: every checked proof must carry exactly these values.
    public string ExpectedChallenge { get; set; } = string.Empty;
    public string ExpectedDomain { get; set; } = string.Empty;
    public bool RequireAudience { get; set; }

    /// <summary>Allow re-signing an already-signed JWT or vp+jwt.</summary>
    public bool IsReplaceProof { get; set; }

    internal IDidDocumentResolver RequireResolver(string operation = "verification") =>
        Resolver ?? (IsOffline
            ? throw new InvalidOperationException(
                $"offline {operation} requires an injected resolver (use PresentationOpts.WithResolver)")
            : new VerificationMethodResolver(DidBaseUrl));
}

/// <summary>Helper functions for creating presentation options.</summary>
public static class PresentationOpts
{
    /// <summary>
    /// Verifies every embedded credential; extra vc options are forwarded to each
    /// credential's Verify after the presentation's resolver and leeway.
    /// </summary>
    public static PresentationOpt WithVCValidation(params CredentialOpt[] opts) => o =>
    {
        o.IsValidateVC = true;
        o.VcOpts.AddRange(opts);
    };

    public static PresentationOpt WithBaseUrl(string baseUrl) => o => o.DidBaseUrl = baseUrl;

    /// <summary>
    /// Pins the verification method to sign with. JSON-LD: pass it to the signing call. JWT and vp+jwt: pass it to
    /// the constructor. An empty value is ignored.
    /// </summary>
    public static PresentationOpt WithVerificationMethodKey(string key) => o =>
    {
        if (!string.IsNullOrEmpty(key)) o.VerificationMethodKey = key;
    };

    public static PresentationOpt WithVerifyProof() => o => o.IsVerifyProof = true;

    /// <summary>Checks validFrom/validUntil (and, for a VC 1.1 JWT, exp/nbf).</summary>
    public static PresentationOpt WithCheckExpiration() => o => o.IsCheckExpiration = true;

    /// <summary>Widens every current-time check on both sides. Negative counts as zero.</summary>
    public static PresentationOpt WithLeeway(TimeSpan leeway) =>
        o => o.Leeway = leeway > TimeSpan.Zero ? leeway : TimeSpan.Zero;

    public static PresentationOpt WithResolver(IDidDocumentResolver resolver) => o => o.Resolver = resolver;

    public static PresentationOpt WithOffline() => o => o.IsOffline = true;

    public static PresentationOpt WithProofVerificationMethod(string vm) => o => o.ProofVerificationMethod = vm;

    public static PresentationOpt WithChallenge(string challenge) => o => o.Challenge = challenge ?? "";

    public static PresentationOpt WithDomain(string domain) => o => o.Domain = domain ?? "";

    /// <summary>Allows a JWT or vp+jwt signing call to replace an existing signature. JSON-LD refuses it.</summary>
    public static PresentationOpt WithReplaceProof() => o => o.IsReplaceProof = true;

    // WithExpected* / WithRequireAudience imply proof verification: the value is
    // only trustworthy on a verified proof (Go parity).
    public static PresentationOpt WithExpectedChallenge(string challenge) => o =>
    {
        o.ExpectedChallenge = challenge ?? "";
        o.IsVerifyProof = true;
    };

    public static PresentationOpt WithExpectedDomain(string domain) => o =>
    {
        o.ExpectedDomain = domain ?? "";
        o.IsVerifyProof = true;
    };

    public static PresentationOpt WithRequireAudience() => o =>
    {
        o.RequireAudience = true;
        o.IsVerifyProof = true;
    };
}

/// <summary>Static helpers for presentations (option resolution + parsing).</summary>
public static class Presentation
{
    /// <summary>
    /// Thrown when WithRequireAudience is set without WithExpectedDomain. The
    /// option asks for the presentation to be bound to this verifier, which takes
    /// both halves: the claim in the presentation, and the identity of whoever is
    /// reading it.
    /// </summary>
    public const string ErrAudienceUnbound = "WithRequireAudience needs WithExpectedDomain";

    public static PresentationOptions GetOptions(params PresentationOpt[] opts)
    {
        var options = new PresentationOptions();
        foreach (var opt in opts)
        {
            opt(options);
        }
        return options;
    }

    /// <summary>
    /// Parses a JSON-LD presentation, a vp+jwt or a VC 1.1 JWT presentation.
    /// </summary>
    public static IPresentation ParsePresentation(byte[] rawPresentation, params PresentationOpt[] opts)
    {
        if (rawPresentation == null || rawPresentation.Length == 0)
        {
            throw new ArgumentException("presentation is empty");
        }

        if (CredentialHelper.TryParseObject(rawPresentation, GoShape.JsonLdMaxDepth) != null)
        {
            return JsonPresentation.ParseJsonPresentation(rawPresentation, opts);
        }

        var text = Encoding.UTF8.GetString(rawPresentation).Trim('"').Trim();
        if (IsJwtPresentation(text))
        {
            return Vc.Credential.HeaderTyp(text) is { } typ && JosePresentation.IsPresentationTyp(typ)
                ? JosePresentation.ParseJosePresentation(text, opts)
                : JwtPresentation.ParseJwtPresentation(text, opts);
        }

        var tilde = text.Trim('"').IndexOf('~');
        if (tilde >= 0 && IsJwtPresentation(text.Trim('"')[..tilde]))
        {
            throw new ArgumentException(
                "presentation carries SD-JWT disclosures, which are not supported for presentations");
        }

        throw new ArgumentException("failed to parse presentation");
    }

    /// <summary>Parses with embedded credential validation and proof verification.</summary>
    public static IPresentation ParsePresentationWithValidation(byte[] rawPresentation)
    {
        return ParsePresentation(rawPresentation,
            PresentationOpts.WithVCValidation(), PresentationOpts.WithVerifyProof());
    }

    internal static bool IsJwtPresentation(string value) => Vc.Credential.IsJwt(value.Trim('"'));
}
