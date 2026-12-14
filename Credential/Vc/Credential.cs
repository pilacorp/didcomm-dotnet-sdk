using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using System.Text.Json;
using System.Text.RegularExpressions;
using Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;
using Pila.CredentialSdk.DidComm.Credential.Common.SdJwt;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using JsonMapType = Pila.CredentialSdk.DidComm.Credential.Common.JsonMap.JsonMap;
using SdJwtLib = Pila.CredentialSdk.DidComm.Credential.Common.SdJwt.SdJwt;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Vc;

/// <summary>
/// Package-level configuration for credentials.
/// </summary>
public static class CredentialConfig
{
    /// <summary>
    /// Base URL for DID resolution.
    /// </summary>
    public static string BaseUrl { get; private set; } = "https://api.ndadid.vn/api/v1/did";

    /// <summary>
    /// Initializes the package with a base URL. An empty value is ignored.
    /// </summary>
    public static void Init(string baseUrl)
    {
        if (!string.IsNullOrEmpty(baseUrl))
        {
            BaseUrl = baseUrl;
        }
    }
}

/// <summary>
/// Represents credential data in JSON format (suitable for both JWT and JSON credentials).
/// Equivalent to Go's type CredentialData jsonmap.JSONMap
/// </summary>
public class CredentialData : JsonMapType
{
}

/// <summary>
/// Represents the structured contents of a Verifiable Credential.
/// </summary>
public class CredentialContents
{
    /// <summary>
    /// JSON-LD contexts
    /// </summary>
    public List<object> Context { get; set; } = new();

    /// <summary>
    /// Credential identifier
    /// </summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>
    /// Credential types
    /// </summary>
    public List<string> Types { get; set; } = new();

    /// <summary>
    /// Issuer identifier
    /// </summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>
    /// Start of the validity window. A Local time keeps its offset; any other kind is read as UTC.
    /// </summary>
    public DateTime ValidFrom { get; set; }

    /// <summary>
    /// End of the validity window, written like <see cref="ValidFrom"/>.
    /// </summary>
    public DateTime ValidUntil { get; set; }

    /// <summary>
    /// <see cref="ValidFrom"/> with an offset of its own, as Go's time.Time in any zone: written as RFC 3339 with that
    /// offset. When set, it is used and <see cref="ValidFrom"/> is not; the instant 0001-01-01T00:00:00Z means none.
    /// </summary>
    public DateTimeOffset? ValidFromAt { get; set; }

    /// <summary>As <see cref="ValidFromAt"/>, for <see cref="ValidUntil"/>.</summary>
    public DateTimeOffset? ValidUntilAt { get; set; }

    /// <summary>
    /// Credential status entries
    /// </summary>
    public List<Status> CredentialStatus { get; set; } = new();

    /// <summary>
    /// Credential subjects
    /// </summary>
    public List<Subject> Subject { get; set; } = new();

    /// <summary>
    /// Credential schemas
    /// </summary>
    public List<Schema> Schemas { get; set; } = new();

    /// <summary>
    /// Terms of use policies
    /// </summary>
    public List<TermsOfUse> TermsOfUse { get; set; } = new();
}

/// <summary>
/// Represents the credentialStatus field as per W3C Verifiable Credentials.
/// </summary>
public class Status
{
    [Newtonsoft.Json.JsonProperty("id", NullValueHandling = Newtonsoft.Json.NullValueHandling.Ignore)]
    public string? Id { get; set; }

    [Newtonsoft.Json.JsonProperty("type")]
    public string Type { get; set; } = string.Empty;

    [Newtonsoft.Json.JsonProperty("statusPurpose", NullValueHandling = Newtonsoft.Json.NullValueHandling.Ignore)]
    public string? StatusPurpose { get; set; }

    [Newtonsoft.Json.JsonProperty("statusListIndex", NullValueHandling = Newtonsoft.Json.NullValueHandling.Ignore)]
    public string? StatusListIndex { get; set; }

    [Newtonsoft.Json.JsonProperty("statusListCredential", NullValueHandling = Newtonsoft.Json.NullValueHandling.Ignore)]
    public string? StatusListCredential { get; set; }
}

/// <summary>
/// Represents the credentialSubject field.
/// </summary>
public class Subject
{
    /// <summary>
    /// Subject identifier
    /// </summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>
    /// Additional subject data
    /// </summary>
    public Dictionary<string, object> CustomFields { get; set; } = new();

    /// <summary>
    /// Splits a subject object into its id (which must be a string) and the other members (Go SubjectFromJSON).
    /// </summary>
    public static Subject FromJson(IReadOnlyDictionary<string, object> subject)
    {
        var rest = new Dictionary<string, object>(subject);
        var id = "";
        if (rest.Remove("id", out var raw))
        {
            id = raw switch
            {
                string s => s,
                JsonElement { ValueKind: JsonValueKind.String } e => e.GetString()!,
                _ => throw new ArgumentException("failed to parse subject id: field \"id\" must be a string"),
            };
        }
        return new Subject { Id = id, CustomFields = rest };
    }
}

/// <summary>
/// Represents a credential schema with an ID and type.
/// </summary>
public class Schema
{
    /// <summary>
    /// Schema identifier
    /// </summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>
    /// Schema type
    /// </summary>
    public string Type { get; set; } = string.Empty;
}

/// <summary>
/// A termsOfUse entry. Type is required.
/// </summary>
public class TermsOfUse
{
    public string Id { get; set; } = string.Empty;

    public string Type { get; set; } = string.Empty;
}

/// <summary>
/// What a consumer does with any credential: verify, read and output. Signing and selective disclosure live on the
/// concrete types.
/// </summary>
public interface ICredential
{
    /// <summary>
    /// Verifies the proof or signature, plus whatever the options ask for. Throws when a check fails.
    /// </summary>
    void Verify(params CredentialOpt[] opts);

    /// <summary>
    /// The JSON object (JSON-LD, ecdsa-sd-2023) or the token string (JWT, JOSE).
    /// </summary>
    object Serialize();

    /// <summary>
    /// Lowercase hex SHA-256 identifying the signed credential.
    /// </summary>
    string Hash();

    /// <summary>
    /// The credential document as JSON bytes (for a token: the document it secures, not the token).
    /// </summary>
    byte[] GetContents();

    /// <summary>
    /// "JSON", "JWT" or "JOSE".
    /// </summary>
    string GetType();

    /// <summary>
    /// The value at a dot path through objects; null when absent. There is no array syntax.
    /// </summary>
    object? ExtractField(string path);
}

/// <summary>
/// Credential option function type.
/// </summary>
public delegate void CredentialOpt(CredentialOptions options);

/// <summary>
/// Configuration options for credential processing.
/// </summary>
public class CredentialOptions
{
    public bool IsValidateSchema { get; set; }
    public Func<string, byte[]>? SchemaLoader { get; set; }

    /// <summary>
    /// A <c>$ref</c> inside a schema from <see cref="SchemaLoader"/> reaches public http(s) addresses only. Off by
    /// default: Go reads whatever the reference names, a file included.
    /// </summary>
    public bool SchemaRefsPublicOnly { get; set; }
    public bool IsVerifyProof { get; set; }
    public bool IsCheckExpiration { get; set; }
    public TimeSpan Leeway { get; set; }
    public bool IsCheckRevocation { get; set; }

    /// <summary>Fetches status lists; null uses the default guarded HTTP client.</summary>
    public StatusListClient? StatusListClient { get; set; }

    /// <summary>When set, only the JSON-LD proof naming this verification method is verified.</summary>
    public string? ProofVerificationMethod { get; set; }

    /// <summary>
    /// DID base URL for credential processing.
    /// </summary>
    public string DidBaseUrl { get; set; } = CredentialConfig.BaseUrl;

    /// <summary>
    /// The verification method to sign with ("key-2", "#key-2" or a full DID URL). Empty selects the issuer's only
    /// method, else the latest active one in assertionMethod.
    /// </summary>
    public string VerificationMethodKey { get; set; } = "";

    /// <summary>
    /// Optional DID document resolver used when adding proofs or verifying.
    /// When set, DID documents are resolved through it instead of HTTP.
    /// </summary>
    public IDidDocumentResolver? Resolver { get; set; }

    /// <summary>
    /// Offline mode. When true, DID resolution never touches the network: a
    /// <see cref="Resolver"/> must be supplied.
    /// </summary>
    public bool IsOffline { get; set; }

    /// <summary>
    /// Allow re-signing an already-signed JWT or vc+jwt. A new signature changes
    /// <c>Hash()</c> (and anything anchored on it), so overwrite is refused by default.
    /// </summary>
    public bool IsReplaceProof { get; set; }

    public List<string> SdDisclosures { get; set; } = new();
    public List<string> SdSelectivePaths { get; set; } = new();
    public string SdHashAlgorithm { get; set; } = "";
    public bool SdShuffle { get; set; }
    public List<DecoyConfig> SdDecoys { get; set; } = new();

    internal bool HasSdOptions => SdDisclosures.Count > 0 || SdSelectivePaths.Count > 0 || SdHashAlgorithm.Length > 0
                                  || SdShuffle || SdDecoys.Count > 0;

    internal IDidDocumentResolver RequireResolver(string operation = "verification") =>
        Resolver ?? (IsOffline
            ? throw new InvalidOperationException(
                $"offline {operation} requires an injected resolver (use CredentialOpts.WithResolver)")
            : new VerificationMethodResolver(DidBaseUrl));
}

/// <summary>
/// Helper functions for creating credential options.
/// </summary>
public static class CredentialOpts
{
    /// <summary>
    /// Sets the DID base URL for credential processing.
    /// </summary>
    public static CredentialOpt WithBaseUrl(string baseUrl) => o => o.DidBaseUrl = baseUrl;

    /// <summary>
    /// Pins the verification method to sign with. JSON-LD: pass it to the signing call. JWT and vc+jwt: pass it to
    /// the constructor. An empty value is ignored.
    /// </summary>
    public static CredentialOpt WithVerificationMethodKey(string key) => o =>
    {
        if (!string.IsNullOrEmpty(key)) o.VerificationMethodKey = key;
    };

    /// <summary>
    /// Validates the whole document against every credentialSchema. Without <see cref="WithSchemaLoader"/> the schema
    /// id is loaded as Go loads it: any http(s) host or a <c>file://</c> path, so use a loader for untrusted input.
    /// </summary>
    public static CredentialOpt WithSchemaValidation() => o => o.IsValidateSchema = true;

    /// <summary>
    /// Supplies the schema bytes for a credentialSchema id (instead of fetching the id). A <c>$ref</c> in what it
    /// supplies is read as Go reads it, from any host or from a file; see <see cref="WithSchemaRefsPublicOnly"/>.
    /// </summary>
    public static CredentialOpt WithSchemaLoader(Func<string, byte[]> loader) => o =>
    {
        if (loader != null) o.SchemaLoader = loader;
    };

    /// <summary>
    /// With <see cref="WithSchemaLoader"/>: a <c>$ref</c> in the schemas it supplies reaches public http(s)
    /// addresses only, never a file or a private host (Go would read them).
    /// </summary>
    public static CredentialOpt WithSchemaRefsPublicOnly() => o => o.SchemaRefsPublicOnly = true;

    /// <summary>
    /// Enables proof verification during credential parsing.
    /// </summary>
    public static CredentialOpt WithVerifyProof() => o => o.IsVerifyProof = true;

    /// <summary>Checks validFrom/validUntil (and, for a VC 1.1 JWT, exp/nbf).</summary>
    public static CredentialOpt WithCheckExpiration() => o => o.IsCheckExpiration = true;

    /// <summary>Widens every current-time check on both sides. Negative counts as zero.</summary>
    public static CredentialOpt WithLeeway(TimeSpan leeway) =>
        o => o.Leeway = leeway > TimeSpan.Zero ? leeway : TimeSpan.Zero;

    /// <summary>Looks the credential up in its status list.</summary>
    public static CredentialOpt WithCheckRevocation() => o => o.IsCheckRevocation = true;

    /// <summary>Replaces the HTTP client used for the revocation check.</summary>
    public static CredentialOpt WithStatusListClient(StatusListClient client) => o => o.StatusListClient = client;

    /// <summary>Verifies only the JSON-LD proof bound to this verification method.</summary>
    public static CredentialOpt WithProofVerificationMethod(string verificationMethod) =>
        o => o.ProofVerificationMethod = verificationMethod;

    public static CredentialOpt WithResolver(IDidDocumentResolver resolver) => o => o.Resolver = resolver;

    /// <summary>
    /// Enables offline mode: no network DID resolution is attempted, so a
    /// resolver must be injected via <see cref="WithResolver"/>.
    /// </summary>
    public static CredentialOpt WithOffline() => o => o.IsOffline = true;

    /// <summary>
    /// Allows a JWT or vc+jwt signing call to replace an existing signature (refused by default
    /// because it changes <c>Hash()</c>). JSON-LD signing refuses the option.
    /// </summary>
    public static CredentialOpt WithReplaceProof() => o => o.IsReplaceProof = true;

    /// <summary>Disclosures the caller built against digests it put in the contents (vc+sd-jwt issuance).</summary>
    public static CredentialOpt WithSdDisclosures(IEnumerable<string> disclosures) =>
        o => o.SdDisclosures = disclosures.ToList();

    /// <summary>Claims to make selectively disclosable, e.g. "credentialSubject.emails[1]" (vc+sd-jwt issuance).</summary>
    public static CredentialOpt WithSdSelectivePaths(params string[] paths) => o => o.SdSelectivePaths = paths.ToList();

    /// <summary>sha-256 (default), sha-384 or sha-512.</summary>
    public static CredentialOpt WithSdHashAlgorithm(string algorithm) => o => o.SdHashAlgorithm = algorithm ?? "";

    /// <summary>Shuffles every _sd array.</summary>
    public static CredentialOpt WithSdShuffle(bool enabled = true) => o => o.SdShuffle = enabled;

    /// <summary>Adds decoy digests inside credentialSubject.</summary>
    public static CredentialOpt WithSdDecoyDigests(params DecoyConfig[] decoys) => o => o.SdDecoys = decoys.ToList();
}

/// <summary>
/// Helper functions for credential operations.
/// </summary>
public static class Credential
{
    /// <summary>
    /// Gets credential options from option functions.
    /// </summary>
    public static CredentialOptions GetOptions(params CredentialOpt[] opts)
    {
        var options = new CredentialOptions();
        foreach (var opt in opts)
        {
            opt(options);
        }
        return options;
    }

    /// <summary>
    /// Parses a JSON-LD credential, an EnvelopedVerifiableCredential, a VC 1.1 JWT, a vc+jwt or a vc+sd-jwt.
    /// </summary>
    public static ICredential ParseCredential(byte[] rawCredential, params CredentialOpt[] opts)
    {
        if (rawCredential == null || rawCredential.Length == 0)
        {
            throw new ArgumentException("JSON string is empty");
        }

        if (CredentialHelper.TryParseObject(rawCredential, GoShape.JsonLdMaxDepth) is { } document)
        {
            // VCDM 2.0 §4.13 pairs the data: URI with the type; unwrapping on the id alone would let any JSON be
            // read as whatever its id points at.
            if (document.GetValueOrDefault("id") is string id)
            {
                foreach (var media in new[] { JoseCredential.TypeVcJwt, JoseCredential.TypeVcSdJwt })
                {
                    var prefix = $"data:application/{media},";
                    if (!id.StartsWith(prefix, StringComparison.Ordinal)) continue;
                    if (!Vcdm.HasType(document.GetValueOrDefault("type"), JoseCredential.TypeEnvelopedVc))
                    {
                        throw new ArgumentException(
                            $"credential carries a {prefix} id but its type is not {JoseCredential.TypeEnvelopedVc}");
                    }
                    // The JOSE parser, not this one: one level, and never a VC 1.1 JWT.
                    return JoseCredential.ParseJoseCredential(id[prefix.Length..], opts);
                }
            }
            return JsonCredential.ParseJsonCredential(rawCredential, opts);
        }

        var text = Encoding.UTF8.GetString(rawCredential).Trim('"').Trim();
        var isSdJwt = SdJwtLib.IsSdJwt(text);
        if (!isSdJwt && !IsJwt(text.Trim('"')))
        {
            throw new ArgumentException("failed to parse credential: not a valid JSON, SD-JWT, or JWT credential");
        }

        var typ = HeaderTyp(isSdJwt ? text[..text.IndexOf('~')] : text);
        if (typ != null)
        {
            if (typ.EndsWith("+sd-jwt", StringComparison.Ordinal) && !JoseCredential.IsCredentialTyp(typ))
            {
                throw new ArgumentException(
                    $"failed to parse credential: unsupported SD-JWT typ \"{typ}\": only vc+sd-jwt is read");
            }
            if (JoseCredential.IsCredentialTyp(typ))
            {
                return JoseCredential.ParseJoseCredential(text, opts);
            }
        }
        return JwtCredential.ParseJwtCredential(text, opts);
    }

    /// <summary>
    /// Parses a credential with schema validation and proof verification.
    /// </summary>
    public static ICredential ParseCredentialWithValidation(byte[] rawCredential)
    {
        return ParseCredential(rawCredential, CredentialOpts.WithSchemaValidation(), CredentialOpts.WithVerifyProof());
    }

    private static readonly Regex CompactJws = new(@"\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z");

    internal static bool IsJwt(string value) => CompactJws.IsMatch(value);

    // null when the header cannot be read: the VC 1.1 parser then reports the problem.
    internal static string? HeaderTyp(string jwt)
    {
        try
        {
            using var header = JsonDocument.Parse(U.RawUrlDecode(jwt[..jwt.IndexOf('.')]));
            return header.RootElement.ValueKind == JsonValueKind.Object
                   && header.RootElement.TryGetProperty("typ", out var typ) && typ.ValueKind == JsonValueKind.String
                ? typ.GetString()
                : null;
        }
        catch (Exception e) when (e is FormatException or JsonException or ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}
