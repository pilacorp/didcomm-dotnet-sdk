using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Serialization;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;

namespace Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

/// <summary>
/// Resolves verification methods from DID documents.
/// </summary>
public class VerificationMethodResolver : IDidDocumentResolver
{
    // SSRF response-size cap: a DID document is small; refuse oversized bodies.
    private const int MaxResponseBytes = 1 * 1024 * 1024;

    // Auto-redirects are off so a resolver response cannot bounce the client onto an internal host.
    private static readonly HttpClient DefaultHttpClient =
        new(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(10) };

    private readonly string _baseUrl;
    private readonly bool _allowPrivateHosts;
    private readonly HttpClient _httpClient;

    /// <param name="httpClient">Replaces the default transport (10 s timeout, no redirects); null keeps it.</param>
    public VerificationMethodResolver(string baseUrl, bool allowPrivateHosts = false, HttpClient? httpClient = null)
    {
        _baseUrl = baseUrl;
        _allowPrivateHosts = allowPrivateHosts;
        _httpClient = httpClient ?? DefaultHttpClient;
    }

    /// <summary>
    /// Synchronous DID document resolution (<see cref="IDidDocumentResolver"/>).
    /// </summary>
    public DidDocument ResolveDocument(string did) =>
        ResolveToDocAsync(did).GetAwaiter().GetResult();

    /// <summary>
    /// Gets the public key in hex format for a given verification method URL.
    /// </summary>
    public async Task<string> GetPublicKeyAsync(string verificationMethodUrl)
    {
        // Extract DID from verification method URL
        var parts = verificationMethodUrl.Split('#');
        if (parts.Length == 0 || string.IsNullOrEmpty(parts[0]))
        {
            throw new ArgumentException($"Invalid verification method URL, could not extract DID: {verificationMethodUrl}");
        }

        var did = parts[0];

        // Resolve DID document
        var doc = await ResolveToDocAsync(did);

        // Find matching verification method
        foreach (var vm in doc.VerificationMethod ?? [])
        {
            if (vm.Id == verificationMethodUrl)
            {
                // Format publicKeyHex
                if (!string.IsNullOrEmpty(vm.PublicKeyHex))
                {
                    return Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.RemoveHexPrefix(vm.PublicKeyHex);
                }

                // Format publicKeyJwk
                if (vm.PublicKeyJwk != null)
                {
                    // Convert JWK to hex format
                    return JwkToHex(vm.PublicKeyJwk);
                }

                throw new InvalidOperationException($"No public key found in verification method '{verificationMethodUrl}'");
            }
        }

        throw new InvalidOperationException($"Verification method '{verificationMethodUrl}' not found in DID document");
    }

    public Task<VerificationMethodEntry> FindVerificationMethodAsync(string verificationMethodUrl)
    {
        var parts = verificationMethodUrl.Split('#');
        if (parts.Length == 0 || string.IsNullOrEmpty(parts[0]))
        {
            throw new ArgumentException($"Invalid verification method URL: {verificationMethodUrl}");
        }
        return FindInDocAsync(parts[0], verificationMethodUrl);
    }

    public Task<DidDocument> ResolveDocumentAsync(string did) => ResolveToDocAsync(did);

    public Task<ECPublicKeyParameters> EcPublicKeyFromEntryAsync(VerificationMethodEntry vm) =>
        Task.FromResult(VerificationMethodMaterial.EcPublicKeyFromEntry(vm));

    private async Task<VerificationMethodEntry> FindInDocAsync(string did, string verificationMethodUrl)
    {
        var doc = await ResolveToDocAsync(did);
        foreach (var vm in doc.VerificationMethod ?? [])
        {
            if (vm.Id == verificationMethodUrl)
            {
                return vm;
            }
        }
        throw new InvalidOperationException($"Verification method '{verificationMethodUrl}' not found in DID document");
    }

    /// <summary>
    /// Gets the default public key for an issuer DID.
    /// </summary>
    public async Task<string> GetDefaultPublicKeyAsync(string issuer)
    {
        // Resolve DID document
        var doc = await ResolveToDocAsync(issuer);

        if (doc.VerificationMethod?.Count > 0)
        {
            var vm = doc.VerificationMethod[0];

            // Format publicKeyHex
            if (!string.IsNullOrEmpty(vm.PublicKeyHex))
            {
                return Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.RemoveHexPrefix(vm.PublicKeyHex);
            }

            // Format publicKeyJwk
            if (vm.PublicKeyJwk != null)
            {
                // Convert JWK to hex format
                return JwkToHex(vm.PublicKeyJwk);
            }

            throw new InvalidOperationException($"No public key found in verification method for DID '{issuer}'");
        }

        throw new InvalidOperationException($"Verification method not found in DID '{issuer}' document");
    }

    /// <summary>
    /// Resolves a DID to its document.
    /// </summary>
    private async Task<DidDocument> ResolveToDocAsync(string did)
    {
        if (string.IsNullOrEmpty(did))
        {
            throw new InvalidOperationException("did is empty");
        }
        // The DID is escaped into the path, so it cannot alter the host; validate the target before any request.
        var apiUrl = $"{_baseUrl.TrimEnd('/')}/{PathEscape(did)}";
        ResolverGuard.ValidateUrl(apiUrl, _allowPrivateHosts);

        // HttpClient.Timeout stops at the headers under ResponseHeadersRead; one deadline covers the body too.
        using var cts = new CancellationTokenSource(_httpClient.Timeout);
        using var response = await _httpClient.GetAsync(apiUrl, HttpCompletionOption.ResponseHeadersRead, cts.Token)
            .ConfigureAwait(false);
        if (response.StatusCode != System.Net.HttpStatusCode.OK)
        {
            throw new HttpRequestException($"DID resolver API returned non-200 status: {(int)response.StatusCode}");
        }

        // Read and parse response, capping the body size (SSRF/DoS guard).
        if (response.Content.Headers.ContentLength is long len && len > MaxResponseBytes)
        {
            throw new InvalidOperationException($"DID resolver response too large: {len} bytes");
        }
        return DidDocument.Parse(await ReadCappedAsync(response, cts.Token).ConfigureAwait(false));
    }

    // Go url.PathEscape: unlike Uri.EscapeDataString it leaves : @ & = + $ as they are.
    private static string PathEscape(string segment) => Uri.EscapeDataString(segment)
        .Replace("%3A", ":").Replace("%40", "@").Replace("%26", "&")
        .Replace("%3D", "=").Replace("%2B", "+").Replace("%24", "$");

    private static async Task<string> ReadCappedAsync(HttpResponseMessage response, CancellationToken token)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        var buffer = new byte[MaxResponseBytes + 1];
        var total = 0;
        int read;
        while (total < buffer.Length
               && (read = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), token).ConfigureAwait(false)) > 0)
        {
            total += read;
        }
        if (total > MaxResponseBytes)
        {
            throw new InvalidOperationException("DID resolver response exceeds size cap");
        }
        return System.Text.Encoding.UTF8.GetString(buffer, 0, total);
    }

    /// <summary>
    /// Converts a JWK to hex format for secp256k1 keys.
    /// </summary>
    private static string JwkToHex(Jwk jwk)
    {
        if (jwk.Crv != "secp256k1")
        {
            throw new NotSupportedException($"Unsupported curve: {jwk.Crv}");
        }
        var publicKey = VerificationMethodMaterial.EcPublicKeyFromJwk(jwk);
        return Convert.ToHexString(publicKey.Q.GetEncoded(false)).ToLowerInvariant();
    }

    /// <summary>
    /// Verifies if the provided private key matches the public key associated with the given verification method.
    /// </summary>
    public async Task<bool> CheckVerificationMethodAsync(string privateKeyHex, string verificationMethod)
    {
        if (string.IsNullOrEmpty(privateKeyHex) || string.IsNullOrEmpty(verificationMethod))
        {
            throw new ArgumentException("Private key or verification method is empty");
        }

        // Get public key from verification method
        var publicKey = await GetPublicKeyAsync(verificationMethod);

        // Verify key pair
        return EcdsaKeyVerifier.VerifyKeyPairFromHex(Util.Util.RemoveHexPrefix(privateKeyHex), publicKey);
    }

}

/// <summary>
/// Represents a JSON Web Key structure.
/// </summary>
public class Jwk
{
    [JsonPropertyName("kty")]
    public string Kty { get; set; } = string.Empty;

    [JsonPropertyName("crv")]
    public string Crv { get; set; } = string.Empty;

    [JsonPropertyName("x")]
    public string X { get; set; } = string.Empty;

    [JsonPropertyName("y")]
    public string Y { get; set; } = string.Empty;

    /// <summary>RSA modulus, base64url.</summary>
    [JsonPropertyName("n")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? N { get; set; }

    /// <summary>RSA public exponent, base64url.</summary>
    [JsonPropertyName("e")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? E { get; set; }
}

/// <summary>
/// Represents a verification method entry in a DID Document.
/// </summary>
public class VerificationMethodEntry
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("type")]
    public string Type { get; set; } = string.Empty;

    [JsonPropertyName("controller")]
    public string? Controller { get; set; }

    [JsonPropertyName("publicKeyHex")]
    public string? PublicKeyHex { get; set; }

    [JsonPropertyName("publicKeyJwk")]
    public Jwk? PublicKeyJwk { get; set; }

    [JsonPropertyName("publicKeyMultibase")]
    public string? PublicKeyMultibase { get; set; }

    [JsonPropertyName("revoked")]
    public string? Revoked { get; set; }

    [JsonPropertyName("revocationReason")]
    public string? RevocationReason { get; set; }
}

/// <summary>
/// Represents the structure of a resolved DID Document.
/// </summary>
public class DidDocument
{
    [JsonPropertyName("@context")]
    public List<string> Context { get; set; } = new();

    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("verificationMethod")]
    public List<VerificationMethodEntry> VerificationMethod { get; set; } = new();

    [JsonPropertyName("authentication")]
    public List<string>? Authentication { get; set; }

    [JsonPropertyName("assertionMethod")]
    public List<string>? AssertionMethod { get; set; }

    /// <summary>The raw controller: a string or an array of strings (Go types it interface{}).</summary>
    [JsonPropertyName("controller")]
    public JsonElement? ControllerValue { get; set; }

    /// <summary>The controller when it is a single string; null when absent or an array.</summary>
    [JsonIgnore]
    public string? Controller
    {
        get => ControllerValue is { ValueKind: JsonValueKind.String } v ? v.GetString() : null;
        set => ControllerValue = value == null ? null : JsonSerializer.SerializeToElement(value);
    }

    [JsonPropertyName("didDocumentMetadata")]
    public Dictionary<string, object>? DidDocumentMetadata { get; set; }

    private static readonly JsonSerializerOptions ParseOptions = new() { PropertyNameCaseInsensitive = true };

    /// <summary>
    /// Reads a resolved DID document as Go does: @context must be a string array, relationships must be string
    /// references and "revoked" must be an RFC 3339 time. Null members read as empty.
    /// </summary>
    public static DidDocument Parse(string json)
    {
        var doc = JsonSerializer.Deserialize<DidDocument>(json, ParseOptions)
                  ?? throw new InvalidOperationException("Failed to parse DID document JSON");
        doc.Context ??= new();
        doc.Id ??= string.Empty;
        doc.VerificationMethod = (doc.VerificationMethod ?? new()).Select(vm => vm ?? new()).ToList();
        foreach (var vm in doc.VerificationMethod ?? [])
        {
            vm.Id ??= string.Empty;
            vm.Type ??= string.Empty;
            if (vm.Revoked != null && !Util.Rfc3339.TryParse(vm.Revoked, out _))
            {
                throw new InvalidOperationException($"invalid revoked time '{vm.Revoked}' on verification method '{vm.Id}'");
            }
        }
        return doc;
    }
}

