using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Pila.CredentialSdk.DidComm.Credential.Common.Compression;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Vc;

namespace Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;

/// <summary>Top-level wrapper returned by the status list endpoint: {"data": {...vc...}}.</summary>
public sealed class StatusListCredentialResponse
{
    [JsonPropertyName("data")]
    public StatusListCredential Data { get; set; } = new();

    /// <summary>Raw JSON of the "data" object, kept verbatim so the credential's own
    /// DataIntegrity proof can be re-verified without a lossy DTO round-trip.</summary>
    [JsonIgnore]
    public string DataRawJson { get; set; } = "{}";
}

/// <summary>The BitstringStatusListCredential returned by the status list endpoint.</summary>
public sealed class StatusListCredential
{
    [JsonPropertyName("credentialSubject")]
    public StatusListCredentialSubject CredentialSubject { get; set; } = new();

    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("issuer")]
    public string? Issuer { get; set; }

    [JsonPropertyName("@context")]
    public List<string>? Context { get; set; }

    [JsonPropertyName("type")]
    public List<string>? Type { get; set; }

    [JsonPropertyName("proof")]
    public Dictionary<string, JsonElement>? Proof { get; set; }

    [JsonPropertyName("validFrom")]
    public string? ValidFrom { get; set; }

    [JsonPropertyName("validUntil")]
    public string? ValidUntil { get; set; }
}

/// <summary>credentialSubject of the status list credential, holding the encoded bitstring.</summary>
public sealed class StatusListCredentialSubject
{
    [JsonPropertyName("encodedList")]
    public string EncodedList { get; set; } = string.Empty;

    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("statusPurpose")]
    public string StatusPurpose { get; set; } = string.Empty;

    [JsonPropertyName("type")]
    public string? Type { get; set; }
}

/// <summary>
/// Client for BitstringStatusList revocation/suspension checks, mirroring the Go
/// credentialstatus package. The HTTP fetch is injectable so tests run fully
/// offline; the default fetch is Go's: any http(s) host, redirects followed, a
/// 10 s timeout, no size cap.
/// </summary>
public sealed class StatusListClient
{
    // Go's StatusListCredentialResponse.
    private static readonly GoShape ResponseShape = GoShape.Struct(("data", GoShape.Struct(
        ("@context", GoShape.List(GoShape.String)),
        ("credentialSubject", GoShape.Struct(
            ("encodedList", GoShape.String), ("id", GoShape.String), ("statusPurpose", GoShape.String), ("type", GoShape.String))),
        ("id", GoShape.String), ("issuer", GoShape.String), ("proof", GoShape.Map), ("type", GoShape.List(GoShape.String)),
        ("validFrom", GoShape.String), ("validUntil", GoShape.String))));

    // url -> raw JSON body. Injected fetchers bypass the network and the guard entirely.
    private readonly Func<string, string> _fetch;

    internal HttpClient? Transport { get; }

    /// <summary>Largest response body read. Go has no limit, so neither has the default.</summary>
    public int MaxResponseBytes { get; init; } = ResolverGuard.DefaultMaxBytes;

    /// <summary>Largest inflated status list <see cref="FetchAndCheckRevocation"/> reads. Go has no limit, so neither has the default.</summary>
    public int MaxListBytes { get; init; } = ResolverGuard.DefaultMaxBytes;

    /// <summary>
    /// Refuses a response without a "data" object. Off by default: Go reads such a response ("{}", "null") as an
    /// empty list and reports the credential not revoked.
    /// </summary>
    public bool RequireData { get; init; }

    /// <summary>Default client: real HTTP fetch.</summary>
    /// <param name="allowPrivateHosts">
    /// True (the default, as Go's client) reaches any host, loopback and private ones included, and follows redirects.
    /// The URL comes from the credential being verified, so pass false for untrusted credentials: only public
    /// addresses are accepted, for the first request and every redirect. Hand the client to
    /// <c>CredentialOpts.WithStatusListClient</c>.
    /// </param>
    /// <param name="httpClient">
    /// Replaces the default transport (10 s timeout, redirects followed); null keeps it. A client given here keeps
    /// its own redirect policy. With allowPrivateHosts false the default transport dials public addresses only; a client
    /// given here must do so itself (<see cref="ResolverGuard.CreateGuardedHandler"/>), and one that follows redirects
    /// on its own is refused.
    /// </param>
    public StatusListClient(bool allowPrivateHosts = true, HttpClient? httpClient = null)
    {
        var client = Transport = httpClient ?? (allowPrivateHosts ? GoHttp.DefaultClient : GoHttp.StrictClient);
        _fetch = url => ResolverGuard.GetStringAsync(client, url, allowPrivateHosts, httpClient == null,
            MaxResponseBytes, "status list credential").GetAwaiter().GetResult();
    }

    /// <summary>Offline client: the injected fetcher is used instead of the network.</summary>
    public StatusListClient(Func<string, string> fetch)
    {
        _fetch = fetch ?? throw new ArgumentNullException(nameof(fetch));
    }

    /// <summary>
    /// Fetches and parses the status list credential at the given URL, as Go: a response without "data", or with a
    /// null one, parses to an empty credential, whose empty statusPurpose means not revoked.
    /// </summary>
    public StatusListCredentialResponse FetchStatusListCredential(string url)
    {
        if (string.IsNullOrEmpty(url))
        {
            throw new InvalidOperationException("statusListCredential URL is empty");
        }

        var body = _fetch(url);
        var data = ResponseShape.Decode(body)?["data"]?.Deserialize<StatusListCredential>(GoShape.Deep) ?? new();

        var dataRaw = "{}";
        var hasData = false;
        using var doc = GoShape.Parse(body);
        if (doc.RootElement.ValueKind == JsonValueKind.Object)
        {
            foreach (var member in doc.RootElement.EnumerateObject())
            {
                if (GoShape.EqualFold(member.Name, "data") && member.Value.ValueKind == JsonValueKind.Object)
                {
                    dataRaw = member.Value.GetRawText();
                    hasData = true;
                }
            }
        }
        if (RequireData && !hasData)
        {
            throw new InvalidOperationException("status list response missing 'data'");
        }

        return new StatusListCredentialResponse { Data = data, DataRawJson = dataRaw };
    }

    /// <summary>
    /// Fetches the status list credential, optionally verifies its own proof (when a
    /// resolver is supplied — strictly stronger than Go, which never verifies it),
    /// checks the status purpose matches, and returns whether the bit at
    /// <paramref name="position"/> is set.
    /// </summary>
    public bool FetchAndCheckRevocation(
        string url,
        int position,
        string? expectedPurpose = null,
        IDidDocumentResolver? resolver = null)
    {
        var resp = FetchStatusListCredential(url);

        if (resolver != null)
        {
            // Verify the status list credential's own DataIntegrity proof before trusting it.
            var cred = JsonCredential.ParseJsonCredential(Encoding.UTF8.GetBytes(resp.DataRawJson));
            cred.Verify(CredentialOpts.WithResolver(resolver), CredentialOpts.WithOffline());

            // Repeated members merge as in Go: the bits checked must be the ones that were verified.
            using var signed = GoShape.Parse(resp.DataRawJson);
            string Verified(string name) =>
                signed.RootElement.TryGetProperty("credentialSubject", out var subject) && subject.ValueKind == JsonValueKind.Object
                && subject.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";
            if (Verified("encodedList") != resp.Data.CredentialSubject.EncodedList
                || Verified("statusPurpose") != resp.Data.CredentialSubject.StatusPurpose)
            {
                throw new InvalidOperationException("status list response is ambiguous: the verified credential differs from the one read");
            }
        }

        return IsRevoked(position, resp.Data.CredentialSubject, expectedPurpose, MaxListBytes);
    }

    /// <summary>
    /// Returns whether the bit at <paramref name="position"/> (LSB first) is set. Without
    /// <paramref name="expectedPurpose"/> this is Go's IsRevoked: a list whose statusPurpose is not "revocation"
    /// is not decoded and reports false. With it, the list's purpose must equal it, else an error is raised.
    /// </summary>
    public static bool IsRevoked(int position, StatusListCredentialSubject subject, string? expectedPurpose = null,
        int maxListBytes = ResolverGuard.DefaultMaxBytes)
    {
        if (string.IsNullOrEmpty(expectedPurpose))
        {
            if (subject.StatusPurpose != "revocation")
            {
                return false;
            }
        }
        else if (subject.StatusPurpose != expectedPurpose)
        {
            throw new InvalidOperationException(
                $"status purpose mismatch: credential expects '{expectedPurpose}', list is '{subject.StatusPurpose}'");
        }

        var bytes = DecodeList(subject.EncodedList, maxListBytes);
        if (position < 0 || position >= bytes.Length * 8L)
        {
            throw new InvalidOperationException(
                $"position {position} is out of range for bitstring of length {bytes.Length}");
        }
        return ((bytes[position / 8] >> (position % 8)) & 1) == 1;
    }

    /// <summary>gzip + base64url (no padding), mirroring Go's util.CompressToBase64URL.</summary>
    public static string EncodeList(byte[] raw) => Gzip.CompressToBase64Url(raw);

    /// <summary>base64url (no padding) + gzip inflate, refused past <paramref name="maxBytes"/>.</summary>
    public static byte[] DecodeList(string encoded, int maxBytes = ResolverGuard.DefaultMaxBytes)
    {
        try
        {
            return Gzip.DecompressFromBase64Url(encoded ?? "", maxBytes);
        }
        catch (Exception e) when (e is FormatException or InvalidDataException)
        {
            throw new InvalidOperationException($"invalid encodedList: {e.Message}", e);
        }
    }

    /// <summary>
    /// Inflates <paramref name="decompressor"/> to EOF but stops past
    /// <paramref name="max"/> bytes, like Go io.LimitReader(zr, max+1).
    /// </summary>
    internal static byte[] ReadBounded(Stream decompressor, int max, string what)
    {
        using var output = new MemoryStream();
        var buffer = new byte[8192];
        int read;
        while ((read = decompressor.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (output.Length + read > max)
            {
                throw new InvalidOperationException($"{what} inflates past {max} bytes");
            }
            output.Write(buffer, 0, read);
        }
        return output.ToArray();
    }
}
