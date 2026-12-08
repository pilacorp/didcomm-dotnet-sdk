using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Processor;

// Refusals of this SDK. All derive from JsonLdLimitException so entry points can
// surface them even when something wraps them on the way.
public class JsonLdLimitException : InvalidOperationException
{
    public JsonLdLimitException(string message, Exception? inner = null) : base(message, inner) { }
}
/// <summary>Every failed remote @context fetch; the cause is on InnerException only, never in the text.</summary>
public sealed class ContextLoadException : JsonLdLimitException
{
    public ContextLoadException(Exception cause) : base("remote context could not be loaded", cause) { }
}
public sealed class ContextAddressException : JsonLdLimitException { public ContextAddressException() : base("context address is not public") { } }
public sealed class ContextSchemeException : JsonLdLimitException { public ContextSchemeException() : base("context URL is not http or https") { } }
public sealed class ContextRequestsException : JsonLdLimitException { public ContextRequestsException() : base("context fetch made too many requests") { } }
public sealed class ContextOverflowException : JsonLdLimitException { public ContextOverflowException() : base("the operation's context budget is used up") { } }
public sealed class TooManyContextTermsException : JsonLdLimitException { public TooManyContextTermsException(string m) : base(m) { } }
public sealed class ContextTermTooLongException : JsonLdLimitException { public ContextTermTooLongException(string m) : base(m) { } }
/// <summary>ErrBlankNodeWork equivalent: a dataset refused for the URDNA2015 search it would take.</summary>
public sealed class BlankNodeWorkException : JsonLdLimitException { public BlankNodeWorkException(string m) : base(m) { } }

/// <summary>Process-wide, bounded fetcher and cache of remote @context documents (port of Go cachingDocumentLoader).</summary>
public static class ContextFetcher
{
    public const int MaxContextBytes = 1 << 20;
    public const int MaxContextRequests = 16;
    public const int MaxCachedContexts = 64;

    /// <summary>Go's http.Client refuses the 10th redirect of one GET.</summary>
    private const int MaxRedirects = 10;

    /// <summary>Bounds one fetch: all its requests, each body included. Internal so only tests can shorten it.</summary>
    internal static TimeSpan FetchTimeout { get; set; } = TimeSpan.FromSeconds(10);

    // The parsed document: only a body that parsed is cached. Every caller gets its own copy.
    private sealed record Cached(JToken Doc, int Size);

    private static readonly object Gate = new();
    private static readonly Dictionary<string, Cached> Cache = new();
    private static readonly HttpClient DefaultClient = CreatePublicOnlyClient();
    private static HttpClient _client = DefaultClient;

    public static int CacheCount { get { lock (Gate) return Cache.Count; } }

    /// <summary>
    /// Replaces the process-wide HTTP client and empties the cache (tests, or a service behind an egress proxy).
    /// The non-public address refusal lives in the default client, so a client set here drops it; the time,
    /// size, scheme and request limits still apply. null restores the default. A client with AllowAutoRedirect on
    /// follows redirects itself, outside the request count; turn it off to have them counted as Go counts them.
    /// </summary>
    public static void SetHttpClient(HttpClient? client)
    {
        lock (Gate) { _client = client ?? DefaultClient; Cache.Clear(); }
    }

    /// <summary>Loads a remote context: a fresh copy per caller, plus the size of the cached bytes.</summary>
    public static (JToken Doc, int Size) Load(Uri uri)
    {
        var key = uri.OriginalString; // one entry per spelling, as Go keys its cache
        Cached? entry;
        lock (Gate) Cache.TryGetValue(key, out entry);
        if (entry == null)
        {
            try { entry = Fetch(uri); }
            catch (Exception e) { throw new ContextLoadException(e); }
            lock (Gate)
            {
                if (Cache.Count >= MaxCachedContexts) Cache.Remove(Cache.Keys.First()); // evict rather than stop caching
                Cache[key] = entry;
            }
        }
        return (entry.Doc.DeepClone(), entry.Size);
    }

    /// <summary>One bounded, SSRF-guarded fetch of a JSON document, not cached (credential schemas).</summary>
    internal static JToken FetchJson(Uri uri)
    {
        try { return Fetch(uri).Doc; }
        catch (Exception e) { throw new InvalidOperationException("remote document could not be loaded", e); }
    }

    private static Cached Fetch(Uri uri)
    {
        HttpClient client;
        lock (Gate) client = _client;
        if (!IsHttp(uri)) throw new ContextSchemeException();

        using var cts = new CancellationTokenSource(FetchTimeout);
        var current = uri;
        var requested = uri; // the URL of this GET, before any redirect: json-gold resolves an alternate against it
        var redirects = 0;
        for (var requests = 1; ; requests++)
        {
            if (requests > MaxContextRequests) throw new ContextRequestsException();
            using var req = new HttpRequestMessage(HttpMethod.Get, current);
            req.Headers.TryAddWithoutValidation("Accept", "application/ld+json, application/json;q=0.9");
            using var resp = client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).GetAwaiter().GetResult();

            // An alternate is loaded by following it, so it faces the scheme check too, on every response.
            var links = ParseLinkHeader(FirstHeader(resp.Headers, "Link"));
            foreach (var link in links.Where(l => l.Rel == "alternate" && l.Type == JsonLdType)) Resolve(current, link.Target);
            // Go's http.Client follows only these, and refuses the 10th redirect of one GET.
            if (resp.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
                    or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect
                && resp.Headers.Location is { } loc)
            {
                if (++redirects >= MaxRedirects) throw new InvalidOperationException($"stopped after {MaxRedirects} redirects");
                current = Resolve(current, loc.OriginalString);
                continue;
            }
            // json-gold accepts 200 only.
            if (resp.StatusCode != HttpStatusCode.OK) throw new HttpRequestException($"bad response status code: {(int)resp.StatusCode}");

            // json-gold compares the whole Content-Type value, parameters included.
            var type = FirstHeader(resp.Content.Headers, "Content-Type");
            var isJson = Regex.IsMatch(type, @"^application/([0-9A-Za-z_]*\+)?json\z");
            if (isJson && type != JsonLdType && links.Count(l => l.Rel == "http://www.w3.org/ns/json-ld#context") > 1)
            {
                throw new InvalidOperationException("multiple context link headers");
            }
            if (!isJson && links.FirstOrDefault(l => l.Rel == "alternate") is { Type: JsonLdType } alternate)
            {
                current = requested = Resolve(requested, alternate.Target);
                redirects = 0; // json-gold loads an alternate with a new GET
                continue;
            }
            return Decode(ReadCapped(resp.Content.ReadAsStream(cts.Token), cts.Token));
        }
    }

    private const string JsonLdType = "application/ld+json";

    // At most MaxContextBytes: like json-gold's decoder, only the first JSON value has to fit.
    private static byte[] ReadCapped(Stream s, CancellationToken ct)
    {
        var buf = new byte[MaxContextBytes];
        int n, total = 0;
        while (total < buf.Length && (n = s.ReadAsync(buf, total, buf.Length - total, ct).GetAwaiter().GetResult()) > 0)
        {
            total += n;
        }
        return buf[..total];
    }

    // Go json.Decoder.Decode: one strict JSON value, whatever follows it ignored. The size is that of the value
    // written compactly, which is what Go caches and charges to an operation's budget.
    private static Cached Decode(byte[] body)
    {
        var utf8 = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(body)); // invalid UTF-8 becomes U+FFFD, as in Go
        var reader = new Utf8JsonReader(utf8, new JsonReaderOptions { MaxDepth = 10000 });
        var depth = 0;
        do
        {
            if (!reader.Read()) throw new InvalidOperationException("context response is not JSON or is too large");
            if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray) depth++;
            else if (reader.TokenType is JsonTokenType.EndObject or JsonTokenType.EndArray) depth--;
            else if (reader.TokenType == JsonTokenType.Number && !(reader.TryGetDouble(out var d) && double.IsFinite(d)))
                throw new InvalidOperationException("context number is out of range");
        } while (depth > 0);
        var doc = SdJsonLd.ParseJson(Encoding.UTF8.GetString(utf8, 0, (int)reader.BytesConsumed));
        return new Cached(doc, Encoding.UTF8.GetByteCount(doc.ToString(Newtonsoft.Json.Formatting.None)) + 1);
    }

    private static string FirstHeader(HttpHeaders headers, string name)
    {
        if (!headers.NonValidated.TryGetValues(name, out var values)) return "";
        foreach (var value in values) return value;
        return "";
    }

    private sealed record Link(string Target, string Rel, string Type);

    /// <summary>json-gold ParseLinkHeader, with its regular expressions.</summary>
    private static List<Link> ParseLinkHeader(string header)
    {
        var links = new List<Link>();
        foreach (Match entry in Regex.Matches(header, @"(?:<[^>]*?>|""[^""]*?""|[^,])+"))
        {
            var match = Regex.Match(entry.Value, @"\s*<([^>]*?)>\s*(?:;\s*(.*))?");
            if (!match.Success) continue;
            var parameters = new Dictionary<string, string> { ["target"] = match.Groups[1].Value };
            foreach (Match p in Regex.Matches(match.Groups[2].Value, @"(.*?)=(?:(?:""([^""]*?)"")|([^""]*?))\s*(?:(?:;\s*)|$)"))
            {
                parameters[p.Groups[1].Value] = p.Groups[2].Value.Length > 0 ? p.Groups[2].Value : p.Groups[3].Value;
            }
            links.Add(new Link(parameters["target"], parameters.GetValueOrDefault("rel", ""), parameters.GetValueOrDefault("type", "")));
        }
        return links;
    }

    /// <summary>Resolves target against base; refuses an unparsable or non-http result.</summary>
    private static Uri Resolve(Uri baseUri, string target)
    {
        // What Go's url.Parse refuses and Uri takes: controls, a leading colon, a bad escape outside the query.
        if (target.StartsWith(':') || target.Any(c => c < ' ' || c == '\x7f')
            || Regex.IsMatch(Regex.Replace(target, @"\?[^#]*", ""), "%(?![0-9A-Fa-f]{2})")
            || !Uri.TryCreate(baseUri, target, out var u) || !IsHttp(u)) throw new ContextSchemeException();
        return u;
    }

    public static bool IsHttp(Uri u) => u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps;

    // A proxy would connect on its behalf and hide the address, so the default uses none. The address is
    // judged where it is connected to: after DNS resolution, on every redirect and every attempt.
    // allowed is a test seam: the default is public addresses only, and a local stub needs one more.
    internal static HttpClient CreatePublicOnlyClient(Func<IPAddress, bool>? allowed = null)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip, // Go's transport asks for gzip and undoes it
            ConnectTimeout = TimeSpan.FromSeconds(5),
            MaxResponseHeadersLength = 64,
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(90),
            ConnectCallback = async (ctx, ct) =>
            {
                // A literal is judged as written: Dns refuses 0.0.0.0 with its own error.
                var addrs = IPAddress.TryParse(ctx.DnsEndPoint.Host, out var literal)
                    ? [literal]
                    : await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct).ConfigureAwait(false);
                var pub = addrs.Where(allowed ?? ResolverGuard.IsPublicAddress).ToArray();
                if (pub.Length == 0) throw new ContextAddressException();
                Exception? last = null;
                foreach (var a in pub)
                {
                    var socket = new Socket(a.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    try
                    {
                        await socket.ConnectAsync(new IPEndPoint(a, ctx.DnsEndPoint.Port), ct).ConfigureAwait(false);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (Exception e) { socket.Dispose(); last = e; }
                }
                throw last!;
            },
        };
        return new HttpClient(handler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };
    }
}

/// <summary>
/// The loader of one JSON-LD operation (port of Go contextBudget): stops recursion and chains via the load,
/// time and byte limits, and holds the operation's terms. Create one per operation, never share it.
/// </summary>
public sealed class ContextBudget
{
    public const int MaxContextLoads = 1024;
    public static readonly TimeSpan MaxContextLoadTime = TimeSpan.FromSeconds(30);
    public const int MaxContextBytesPerOperation = 4 << 20;

    // Bundled W3C contexts resolve offline, from resources embedded in this assembly (Go: //go:embed), never
    // from disk. They spend bytes, not loads. The keys are Go's wellKnownContexts (processor.go) and the files
    // are Go's, except w3c.credential.v2.json (verifiableCredential drops "@type": "@id", "@container": "@graph"
    // and the nulling "@context", as credential-typescript-sdk PR #11) and citizenship/v4rc1, bundled here only
    // (the W3C ecdsa-sd-2023 vectors use it).
    private static readonly Dictionary<string, string> WellKnown = new()
    {
        ["https://www.w3.org/2018/credentials/v1"] = "w3c.credential.v1.json",
        ["https://www.w3.org/2018/credentials/v1.jsonld"] = "w3c.credential.v1.json",
        ["https://www.w3.org/ns/credentials/v2"] = "w3c.credential.v2.json",
        ["https://www.w3.org/ns/credentials/v2.jsonld"] = "w3c.credential.v2.json",
        ["https://www.w3.org/ns/credentials/examples/v2"] = "w3c.credential.examples.v2.json",
        ["https://www.w3.org/ns/credentials/examples/v2.jsonld"] = "w3c.credential.examples.v2.json",
        ["https://w3id.org/security/data-integrity/v2"] = "w3c.security.data-integrity.v2.json",
        ["https://w3id.org/security/v1"] = "w3c.security.v1.json",
        ["https://w3id.org/security/v2"] = "w3c.security.v2.json",
        ["https://w3id.org/security/suites/secp256k1-2019/v1"] = "w3c.security.secp256k1-2019.v1.json",
        ["https://w3id.org/citizenship/v4rc1"] = "w3c.citizenship.v4rc1.json",
        ["https://w3id.org/citizenship/v4rc1.jsonld"] = "w3c.citizenship.v4rc1.json",
    };

    /// <summary>The bundled context bytes by URL, read once from the assembly.</summary>
    internal static readonly IReadOnlyDictionary<string, byte[]> Bundled = LoadBundled();

    private static Dictionary<string, byte[]> LoadBundled()
    {
        var asm = typeof(ContextBudget).Assembly;
        var byName = WellKnown.Values.Distinct().ToDictionary(n => n, n =>
        {
            using var s = asm.GetManifestResourceStream("contexts/" + n)
                ?? throw new InvalidOperationException($"bundled context {n} is missing from the assembly");
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            return ms.ToArray();
        });
        return WellKnown.ToDictionary(kv => kv.Key, kv => byName[kv.Value]);
    }

    public int Loads { get; set; }
    public int Bytes { get; set; }
    public DateTime Deadline { get; set; } = DateTime.UtcNow + MaxContextLoadTime;
    public ContextTerms Terms { get; } = new();

    /// <summary>The document loader of the operation: bundled contexts by their exact URL, else fetched.</summary>
    public JToken Load(string url)
    {
        if (Bundled.TryGetValue(url, out var data))
        {
            if ((Bytes += data.Length) > MaxContextBytesPerOperation) throw new ContextOverflowException();
            // Parsed fresh per load, so a caller can never change a shared context.
            return JToken.Parse(Encoding.UTF8.GetString(data));
        }
        if (++Loads > MaxContextLoads || DateTime.UtcNow > Deadline) throw new ContextOverflowException();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) throw new ContextLoadException(new ContextSchemeException());
        var (doc, size) = ContextFetcher.Load(uri);
        if ((Bytes += size) > MaxContextBytesPerOperation) throw new ContextOverflowException();
        Terms.AddDocument(doc);
        Terms.Check(ContextTerms.MaxContextTerms);
        return doc;
    }

    /// <summary>
    /// The initial context of one operation, with a fresh budget as its loader. When <paramref name="inlineDoc"/> is
    /// given its own contexts go on that budget before they are processed.
    /// </summary>
    internal static JsonLdContext NewContext(JToken? inlineDoc, bool safeMode)
    {
        var budget = new ContextBudget();
        if (inlineDoc != null)
        {
            budget.Terms.AddDocument(inlineDoc);
            budget.Terms.Check(ContextTerms.MaxInlineContextTerms);
        }
        return new JsonLdContext(budget.Load, safeMode);
    }

    /// <summary>
    /// Runs a JSON-LD operation so only clean errors escape: this SDK's refusals pass through (found on the chain if they
    /// were wrapped), anything else it throws becomes an InvalidOperationException.
    /// </summary>
    public static T Guard<T>(string op, Func<T> f, JToken? input = null)
    {
        try { return input != null && IsDeep(input) ? OnDeepStack(f) : f(); }
        catch (JsonLdLimitException) { throw; }
        // ArgumentException included: callers check their own arguments before, so here it is hostile input.
        catch (Exception e) when (e is not OperationCanceledException)
        {
            for (Exception? x = e; x != null; x = x.InnerException)
                if (x is JsonLdLimitException limit) throw limit;
            throw new InvalidOperationException($"{op}: {e.Message}", e);
        }
    }

    // The walks over a document take some 10 KB of stack for each object level.
    private static bool IsDeep(JToken input)
    {
        var pending = new Stack<(JToken, int)>();
        pending.Push((input, 0));
        while (pending.TryPop(out var next))
        {
            var (token, depth) = next;
            if (depth > 48) return true; // 24 objects, counting each property as a level
            foreach (var child in token.Children()) pending.Push((child, depth + 1));
        }
        return false;
    }

    private static T OnDeepStack<T>(Func<T> f)
    {
        T result = default!;
        System.Runtime.ExceptionServices.ExceptionDispatchInfo? failure = null;
        var thread = new Thread(() =>
        {
            try { result = f(); }
            catch (Exception e) { failure = System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(e); }
        }, maxStackSize: 16 << 20);
        thread.Start();
        thread.Join();
        failure?.Throw();
        return result;
    }
}
