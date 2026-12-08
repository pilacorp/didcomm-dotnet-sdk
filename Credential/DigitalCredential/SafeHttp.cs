using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

public enum FetchError
{
    AddressBlocked,
    RedirectNotAllowed,
    RedirectTargetNotAllowed,
    TooManyRedirects,
    ContentTypeNotAccepted,
    BodyTooLarge,
    /// <summary>A final status that is not 2xx; see <see cref="FetchException.StatusCode"/>.</summary>
    Status,
    Failed,
}

/// <summary>A failed retrieval. The message never holds the URL, its userinfo or its query.</summary>
public sealed class FetchException : Exception
{
    public FetchError Kind { get; }
    public int? StatusCode { get; }

    public FetchException(FetchError kind, string message, int? statusCode = null, Exception? inner = null)
        : base("fetch: " + message, inner)
    {
        Kind = kind;
        StatusCode = statusCode;
    }
}

internal sealed record FetchLimits(long MaxBytes)
{
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);
    public int MaxRedirects { get; init; } = 3;
    public bool AllowHttp { get; init; }
    /// <summary>Judges each redirect against the first URL requested.</summary>
    public Func<Url, Url, bool>? Follow { get; init; }
    public bool AnyContentType { get; init; }

    public bool Allows(Url? u) => u != null && (u.IsHttps || (AllowHttp && u.Scheme == "http" && u.Host != "" && !u.HasUserInfo));
}

/// <summary>Fetches documents whose URL comes from untrusted input (Go internal/safehttp and httpcache).</summary>
internal static class SafeHttp
{
    private static readonly TimeSpan MaxFreshness = TimeSpan.FromHours(24);

    /// <summary>
    /// Judges every address where it is connected to (after DNS, on every redirect), uses no proxy, follows no
    /// redirect by itself and never decompresses.
    /// </summary>
    public static HttpClient DefaultClient { get; } = NewDefaultClient();

    internal static HttpClient NewDefaultClient() => new(new SocketsHttpHandler
    {
        UseProxy = false,
        UseCookies = false,
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = TimeSpan.FromSeconds(5),
        MaxResponseHeadersLength = 64, // KiB
        PooledConnectionIdleTimeout = TimeSpan.FromSeconds(90),
        ConnectCallback = ConnectAsync,
    });

    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var host = context.DnsEndPoint.Host;
        // A literal is not looked up: Dns refuses 0.0.0.0 and :: before they could be judged.
        var addresses = IPAddress.TryParse(host, out var literal)
            ? [literal]
            : await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        Exception last = new FetchException(FetchError.AddressBlocked, "blocked address");
        foreach (var address in addresses.Where(ResolverGuard.IsPublicAddress))
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (Exception e)
            {
                socket.Dispose();
                last = e;
            }
        }
        throw last;
    }

    /// <summary>
    /// GET with every hop checked before it is sent, one timeout for the whole fetch and a size cap. Fresh is how
    /// long, from the time the request was sent, the body may be reused (RFC 9111).
    /// </summary>
    public static async Task<(byte[] Body, TimeSpan Fresh)> GetAsync(HttpClient client, string url, string[] mediaTypes, FetchLimits limits,
        CancellationToken cancellationToken)
    {
        var start = Url.Parse(url);
        if (!limits.Allows(start) || !Uri.TryCreate(url, UriKind.Absolute, out var current) || !SameHost(start!.Host, current))
            throw new FetchException(FetchError.Failed, $"URL is not {(limits.AllowHttp ? "http or https" : "https")} with a host and no userinfo");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(limits.Timeout);
        var fresh = MaxFreshness;
        var step = "";
        current = AsWritten(current, PathAndQuery(url));
        try
        {
            for (var redirects = 0; ;)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, current);
                request.Headers.TryAddWithoutValidation("Accept", string.Join(", ", mediaTypes));
                request.Headers.TryAddWithoutValidation("Accept-Encoding", "identity");
                step = "";
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
                if (response.RequestMessage?.RequestUri is { } sent && sent != current)
                    throw new FetchException(FetchError.RedirectNotAllowed, "the HttpClient followed a redirect itself; set AllowAutoRedirect to false");
                var freshness = Freshness(response);
                if (freshness < fresh) fresh = freshness;

                var status = (int)response.StatusCode;
                // As Go: without a Location value the 3xx is the answer.
                if (status is 301 or 302 or 303 or 307 or 308 && Header(response.Headers, "Location") is { Count: > 0 } location && location[0] != "")
                {
                    var next = Redirect(current, location[0], limits);
                    if (limits.Follow != null && !limits.Follow(start!, next.Parts))
                        throw new FetchException(FetchError.RedirectNotAllowed, "redirect refused");
                    if (++redirects > limits.MaxRedirects)
                        throw new FetchException(FetchError.TooManyRedirects, $"more than {limits.MaxRedirects} redirects");
                    current = AsWritten(next.Uri, Resolve(current.PathAndQuery, location[0]));
                    continue;
                }
                if (status is < 200 or > 299) throw new FetchException(FetchError.Status, $"status {status}", status);
                if (!limits.AnyContentType && !IsOneOf(response, mediaTypes))
                    throw new FetchException(FetchError.ContentTypeNotAccepted, "content type is not " + string.Join(" or ", mediaTypes));

                step = "reading body";
                await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
                using var body = new MemoryStream();
                var buffer = new byte[16 << 10];
                int n;
                while ((n = await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false)) > 0)
                {
                    body.Write(buffer, 0, n);
                    // Never truncated.
                    if (body.Length > limits.MaxBytes) throw new FetchException(FetchError.BodyTooLarge, $"body over {limits.MaxBytes} bytes");
                }
                return (body.ToArray(), fresh);
            }
        }
        catch (FetchException)
        {
            throw;
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested)
        {
            if (Errors.Find<FetchException>(e) is { } refused) throw new FetchException(refused.Kind, "blocked address", inner: e);
            var text = timeout.IsCancellationRequested ? "timed out"
                : Errors.Find<SocketException>(e) is { } socket ? Quote(socket.Message)
                : "request failed";
            throw new FetchException(FetchError.Failed, step == "" ? text : step + ": " + text, inner: e);
        }
    }

    // Network text can name a host of untrusted length and script.
    private static string Quote(string text) =>
        System.Text.Json.JsonSerializer.Serialize(text.Length > 200 ? text[..200] : text);

    private static (Uri Uri, Url Parts) Redirect(Uri current, string location, FetchLimits limits)
    {
        // System.Uri drops an empty userinfo, so the Location itself is looked at too.
        var raw = location.StartsWith("//", StringComparison.Ordinal) ? Url.Parse(current.Scheme + ":" + location) : Url.Parse(location);
        if (!Url.EscapesWellFormed(location.Split('?')[0]))
            throw new FetchException(FetchError.Failed, "failed to parse the Location header");
        // A Location with a scheme is absolute even without "//" (RFC 3986 §5.2); System.Uri reads "https:x" as relative.
        if (raw?.Host != "" && Uri.TryCreate(current, location, out var next) && next.UserInfo == "" && raw?.HasUserInfo != true
            && Url.Parse(next.AbsoluteUri) is { } parts && limits.Allows(parts))
            return (next, parts);
        throw new FetchException(FetchError.RedirectTargetNotAllowed, "redirect to a URL that is not allowed");
    }

    // Go sends the path and query as written; System.Uri would decode %41 and drop dot segments. A text with characters
    // a URI cannot hold keeps System.Uri's escaping.
    private static Uri AsWritten(Uri parsed, string pathAndQuery)
    {
        var uri = parsed.GetLeftPart(UriPartial.Authority) + pathAndQuery;
        return Uris.Valid(uri) ? new Uri(uri, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true }) : parsed;
    }

    // What follows the authority of a URL, without the fragment.
    private static string PathAndQuery(string url)
    {
        url = url.Split('#')[0];
        var start = url.IndexOf("//", StringComparison.Ordinal) + 2;
        var at = url.IndexOfAny(['/', '?'], start);
        return at < 0 ? "/" : url[at] == '?' ? "/" + url[at..] : url[at..];
    }

    // Go url.ResolveReference on the path and query: dot segments go (RFC 3986 §5.2.4), percent-encoding stays.
    private static string Resolve(string current, string location)
    {
        var from = current.Split('?', 2);
        var reference = location.Split('#')[0];
        var absolute = reference.StartsWith("//", StringComparison.Ordinal) || Url.Parse(reference) != null;
        if (absolute) reference = PathAndQuery(reference);
        var to = reference.Split('?', 2);
        if (!absolute && to[0] == "") return from[0] + (to.Length > 1 ? "?" + to[1] : from.Length > 1 ? "?" + from[1] : "");
        var path = to[0].StartsWith('/') ? to[0] : from[0][..(from[0].LastIndexOf('/') + 1)] + to[0];
        var kept = new List<string>();
        var segments = path.Split('/');
        foreach (var segment in segments.Skip(1))
        {
            if (segment == "..")
            {
                if (kept.Count > 0) kept.RemoveAt(kept.Count - 1);
            }
            else if (segment != ".") kept.Add(segment);
        }
        if (segments[^1] is "." or "..") kept.Add("");
        return "/" + string.Join("/", kept) + (to.Length > 1 ? "?" + to[1] : "");
    }

    // The checks are made on the host as written; the request must go to that host.
    private static bool SameHost(string host, Uri uri) =>
        host.Equals(uri.IdnHost, StringComparison.OrdinalIgnoreCase)
        || host.Equals(uri.Host, StringComparison.OrdinalIgnoreCase)
        || (IPAddress.TryParse(host, out var a) && IPAddress.TryParse(uri.IdnHost, out var b) && a.Equals(b));

    // Go mime.ParseMediaType: the type is one of those wanted and every parameter is well formed. The .NET parser
    // takes a parameter without value and a name given twice.
    private static bool IsOneOf(HttpResponseMessage response, string[] mediaTypes)
    {
        if (Header(response.Content.Headers, "Content-Type") is not { Count: > 0 } values) return false;
        var semicolon = values[0].IndexOf(';');
        var type = semicolon < 0 ? values[0] : values[0][..semicolon];
        if (!mediaTypes.Contains(type.Trim(), StringComparer.OrdinalIgnoreCase)) return false;
        var rest = semicolon < 0 ? "" : values[0][semicolon..];
        var seen = new Dictionary<string, string>(StringComparer.Ordinal);
        while ((rest = rest.TrimStart()) != "" && rest.TrimEnd() != ";")
        {
            if (Parameter.Match(rest) is not { Success: true } m) return false;
            var name = m.Groups[1].Value.ToLowerInvariant();
            var value = Escaped.Replace(m.Groups[2].Value, "$1");
            if (seen.TryGetValue(name, out var other) && other != value) return false;
            seen[name] = value;
            rest = rest[m.Length..];
        }
        return true;
    }

    private const string Token = @"[!#$%&'*+\-.0-9A-Z^_`a-z{|}~]+";
    private const string Special = @"[()<>@,;:\\""/\[\]?=]";

    private static readonly Regex Parameter = new(
        $@"\A;\s*({Token})\s*=\s*({Token}|""(?:\\{Special}|\\(?!{Special})|[^""\\\r\n])*"")", RegexOptions.CultureInvariant);

    private static readonly Regex Escaped = new($@"\\({Special})", RegexOptions.CultureInvariant);

    // The header as sent, not as .NET would rewrite it.
    private static List<string> Header(HttpHeaders headers, string name) =>
        headers.NonValidated.TryGetValues(name, out var values) ? values.ToList() : [];

    /// <summary>max-age minus Age, at most 24 h; zero whenever the response should not be stored.</summary>
    public static TimeSpan Freshness(HttpResponseMessage response)
    {
        var cacheControl = string.Join(",", Header(response.Headers, "Cache-Control"));
        // A quoted argument can hold a comma; nothing read here needs quotes.
        if (cacheControl.Contains('"')) return TimeSpan.Zero;
        var vary = Header(response.Headers, "Vary").SelectMany(v => v.Split(',')).Select(m => m.Trim());
        if (vary.Any(m => m != "" && !m.Equals("Accept", StringComparison.OrdinalIgnoreCase)
            && !m.Equals("Accept-Encoding", StringComparison.OrdinalIgnoreCase)))
            return TimeSpan.Zero;
        long? maxAge = null;
        foreach (var directive in cacheControl.Split(','))
        {
            var parts = directive.Trim().Split('=', 2);
            if (parts[0].Equals("no-store", StringComparison.OrdinalIgnoreCase) || parts[0].Equals("no-cache", StringComparison.OrdinalIgnoreCase))
                return TimeSpan.Zero;
            if (!parts[0].Equals("max-age", StringComparison.OrdinalIgnoreCase)) continue;
            if (maxAge != null || DeltaSeconds(parts.Length > 1 ? parts[1] : "") is not { } seconds) return TimeSpan.Zero;
            maxAge = seconds;
        }
        var age = Header(response.Headers, "Age");
        var left = (maxAge ?? 0) - (age.Count > 0 ? DeltaSeconds(age[0].Split(',')[0].Trim()) ?? 0 : 0);
        if (left <= 0) return TimeSpan.Zero;
        return left >= MaxFreshness.TotalSeconds ? MaxFreshness : TimeSpan.FromSeconds(left);
    }

    private static long? DeltaSeconds(string s)
    {
        if (s == "" || !s.All(char.IsAsciiDigit)) return null;
        const long limit = 1L << 31;
        return long.TryParse(s, out var n) && n <= limit ? n : limit;
    }
}

/// <summary>
/// The origins a relying party trusts: "https://host[:port]" or "https://*.host[:port]" (subdomains only). An empty
/// list covers every https URL (Go internal/allowlist).
/// </summary>
internal sealed class OriginList
{
    private readonly List<(string Host, string Port, bool Subdomain)> _origins = [];
    private readonly bool _any;

    private OriginList(bool any) => _any = any;

    public static OriginList Parse(IReadOnlyList<string>? entries, string field)
    {
        var list = new OriginList(entries is not { Count: > 0 });
        for (var i = 0; i < (entries?.Count ?? 0); i++)
        {
            list._origins.Add(ParseEntry(entries![i]) ?? throw Errors.Invalid(
                $"{field}[{i}] is not an origin \"https://host\" or \"https://*.host\", with an optional port and final \"/\""));
        }
        return list;
    }

    private static (string, string, bool)? ParseEntry(string? entry)
    {
        const string scheme = "https://";
        if (entry == null || !entry.StartsWith(scheme, StringComparison.OrdinalIgnoreCase)) return null;
        var subdomain = entry[scheme.Length..].StartsWith("*.", StringComparison.Ordinal);
        if (subdomain) entry = scheme + entry[(scheme.Length + 2)..];
        if (entry.IndexOfAny(['?', '#', '*']) >= 0) return null;
        if (Url.Parse(entry) is not { IsHttps: true } u || u.Path is not ("" or "/")) return null;
        var host = u.Host;
        // A URL with the host written another way would not match.
        if (!System.Text.Ascii.IsValid(host) || host.StartsWith('.') || host.EndsWith('.') || host.Contains("..")) return null;
        if ((host.Contains(':') || entry.Contains('[')) && (subdomain || !Uris.IsIPv6(host))) return null;
        var port = u.EffectivePort;
        if (!int.TryParse(port, out var n) || n is < 1 or > 65535 || port != n.ToString()) return null;
        return (Lower(host), port, subdomain);
    }

    // ASCII only: Unicode hosts that fold to one another are different hosts.
    private static string Lower(string s) => string.Create(s.Length, s, (span, source) =>
    {
        for (var i = 0; i < source.Length; i++) span[i] = source[i] is >= 'A' and <= 'Z' ? (char)(source[i] + 32) : source[i];
    });

    public bool Covers(Url u)
    {
        if (_any) return true;
        var host = Lower(u.Host);
        return _origins.Any(o => u.EffectivePort == o.Port && (o.Subdomain
            // An IPv6 literal is no subdomain, though its zone may end like one.
            ? !host.Contains(':') && host.EndsWith("." + o.Host, StringComparison.Ordinal)
            : host == o.Host));
    }

    public static bool SameOrigin(Url a, Url b) => Lower(a.Host) == Lower(b.Host) && a.EffectivePort == b.EffectivePort;
}

/// <summary>
/// Which redirects a retrieval follows. Every policy follows a redirect within the origin of the first URL; the trust
/// list never permits one.
/// </summary>
public sealed class RedirectPolicy
{
    private readonly string[]? _origins;
    private readonly bool _any;

    private RedirectPolicy(bool any, string[]? origins)
    {
        _any = any;
        _origins = origins;
    }

    public static RedirectPolicy SameOrigin { get; } = new(false, null);
    /// <summary>Any https URL.</summary>
    public static RedirectPolicy Any { get; } = new(true, null);
    /// <summary>Also the origins listed, written as trust list entries; checked when the resolver is made.</summary>
    public static RedirectPolicy To(params string[] origins) => new(false, [.. origins ?? []]);

    internal Func<Url, Url, bool> Rule(string field)
    {
        OriginList? to = null;
        if (_origins != null)
        {
            if (_origins.Length == 0) throw Errors.Invalid(field + " is RedirectPolicy.To with no origin");
            to = OriginList.Parse(_origins, field);
        }
        return (start, target) => _any || OriginList.SameOrigin(start, target) || to?.Covers(target) == true;
    }
}

/// <summary>
/// A byte-budgeted cache. When full it drops expired entries, then the oldest entries that never expire; live entries
/// are never evicted, the new one is not stored instead. An older answer never replaces a live newer one.
/// </summary>
internal sealed class FreshCache<TKey, TValue>(int budget) where TKey : notnull
{
    private sealed record Entry(TValue Value, int Size, DateTimeOffset Stamp, DateTimeOffset? Expires)
    {
        public bool Live(DateTimeOffset now) => Expires is not { } e || now < e;
    }

    private readonly Dictionary<TKey, Entry> _entries = [];
    private int _used;

    public bool TryGet(TKey key, DateTimeOffset now, out TValue value, out DateTimeOffset stamp)
    {
        lock (_entries)
        {
            if (_entries.TryGetValue(key, out var e) && e.Live(now))
            {
                (value, stamp) = (e.Value, e.Stamp);
                return true;
            }
        }
        (value, stamp) = (default!, default);
        return false;
    }

    public void Store(TKey key, TValue value, int size, DateTimeOffset stamp, DateTimeOffset? expires, DateTimeOffset now)
    {
        if (expires is { } until && now >= until) return;
        lock (_entries)
        {
            if (_entries.TryGetValue(key, out var old))
            {
                if (old.Live(now) && old.Stamp > stamp) return;
                Remove(key, old);
            }
            // ponytail: a full scan per store once full; keep the next expiry if that ever shows in a profile.
            if (_used + size > budget)
                foreach (var (k, e) in _entries.Where(p => !p.Value.Live(now)).ToList()) Remove(k, e);
            if (_used + size > budget)
            {
                var pinned = _entries.Where(p => p.Value.Expires == null).OrderBy(p => p.Value.Stamp).ToList();
                if (budget - _used + pinned.Sum(p => (long)p.Value.Size) < size) return;
                foreach (var (k, e) in pinned.TakeWhile(_ => _used + size > budget)) Remove(k, e);
            }
            _entries[key] = new Entry(value, size, stamp, expires);
            _used += size;
        }

        void Remove(TKey k, Entry e)
        {
            _used -= e.Size;
            _entries.Remove(k);
        }
    }
}
