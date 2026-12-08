using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Jose;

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

/// <summary>
/// A failed retrieval. The message is Go's (internal/safehttp) and never holds the URL, its userinfo or its query.
/// </summary>
public sealed class FetchException : Exception
{
    public FetchError Kind { get; }
    public int? StatusCode { get; }

    public FetchException(FetchError kind, string message, int? statusCode = null, Exception? inner = null)
        : base(message, inner)
    {
        Kind = kind;
        StatusCode = statusCode;
    }

    /// <summary>The same failure, naming the retrieval, as Go wraps it.</summary>
    internal FetchException Wrap(string prefix, string suffix = "") => new(Kind, prefix + Message + suffix, StatusCode, InnerException);

    /// <summary>A redirect refused under <see cref="RedirectPolicy"/> (Go ErrNotFollowed).</summary>
    internal bool NotFollowed => Message == "safehttp: Get: redirect refused";
}

internal sealed record FetchLimits(long MaxBytes)
{
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);
    public int MaxRedirects { get; init; } = 3;
    public bool AllowHttp { get; init; }
    /// <summary>Judges each redirect against the first URL requested.</summary>
    public Func<Url, Url, bool>? Follow { get; init; }
    public bool AnyContentType { get; init; }
    public string Schemes => AllowHttp ? "http or https" : "https";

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

    // Throws the text of Go's *net.OpError for the first address that fails, as its dialer does.
    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var (host, port) = (context.DnsEndPoint.Host, context.DnsEndPoint.Port);
        IPAddress[] addresses;
        try
        {
            // A literal is not looked up: Dns refuses 0.0.0.0 and :: before they could be judged.
            addresses = IPAddress.TryParse(host, out var literal)
                ? [literal]
                : await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            throw new FetchException(FetchError.Failed, $"dial tcp: lookup {host}: no such host", inner: e);
        }
        FetchException? first = null;
        foreach (var address in addresses)
        {
            var end = new IPEndPoint(address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address, port);
            if (!ResolverGuard.IsPublicAddress(address))
            {
                first ??= new FetchException(FetchError.AddressBlocked, $"dial tcp {end}: safehttp: blocked address: {end}");
                continue;
            }
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (Exception e)
            {
                socket.Dispose();
                if (e is OperationCanceledException) throw;
                first ??= new FetchException(FetchError.Failed, e is SocketException failed ? $"dial tcp {end}: {Reason(failed)}" : e.Message, inner: e);
            }
        }
        throw first ?? new FetchException(FetchError.Failed, $"dial tcp: lookup {host}: no such host");
    }

    private static string Reason(SocketException e) => e.SocketErrorCode switch
    {
        SocketError.ConnectionRefused => "connect: connection refused",
        SocketError.ConnectionReset => "connect: connection reset by peer",
        SocketError.NetworkUnreachable => "connect: network is unreachable",
        SocketError.HostUnreachable => "connect: no route to host",
        SocketError.TimedOut => "i/o timeout",
        _ => e.Message,
    };

    /// <summary>
    /// GET with every hop checked before it is sent, one timeout for the whole fetch and a size cap. Fresh is how
    /// long, from the time the request was sent, the body may be reused (RFC 9111).
    /// </summary>
    public static async Task<(byte[] Body, TimeSpan Fresh)> GetAsync(HttpClient client, string url, string[] mediaTypes, FetchLimits limits,
        CancellationToken cancellationToken)
    {
        var start = Url.Parse(url);
        if (!limits.Allows(start) || !Uri.TryCreate(url, UriKind.Absolute, out var current) || !SameHost(start!.Host, current))
            throw new FetchException(FetchError.Failed, $"safehttp: URL is not {limits.Schemes} with a host and no userinfo");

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
                    throw new FetchException(FetchError.RedirectNotAllowed, Get + "the HttpClient followed a redirect itself; set AllowAutoRedirect to false");
                var freshness = Freshness(response);
                if (freshness < fresh) fresh = freshness;

                var status = (int)response.StatusCode;
                // As Go: without a Location value the 3xx is the answer.
                if (status is 301 or 302 or 303 or 307 or 308 && Header(response.Headers, "Location") is { Count: > 0 } location && location[0] != "")
                {
                    var next = Redirect(current, location[0], limits);
                    if (limits.Follow != null && !limits.Follow(start!, next.Parts))
                        throw new FetchException(FetchError.RedirectNotAllowed, Get + "redirect refused");
                    if (++redirects > limits.MaxRedirects)
                        throw new FetchException(FetchError.TooManyRedirects, Get + $"more than {limits.MaxRedirects} redirects");
                    current = next.Uri;
                    continue;
                }
                if (status is < 200 or > 299) throw new FetchException(FetchError.Status, $"safehttp: status {status}", status);
                if (!limits.AnyContentType && !IsOneOf(response, mediaTypes))
                    throw new FetchException(FetchError.ContentTypeNotAccepted, "safehttp: content type is not " + string.Join(" or ", mediaTypes));

                step = "reading body";
                await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
                using var body = new MemoryStream();
                var buffer = new byte[16 << 10];
                int n;
                while ((n = await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false)) > 0)
                {
                    body.Write(buffer, 0, n);
                    // Never truncated.
                    if (body.Length > limits.MaxBytes) throw new FetchException(FetchError.BodyTooLarge, $"safehttp: body over {limits.MaxBytes} bytes");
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
            var (kind, text) = e switch
            {
                _ when timeout.IsCancellationRequested || e is OperationCanceledException => (FetchError.Failed, "context deadline exceeded"),
                _ when Errors.Find<FetchException>(e) is { } dial => (dial.Kind, Quote(dial.Message)),
                _ when Errors.Find<SocketException>(e) is { } socket => (FetchError.Failed, Quote(NetworkText(socket, current))),
                _ => (FetchError.Failed, ""),
            };
            // Go's fixed texts name the step; its others are prefixed by it.
            if (text == "") text = step == "" ? "request failed" : step + " failed";
            else if (step != "") text = step + ": " + text;
            throw new FetchException(kind, Get + text, inner: e);
        }
    }

    private const string Get = "safehttp: Get: ";

    // The *net.OpError of a caller's client, as far as its SocketException tells it.
    private static string NetworkText(SocketException e, Uri uri) => e.SocketErrorCode switch
    {
        SocketError.HostNotFound or SocketError.NoData => $"dial tcp: lookup {uri.IdnHost}: no such host",
        SocketError.ConnectionRefused => $"dial tcp {uri.Host}:{uri.Port}: {Reason(e)}",
        _ => e.Message,
    };

    // Network text can name a host of untrusted length and script: Go's %.200q.
    private static string Quote(string text) => JoseException.GoQuote(string.Concat(text.EnumerateRunes().Take(200)));

    private static (Uri Uri, Url Parts) Redirect(Uri current, string location, FetchLimits limits)
    {
        // Parsed as Go parses it (System.Uri turns a backslash into a separator and reads "https:x" as relative).
        // System.Uri drops an empty userinfo, so the Location itself is looked at too.
        var raw = location.StartsWith("//", StringComparison.Ordinal) ? Url.Parse(current.Scheme + ":" + location) : Url.Parse(location);
        if (!Url.EscapesWellFormed(location.Split('?')[0]) || (GoHttp.Resolve(current, location) is null && raw == null))
            throw new FetchException(FetchError.Failed, Get + "request failed");
        if (GoHttp.Resolve(current, location) is { } next && next.UserInfo == "" && raw?.HasUserInfo != true
            && Url.Parse(next.OriginalString) is { } parts && limits.Allows(parts))
            return (next, parts);
        throw new FetchException(FetchError.RedirectTargetNotAllowed, $"{Get}redirect to a URL that is not {limits.Schemes} with a host and no userinfo");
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
