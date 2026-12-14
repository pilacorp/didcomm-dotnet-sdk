using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Util;

/// <summary>The parts of Go's default http.Client and net/url that decide where a GET ends up.</summary>
internal static class GoHttp
{
    // No address check, redirects followed by GetAsync; proxy from the environment and transparent gzip as Go.
    public static readonly HttpClient DefaultClient = new(Handler(publicOnly: false)) { Timeout = TimeSpan.FromSeconds(10) };

    /// <summary>Go's http.Get with the default client: no timeout at all (gojsonschema reads a schema with it).</summary>
    public static readonly HttpClient NoTimeoutClient = new(Handler(publicOnly: false)) { Timeout = Timeout.InfiniteTimeSpan };

    /// <summary>
    /// The same client for allowPrivateHosts: false: it dials public addresses only and no proxy, so the name it was
    /// checked under cannot resolve to something else when it connects.
    /// </summary>
    public static readonly HttpClient StrictClient = new(Handler(publicOnly: true)) { Timeout = TimeSpan.FromSeconds(10) };

    private static SocketsHttpHandler Handler(bool publicOnly)
    {
        var handler = ResolverGuard.CreateGuardedHandler(allowPrivateHosts: !publicOnly);
        handler.UseCookies = false;
        handler.AutomaticDecompression = DecompressionMethods.GZip;
        handler.ResponseHeaderEncodingSelector = (_, _) => Encoding.UTF8; // a raw Location is escaped byte for byte
        return handler;
    }

    /// <summary>
    /// The URL as net/http sends it: the path as written. System.Uri would drop a "." or ".." segment and decode %41, so
    /// a DID of "." is requested as "base/." as Go does. What a URI cannot hold as written keeps System.Uri's escaping.
    /// </summary>
    public static Uri AsWritten(string url)
    {
        var parsed = new Uri(url);
        return url.All(c => c is > ' ' and < '\x7f' and not '\\') && Url.EscapesWellFormed(url)
            ? new Uri(url, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true })
            : parsed;
    }

    /// <summary>A GET whose userinfo, as in net/http, becomes Basic authorization.</summary>
    public static HttpRequestMessage NewGet(Uri url) => new(HttpMethod.Get, url) { Headers = { Authorization = BasicAuthorization(url) } };

    /// <summary>
    /// Basic authorization from the userinfo of <paramref name="url"/>, null without one. net/http sends the decoded
    /// user and password; go-ethereum's websocket client (<paramref name="asWebSocket"/>) sends Go's
    /// <c>Userinfo.String()</c> instead: re-escaped, with no colon when the URL had no password.
    /// </summary>
    public static AuthenticationHeaderValue? BasicAuthorization(Uri url, bool asWebSocket = false)
    {
        if (url.UserInfo == "") return null;
        var user = url.UserInfo.Split(':', 2);
        string name = Uri.UnescapeDataString(user[0]), password = user.Length > 1 ? Uri.UnescapeDataString(user[1]) : "";
        var pair = asWebSocket ? Escape(name) + (user.Length > 1 ? ":" + Escape(password) : "") : name + ":" + password;
        return new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(pair)));
    }

    // Go url.escape(s, encodeUserPassword): unreserved and "$&+,;=" stay, everything else is %XX.
    private static string Escape(string text) => string.Concat(Encoding.UTF8.GetBytes(text).Select(b =>
        char.IsAsciiLetterOrDigit((char)b) || "-_.~$&+,;=".Contains((char)b) ? ((char)b).ToString() : "%" + b.ToString("X2")));

    /// <summary>
    /// GET as Go's http.Client: 301, 302, 303, 307 and 308 with a Location are followed, at most 10 requests in all,
    /// and userinfo in a URL is sent as Basic authorization. Headers are returned unread. With
    /// <paramref name="refuseClientRedirects"/>, a client that followed a redirect on its own (so the target was never
    /// seen by <paramref name="beforeRedirect"/>) is an error.
    /// </summary>
    public static async Task<HttpResponseMessage> GetAsync(HttpClient client, Uri url, CancellationToken token,
        Action<Uri>? beforeRedirect = null, bool refuseClientRedirects = false)
    {
        for (var requests = 1; ; requests++)
        {
            using var request = NewGet(url);
            var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            if (refuseClientRedirects && !ReferenceEquals(response.RequestMessage?.RequestUri, url))
            {
                response.Dispose();
                throw new HttpRequestException("the HTTP client followed a redirect on its own; use one with AllowAutoRedirect off");
            }
            if ((int)response.StatusCode is not (301 or 302 or 303 or 307 or 308)
                || !response.Headers.NonValidated.TryGetValues("Location", out var values) || values.First() is not { Length: > 0 } location)
            {
                return response;
            }
            response.Dispose();
            if (requests == 10) throw new HttpRequestException("stopped after 10 redirects");
            url = Resolve(url, location) ?? throw new HttpRequestException("failed to parse Location header");
            beforeRedirect?.Invoke(url);
        }
    }

    /// <summary>
    /// Go url.Parse(location) then current.ResolveReference: where a redirect goes, or null where Go fails (also a
    /// target that is not http(s) with a host). A backslash or space is an ordinary character, not a separator.
    /// </summary>
    public static Uri? Resolve(Uri current, string location)
    {
        if (location.Any(c => c < 0x20 || c == 0x7f)) return null;
        var rest = location;
        var hash = rest.IndexOf('#');
        if (hash >= 0)
        {
            if (!Url.EscapesWellFormed(rest[(hash + 1)..])) return null;
            rest = rest[..hash];
        }
        string? scheme = null;
        var colon = rest.IndexOf(':');
        if (colon == 0) return null;
        if (colon > 0 && char.IsAsciiLetter(rest[0]) && rest[..colon].All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '-' or '.'))
        {
            scheme = rest[..colon].ToLowerInvariant();
            rest = rest[(colon + 1)..];
        }
        string? query = null;
        var mark = rest.IndexOf('?');
        if (mark >= 0)
        {
            query = rest[mark..];
            rest = rest[..mark];
        }
        if (!rest.StartsWith('/') && (scheme != null || rest.Split('/')[0].Contains(':'))) return null;

        var authority = "";
        if ((scheme != null || !rest.StartsWith("///", StringComparison.Ordinal)) && rest.StartsWith("//", StringComparison.Ordinal))
        {
            var slash = rest.IndexOf('/', 2);
            authority = slash < 0 ? rest[2..] : rest[2..slash];
            rest = slash < 0 ? "" : rest[slash..];
        }
        if (!Url.EscapesWellFormed(rest)) return null;
        var path = EscapedPath(rest);

        if (scheme != null || authority != "")
        {
            scheme ??= current.Scheme;
            var at = authority.LastIndexOf('@');
            if (at >= 0 && !authority[..at].All(c => char.IsAsciiLetterOrDigit(c) || "-._:~!$&'()*+,;=%@".Contains(c))) return null;
            if (scheme is not ("http" or "https") || Url.Parse($"{scheme}://{authority}") is not { Host: not "" }) return null;
            path = ResolvePath(path, "");
        }
        else
        {
            scheme = current.Scheme;
            authority = (current.UserInfo == "" ? "" : current.UserInfo + "@") + current.Authority;
            var now = current.PathAndQuery.Split('?', 2);
            if (rest == "" && query == null && now.Length > 1) query = "?" + now[1];
            path = ResolvePath(now[0], path);
        }

        var text = $"{scheme}://{authority}{(path == "" ? "/" : path)}{query}";
        if (!Uri.TryCreate(text, UriKind.Absolute, out var parsed)) return null;
        // As written: System.Uri would decode %41 and drop %2e%2e. What a URI cannot hold keeps its escaping.
        return text.All(c => c is > ' ' and < '\x7f' and not '\\')
            ? new Uri(text, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true })
            : parsed;
    }

    // Go URL.EscapedPath: the path as written when every character may stand in a path, else escaped anew.
    private static string EscapedPath(string raw)
    {
        if (raw.All(c => char.IsAsciiLetterOrDigit(c) || "-_.~$&+,/:;=@!'()*[]%".Contains(c))) return raw;
        var bytes = new List<byte>();
        var source = Encoding.UTF8.GetBytes(raw);
        for (var i = 0; i < source.Length; i++)
        {
            if (source[i] != '%') bytes.Add(source[i]);
            else
            {
                bytes.Add((byte)(Uri.FromHex((char)source[i + 1]) * 16 + Uri.FromHex((char)source[i + 2])));
                i += 2;
            }
        }
        var escaped = new StringBuilder();
        foreach (var b in bytes)
        {
            if (char.IsAsciiLetterOrDigit((char)b) || "-_.~$&+,/:;=@".Contains((char)b)) escaped.Append((char)b);
            else escaped.Append('%').Append(b.ToString("X2"));
        }
        return escaped.ToString();
    }

    // Go net/url resolvePath: dot segments go, percent-encoding and empty segments stay.
    private static string ResolvePath(string basePath, string reference)
    {
        var full = reference == "" ? basePath
            : reference[0] != '/' ? basePath[..(basePath.LastIndexOf('/') + 1)] + reference
            : reference;
        if (full == "") return "";
        var segments = full.Split('/');
        var dst = new StringBuilder("/");
        var first = true;
        foreach (var segment in segments)
        {
            if (segment == ".")
            {
                first = false;
            }
            else if (segment == "..")
            {
                var kept = dst.ToString(1, dst.Length - 1);
                var index = kept.LastIndexOf('/');
                dst.Clear().Append('/');
                if (index < 0) first = true;
                else dst.Append(kept, 0, index);
            }
            else
            {
                if (!first) dst.Append('/');
                dst.Append(segment);
                first = false;
            }
        }
        if (segments[^1] is "." or "..") dst.Append('/');
        return dst.Length > 1 && dst[1] == '/' ? dst.ToString(1, dst.Length - 1) : dst.ToString();
    }
}
