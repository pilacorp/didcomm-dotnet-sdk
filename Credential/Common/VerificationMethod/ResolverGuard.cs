using System.Net;
using System.Net.Sockets;

using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

/// <summary>
/// URL check for HTTP DID resolution and status lists: only http/https are
/// allowed, and when private hosts are not allowed (allowPrivateHosts: false on
/// the client; the default allows them, as Go) the target host must not resolve
/// to a loopback, link-local, private or otherwise non-public address.
/// </summary>
public static class ResolverGuard
{
    // Go reads a body (and inflates a status list) without limit, and the owner's rule is that untrusted-fetch limits
    // follow Go: no cap by default (a .NET array cannot pass int.MaxValue). Callers who want one set
    // MaxResponseBytes / MaxListBytes.
    internal const int DefaultMaxBytes = int.MaxValue;

    /// <summary>
    /// A GET as Go's http.Client does it, 200 only. With <paramref name="followRedirects"/> (the default client; a
    /// caller's client keeps its own policy) 301, 302, 303, 307 and 308 are followed, the tenth refused, and every
    /// target is checked like the first. The client's timeout covers all of it, body included.
    /// </summary>
    internal static async Task<string> GetStringAsync(HttpClient client, string url, bool allowPrivateHosts,
        bool followRedirects, int maxBytes, string what, CancellationToken cancellationToken = default)
    {
        // A caller's client cannot be inspected, and a strict check on the first URL alone would let it follow a
        // redirect into the network unseen. So in strict mode redirects always go through the checked path, and a
        // client that followed one itself is refused (its connections are the caller's to guard: pass a handler
        // with AllowAutoRedirect off, ideally one from CreateGuardedHandler).
        followRedirects |= !allowPrivateHosts;
        // HttpClient.Timeout stops at the headers under ResponseHeadersRead; one deadline covers the body too.
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(client.Timeout);
        ValidateUrl(url, allowPrivateHosts);
        using var response = followRedirects
            ? await GoHttp.GetAsync(client, GoHttp.AsWritten(url), cts.Token, next => ValidateUrl(next.OriginalString, allowPrivateHosts),
                refuseClientRedirects: !allowPrivateHosts)
                .ConfigureAwait(false)
            : await SendOnceAsync(client, GoHttp.AsWritten(url), cts.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new HttpRequestException($"{what} API returned non-200 status: {(int)response.StatusCode}");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
        using var body = new MemoryStream();
        var buffer = new byte[16 << 10];
        int read;
        while ((read = await stream.ReadAsync(buffer, cts.Token).ConfigureAwait(false)) > 0)
        {
            if (body.Length + read > maxBytes) throw new InvalidOperationException($"{what} response exceeds size cap");
            body.Write(buffer, 0, read);
        }
        return System.Text.Encoding.UTF8.GetString(body.GetBuffer(), 0, (int)body.Length);
    }

    private static async Task<HttpResponseMessage> SendOnceAsync(HttpClient client, Uri url, CancellationToken token)
    {
        using var request = GoHttp.NewGet(url);
        return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
    }

    /// <summary>
    /// A handler that connects only to public addresses, judged where the socket is opened (after name resolution, on
    /// every redirect and every attempt), so a DNS answer that changes between the URL check and the connection cannot
    /// reach an internal host. It ignores the environment proxy, which would connect on its behalf and hide the address,
    /// and leaves redirects to the caller. With <paramref name="allowPrivateHosts"/> it is a plain handler.
    /// </summary>
    public static SocketsHttpHandler CreateGuardedHandler(bool allowPrivateHosts)
    {
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
        if (!allowPrivateHosts) GuardConnections(handler);
        return handler;
    }

    // allowed is a test seam: the default is public addresses only, and a local stub needs one more.
    // blocked builds the error for a host with no allowed address.
    internal static void GuardConnections(SocketsHttpHandler handler, Func<IPAddress, bool>? allowed = null,
        Func<string, Exception>? blocked = null)
    {
        handler.UseProxy = false;
        handler.ConnectCallback = async (ctx, ct) =>
        {
            // A literal is judged as written: Dns refuses 0.0.0.0 with its own error.
            var addrs = IPAddress.TryParse(ctx.DnsEndPoint.Host, out var literal)
                ? [literal]
                : await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct).ConfigureAwait(false);
            var pub = addrs.Where(allowed ?? IsPublicAddress).ToArray();
            if (pub.Length == 0)
            {
                throw blocked?.Invoke(ctx.DnsEndPoint.Host)
                    ?? new InvalidOperationException($"host '{ctx.DnsEndPoint.Host}' has no public address");
            }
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
        };
    }

    /// <summary>
    /// Throws when <paramref name="url"/> is not a safe resolution target.
    /// When <paramref name="allowPrivateHosts"/> is false, loopback / link-local
    /// / private / unspecified addresses are rejected.
    /// </summary>
    public static void ValidateUrl(string url, bool allowPrivateHosts)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            throw new InvalidOperationException($"DID resolver URL is not absolute: {url}");
        }
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException(
                $"DID resolver URL scheme '{uri.Scheme}' is not allowed (only http/https)");
        }
        if (allowPrivateHosts)
        {
            return;
        }

        foreach (var addr in HostAddresses(uri))
        {
            if (IsBlocked(addr))
            {
                throw new InvalidOperationException(
                    $"DID resolver host '{uri.Host}' resolves to blocked address {addr} (private/loopback/link-local)");
            }
        }
    }

    private static IEnumerable<IPAddress> HostAddresses(Uri uri)
    {
        if (IPAddress.TryParse(uri.Host, out var literal))
        {
            return new[] { literal };
        }
        if (uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return new[] { IPAddress.Loopback };
        }
        try
        {
            return Dns.GetHostAddresses(uri.Host);
        }
        catch (SocketException)
        {
            // Unresolvable host: treat as blocked by returning an unspecified addr.
            return new[] { IPAddress.Any };
        }
    }

    // Defer to the full NonPublic table + IPv6-embedded-IPv4 unwrapping used by IsPublicAddress,
    // so [::ffff:10.0.0.1] and ranges like 198.18.0.0/15 or 240.0.0.0/4 are rejected too.
    private static bool IsBlocked(IPAddress addr) => !IsPublicAddress(addr);

    private static readonly IPNetwork[] NonPublic = new[]
    {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.88.99.2/32", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
        "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "64:ff9b:1::/48", "100::/64", "100:0:0:1::/64", "2001::/23", "2001:db8::/32", "3fff::/20", "5f00::/16",
        "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
    }.Select(IPNetwork.Parse).ToArray();

    /// <summary>
    /// Strict check used for @context fetches (table of go processor.isPublicAddr: the IANA special-purpose
    /// registries' non-global entries plus multicast and site-local). An IPv6 address carrying an IPv4 address
    /// (mapped, ::/96, NAT64, 6to4) is judged by that IPv4 address.
    /// </summary>
    public static bool IsPublicAddress(IPAddress ip)
    {
        var b = ip.GetAddressBytes(); // the scope id is dropped
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            ip = new IPAddress(b);
            if (ip.IsIPv4MappedToIPv6 || IPNetwork.Parse("::/96").Contains(ip) || IPNetwork.Parse("64:ff9b::/96").Contains(ip))
                ip = new IPAddress(b[12..16]);
            else if (b[0] == 0x20 && b[1] == 0x02)
                ip = new IPAddress(b[2..6]);
        }
        return !NonPublic.Any(n => n.Contains(ip));
    }
}
