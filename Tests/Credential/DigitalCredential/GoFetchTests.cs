using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

/// <summary>
/// Retrieval over real loopback sockets. The server sends the bytes a Go test inside internal/safehttp of v1.14.1
/// sent, and each expected text is the error Go returned.
/// </summary>
public sealed class GoFetchTests : IDisposable
{
    private readonly TcpListener _server = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();

    public GoFetchTests()
    {
        _server.Start();
        _ = AcceptAsync();
    }

    public void Dispose()
    {
        _stop.Cancel();
        _server.Stop();
    }

    private int Port => ((IPEndPoint)_server.LocalEndpoint).Port;

    private static byte[] Gzip(int n, CompressionLevel level)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, level, leaveOpen: true)) gzip.Write(Encoding.ASCII.GetBytes(new string('a', n)));
        return output.ToArray();
    }

    private async Task AcceptAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                _ = ServeAsync(await _server.AcceptTcpClientAsync(_stop.Token));
            }
            catch (Exception) when (_stop.IsCancellationRequested)
            {
            }
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using var connection = client;
        try
        {
            var stream = client.GetStream();
            var request = new StringBuilder();
            var buffer = new byte[4096];
            while (!request.ToString().Contains("\r\n\r\n"))
            {
                var n = await stream.ReadAsync(buffer, _stop.Token);
                if (n == 0) return;
                request.Append(Encoding.Latin1.GetString(buffer, 0, n));
                if (!"GET ".StartsWith(request.ToString(0, Math.Min(4, request.Length)), StringComparison.Ordinal))
                {
                    await Write("HTTP/1.1 400 Bad Request\r\n\r\n"); // a TLS hello
                    return;
                }
            }
            Task Write(string s) => stream.WriteAsync(Encoding.Latin1.GetBytes(s), _stop.Token).AsTask();
            async Task Ok(string headers, byte[] body)
            {
                await Write($"HTTP/1.1 200 OK\r\nConnection: close\r\n{headers}Content-Length: {body.Length}\r\n\r\n");
                await stream.WriteAsync(body, _stop.Token);
            }
            Task Redirect(string to) => Write($"HTTP/1.1 302 Found\r\nConnection: close\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n");
            const string json = "Content-Type: application/json\r\n";
            const string head = $"HTTP/1.1 200 OK\r\nConnection: close\r\n{json}";
            switch (request.ToString().Split(' ')[1].Split('?')[0])
            {
                case "/404": await Write("HTTP/1.1 404 Nope secret\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"); break;
                case "/ct": await Ok("Content-Type: text/secret\r\n", "{}"u8.ToArray()); break;
                case "/noct": await Ok("", "{}"u8.ToArray()); break;
                case "/big": await Ok(json, Encoding.ASCII.GetBytes(new string('a', 101))); break;
                case "/ftp": await Redirect("ftp://x.example/?secret"); break;
                case "/userinfo": await Redirect("http://u:secret@127.0.0.1/"); break;
                case "/badlocation": await Redirect("http://127.0.0.1/%zz?secret"); break;
                case "/other": await Redirect("http://other.example/?secret"); break;
                case "/loop": await Redirect("/loop?secret"); break;
                case "/trunc": await Write($"{head}Content-Length: 50\r\n\r\n0123456789"); break;
                case "/chunk": await Write($"{head}Transfer-Encoding: chunked\r\n\r\nzz\r\nsecret\r\n"); break;
                case "/stallhead": await Task.Delay(3000, _stop.Token); break;
                case "/stallbody":
                    await Write($"{head}Content-Length: 50\r\n\r\n0123456789");
                    await Task.Delay(3000, _stop.Token);
                    break;
                case "/trickle":
                    await Write($"{head}Content-Length: 50\r\n\r\n");
                    for (var i = 0; i < 50; i++)
                    {
                        await Write("a");
                        await Task.Delay(100, _stop.Token);
                    }
                    break;
                case "/gzipsmall": await Ok(json + "Content-Encoding: gzip\r\n", Gzip(1000, CompressionLevel.SmallestSize)); break;
                case "/gzipbig": await Ok(json + "Content-Encoding: gzip\r\n", Gzip(90, CompressionLevel.NoCompression)); break;
                case "/headers": await Ok($"{json}X-Big: {new string('a', 70 << 10)}\r\n", "{}"u8.ToArray()); break;
                case "/garbage": await Write("secret garbage\r\n\r\n"); break;
                case "/empty": break;
                default: await Ok(json, "{}"u8.ToArray()); break;
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or SocketException)
        {
        }
    }

    private static readonly FetchLimits Limits = new(100)
    {
        Timeout = TimeSpan.FromMilliseconds(700),
        AllowHttp = true,
        Follow = (start, target) => start.Host == target.Host && start.EffectivePort == target.EffectivePort,
    };

    private static HttpClient Plain() => new(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false, MaxResponseHeadersLength = 64 });

    private async Task<string> Text(HttpClient client, string url, FetchLimits? limits = null)
    {
        try
        {
            var (body, _) = await SafeHttp.GetAsync(client, url, ["application/json", "application/jwk-set+json"], limits ?? Limits, default);
            return "OK " + Convert.ToHexString(body[..2]).ToLowerInvariant();
        }
        catch (FetchException e)
        {
            return e.Message.Replace($"127.0.0.1:{Port}", "ADDR");
        }
    }

    [Theory] // DC-355
    [InlineData("http://a.example/x?secret", false, "safehttp: URL is not https with a host and no userinfo")]
    [InlineData("https://u:pw@a.example/?secret", false, "safehttp: URL is not https with a host and no userinfo")]
    [InlineData("https:///x?secret", false, "safehttp: URL is not https with a host and no userinfo")]
    [InlineData("ftp://a.example/secret", false, "safehttp: URL is not https with a host and no userinfo")]
    [InlineData("ftp://a.example/secret", true, "safehttp: URL is not http or https with a host and no userinfo")]
    public async Task RefusedUrlText(string url, bool http, string go) => Assert.Equal(go, await Text(Plain(), url, Limits with { AllowHttp = http }));

    [Theory] // DC-355, DC-359, DC-360
    [InlineData("404", "safehttp: status 404")]
    [InlineData("ct", "safehttp: content type is not application/json or application/jwk-set+json")]
    [InlineData("noct", "safehttp: content type is not application/json or application/jwk-set+json")]
    [InlineData("big", "safehttp: body over 100 bytes")]
    [InlineData("ftp", "safehttp: Get: redirect to a URL that is not http or https with a host and no userinfo")]
    [InlineData("userinfo", "safehttp: Get: redirect to a URL that is not http or https with a host and no userinfo")]
    [InlineData("badlocation", "safehttp: Get: request failed")]
    [InlineData("other", "safehttp: Get: redirect refused")]
    [InlineData("loop", "safehttp: Get: more than 3 redirects")]
    [InlineData("trunc", "safehttp: Get: reading body failed")]
    [InlineData("chunk", "safehttp: Get: reading body failed")]
    [InlineData("stallhead", "safehttp: Get: context deadline exceeded")]
    [InlineData("stallbody", "safehttp: Get: reading body: context deadline exceeded")]
    [InlineData("trickle", "safehttp: Get: reading body: context deadline exceeded")] // the timeout is for the whole fetch
    [InlineData("gzipsmall", "OK 1f8b")] // 1000 bytes once inflated, over the cap: handed on as sent
    [InlineData("gzipbig", "safehttp: body over 100 bytes")] // the bytes sent are counted
    [InlineData("headers", "safehttp: Get: request failed")]
    [InlineData("garbage", "safehttp: Get: request failed")]
    [InlineData("empty", "safehttp: Get: request failed")]
    public async Task ServerText(string path, string go) => Assert.Equal(go, await Text(Plain(), $"http://127.0.0.1:{Port}/{path}?secret=1"));

    [Fact] // DC-355, DC-356
    public async Task CallerClientNetworkText()
    {
        Assert.Equal("safehttp: Get: request failed", await Text(Plain(), $"https://127.0.0.1:{Port}/?secret"));
        Assert.Equal("safehttp: Get: \"dial tcp 127.0.0.1:1: connect: connection refused\"", await Text(Plain(), "http://127.0.0.1:1/secret?x"));
    }

    [Theory] // DC-348..350, DC-355, DC-356: the default client
    [InlineData("https://127.0.0.1/secret?x", "safehttp: Get: \"dial tcp 127.0.0.1:443: safehttp: blocked address: 127.0.0.1:443\"")]
    [InlineData("https://203.0.113.1:8443/secret?x", "safehttp: Get: \"dial tcp 203.0.113.1:8443: safehttp: blocked address: 203.0.113.1:8443\"")]
    [InlineData("https://[::1]/secret?x", "safehttp: Get: \"dial tcp [::1]:443: safehttp: blocked address: [::1]:443\"")]
    [InlineData("http://0.0.0.0/secret?x", "safehttp: Get: \"dial tcp 0.0.0.0:80: safehttp: blocked address: 0.0.0.0:80\"")]
    [InlineData("http://[::ffff:10.0.0.1]:81/secret?x", "safehttp: Get: \"dial tcp 10.0.0.1:81: safehttp: blocked address: 10.0.0.1:81\"")]
    public async Task DefaultClientText(string url, string go) => Assert.Equal(go, await Text(SafeHttp.DefaultClient, url));

    [Fact] // DC-356: cut to 200 characters and quoted. The name is too long to be sent to a DNS server.
    public async Task LongHostText()
    {
        var host = string.Concat(Enumerable.Repeat(new string('a', 60) + ".", 5)) + "invalid";
        Assert.Equal($"safehttp: Get: \"{("dial tcp: lookup " + host)[..200]}\"", await Text(SafeHttp.DefaultClient, $"https://{host}/secret?x"));
    }

    [Theory] // DC-355: each retrieval is named, as Go wraps it
    [InlineData("issuer", "x", "issuermeta: fetching the issuer metadata: safehttp: status 500")]
    [InlineData("issuer", "moved", "issuermeta: fetching the issuer metadata: safehttp: Get: redirect refused: the redirect leaves the origin of the URL requested for a target Config.Redirects does not allow; the issuer must serve it from that origin, or the verifier allows the target with RedirectTo")]
    [InlineData("issuer", "jwks", "issuermeta: fetching the JWK Set: safehttp: status 500")]
    [InlineData("type", "x", "typemeta: fetching the Type Metadata: safehttp: status 500")]
    [InlineData("type", "moved", "typemeta: fetching the Type Metadata: safehttp: Get: redirect refused: the redirect leaves the origin of the URL requested for a target Config.Redirects does not allow; the publisher must serve it from that origin, or the verifier allows the target with RedirectTo")]
    [InlineData("status", "x", "statuslist: safehttp: status 500")]
    public async Task RetrievalText(string what, string name, string go)
    {
        var stub = new Stub(r => r.RequestUri!.Segments[^1] switch
        {
            "moved" => Redirect("https://other.example/?secret"),
            "jwks" => Response("{\"issuer\":\"https://a.example/jwks\",\"jwks_uri\":\"https://a.example/keys?secret\"}"),
            _ => Response("", status: HttpStatusCode.InternalServerError),
        });
        var url = "https://a.example/" + name;
        var e = await Assert.ThrowsAsync<FetchException>(() => what switch
        {
            "issuer" => new IssuerMetadataResolver(new() { HttpClient = stub.Client }).GetKeysAsync(url),
            "type" => new HttpTypeMetadataResolver(new() { HttpClient = stub.Client }).GetMetadataAsync(new TypeMetadataRef(url)),
            _ => new StatusChecker(new() { Issuers = Issuers, HttpClient = stub.Client }).GetStatusAsync(new StatusRef(url, 0), "i"),
        });
        Assert.Equal(go, e.Message);
    }

    [Fact] // DC-351
    public async Task EnvironmentProxyIsNotUsed()
    {
        string[] names = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"];
        var before = names.Select(Environment.GetEnvironmentVariable).ToArray();
        using var proxy = new TcpListener(IPAddress.Loopback, 0);
        proxy.Start();
        try
        {
            foreach (var name in names) Environment.SetEnvironmentVariable(name, "http://" + proxy.LocalEndpoint);
            using var client = SafeHttp.NewDefaultClient(); // made after the variables are set
            Assert.Equal("safehttp: Get: \"dial tcp 203.0.113.1:80: safehttp: blocked address: 203.0.113.1:80\"", await Text(client, "http://203.0.113.1/"));
            Assert.Equal("safehttp: Get: \"dial tcp 203.0.113.1:443: safehttp: blocked address: 203.0.113.1:443\"", await Text(client, "https://203.0.113.1/"));
            Assert.False(proxy.Pending());
        }
        finally
        {
            foreach (var (name, value) in names.Zip(before)) Environment.SetEnvironmentVariable(name, value);
        }
    }
}
