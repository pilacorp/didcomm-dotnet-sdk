using Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Tests.Credential.Vc;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

/// <summary>Redirects as Go v1.14.1; the expected values were printed by a Go program.</summary>
public class GoHttpTests
{
    [Theory]
    [InlineData("/ok/a b", "http://h.test:8/ok/a%20b")]
    [InlineData("/ok/a\\b", "http://h.test:8/ok/a%5Cb")]
    [InlineData("\\\\h\\x", "http://h.test:8/a/b%41/%5C%5Ch%5Cx")]
    [InlineData("//e.test/ok", "http://e.test/ok")]
    [InlineData("///x", "http://h.test:8///x")]
    [InlineData("//", "http://h.test:8/a/b%41/c?k=1")]
    [InlineData("http:\\\\e.test\\ok", null)]
    [InlineData("http://e.test\\ok", null)]
    [InlineData("http://e.test/ok x", "http://e.test/ok%20x")]
    [InlineData("/ok/é", "http://h.test:8/ok/%C3%A9")]
    [InlineData("?q=1", "http://h.test:8/a/b%41/c?q=1")]
    [InlineData("#frag", "http://h.test:8/a/b%41/c?k=1")]
    [InlineData("/ok/%2e%2e/x", "http://h.test:8/ok/%2e%2e/x")]
    [InlineData("/ok/%zz", null)]
    [InlineData("ftp://e.test/x", null)]
    [InlineData("http://[::1", null)]
    [InlineData("http://u:p@e.test/ui", "http://u:p@e.test/ui")]
    [InlineData("/ok/a{b}|c^d`e\"f<g>!*()'", "http://h.test:8/ok/a%7Bb%7D%7Cc%5Ed%60e%22f%3Cg%3E%21%2A%28%29%27")]
    [InlineData("/!*()'[]", "http://h.test:8/!*()'[]")]
    [InlineData(":x", null)]
    [InlineData("http:ok", null)]
    [InlineData("/ok/a b%41%2F", "http://h.test:8/ok/a%20bA/")]
    [InlineData("a:b", null)]
    [InlineData("..", "http://h.test:8/a/")]
    [InlineData("../../../z", "http://h.test:8/z")]
    [InlineData("d/..", "http://h.test:8/a/b%41/")]
    [InlineData("http:///x", null)]
    [InlineData("/x#%zz", null)]
    [InlineData("http://u v@e.test/", null)]
    public void RedirectTargets(string location, string? want)
    {
        var current = new Uri("http://h.test:8/a/b%41/c?k=1", new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
        Assert.Equal(want, GoHttp.Resolve(current, location)?.OriginalString);
    }

    // The same rules in digitalcredential: what Go's HTTPResolver asked for after the redirect, null where it failed.
    [Theory]
    [InlineData("/ok/a b", "https://h.test/ok/a%20b")]
    [InlineData("/ok/a\\b", "https://h.test/ok/a%5Cb")]
    [InlineData("\\\\h\\x", "https://h.test/a/b%41/%5C%5Ch%5Cx")]
    [InlineData("https://e.test\\ok", null)]
    [InlineData("//e.test\\x", null)]
    [InlineData("https://e.test/ok x", "https://e.test/ok%20x")]
    [InlineData("http://e.test/x", null)]
    [InlineData("https://u:p@e.test/ui", null)]
    [InlineData("/ok/%2e%2e/x", "https://h.test/ok/%2e%2e/x")]
    public async Task DigitalCredentialRedirects(string location, string? go)
    {
        var seen = new List<string>();
        var client = new HttpClient(new Redirecting(request =>
        {
            seen.Add(request.RequestUri!.OriginalString);
            var response = new HttpResponseMessage(seen.Count == 1 ? System.Net.HttpStatusCode.Found : System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent("{}", System.Text.Encoding.UTF8, "application/json"),
                RequestMessage = request,
            };
            if (seen.Count == 1) response.Headers.TryAddWithoutValidation("Location", location);
            return response;
        }));
        var resolver = new HttpTypeMetadataResolver(new() { HttpClient = client, DisableCache = true, Redirects = RedirectPolicy.Any });
        var error = await Record.ExceptionAsync(() => resolver.GetMetadataAsync(new("https://h.test/a/b%41/c?k=1")));
        Assert.Equal(go, error == null ? seen[^1] : null);
    }

    private sealed class Redirecting(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(answer(request));
    }

    private const string Body = "{\"id\":\"did:x\",\"data\":{\"id\":\"did:x\",\"credentialSubject\":{}}}";

    // /N redirects N times before the document.
    private static LoopbackRedirects Chain() => new(path =>
    {
        var n = int.Parse(path.Split('/')[1]);
        return n == 0 ? (200, null, Body) : (302, $"/{n - 1}/d", "");
    });

    [Theory]
    [InlineData(1, true)]
    [InlineData(9, true)]
    [InlineData(10, false)]
    public void DefaultClients_FollowAtMostNineRedirects(int redirects, bool ok)
    {
        using var stub = Chain();
        var resolve = Record.Exception(() => new VerificationMethodResolver($"{stub.Url}/{redirects}").ResolveDocument("d"));
        var fetch = Record.Exception(() => new StatusListClient().FetchStatusListCredential($"{stub.Url}/{redirects}/d"));
        Assert.Equal((ok, ok), (resolve == null, fetch == null));
    }

    // VP-155, VC-049: without a resolver the default one is built on the base URL, loopback included.
    [Fact]
    public void WithoutAResolver_VerifyReadsTheDidDocumentFromTheBaseUrl()
    {
        var raw = System.Text.Encoding.UTF8.GetBytes(
            System.Text.Json.JsonSerializer.Serialize(VcFixture.SignedJson().Serialize()));
        var issuer = VcFixture.Contents().Issuer;
        using var stub = new LoopbackRedirects(path =>
            (200, null, System.Text.Json.JsonSerializer.Serialize(VcFixture.Resolver.ResolveDocument(issuer))));
        Pila.CredentialSdk.DidComm.Credential.Vc.Credential.ParseCredential(
            raw, CredentialOpts.WithVerifyProof(), CredentialOpts.WithBaseUrl(stub.Url), CredentialOpts.WithResolver(null!));
        Assert.Equal("/" + issuer, stub.Paths[0]);
    }

    [Fact]
    public void GuardedClients_RefuseLoopback_AndTheResolverKeepsATrailingSlash()
    {
        using var stub = new LoopbackRedirects(path => (200, null, Body));
        Assert.ThrowsAny<Exception>(() => new StatusListClient(allowPrivateHosts: false).FetchStatusListCredential(stub.Url));
        Assert.ThrowsAny<Exception>(() => new VerificationMethodResolver(stub.Url, allowPrivateHosts: false).ResolveDocument("d"));
        Assert.Empty(stub.Paths);
        new VerificationMethodResolver(stub.Url + "/").ResolveDocument("d");
        Assert.Equal("//d", Assert.Single(stub.Paths));
    }
}

/// <summary>A loopback HTTP stub answering by request path.</summary>
internal sealed class LoopbackRedirects : IDisposable
{
    private readonly System.Net.Sockets.TcpListener _listener = new(System.Net.IPAddress.Loopback, 0);
    public string Url { get; }
    public List<string> Paths { get; } = new();

    public LoopbackRedirects(Func<string, (int Status, string? Location, string Body)> route)
    {
        _listener.Start();
        Url = $"http://127.0.0.1:{((System.Net.IPEndPoint)_listener.LocalEndpoint).Port}";
        _ = Task.Run(async () =>
        {
            while (true)
            {
                using var client = await _listener.AcceptTcpClientAsync();
                var stream = client.GetStream();
                var buffer = new byte[4096];
                var n = await stream.ReadAsync(buffer);
                var path = System.Text.Encoding.UTF8.GetString(buffer, 0, n).Split(' ')[1];
                Paths.Add(path);
                var (status, location, body) = route(path);
                var header = location == null ? "" : $"Location: {location}\r\n";
                await stream.WriteAsync(System.Text.Encoding.UTF8.GetBytes(
                    $"HTTP/1.1 {status} X\r\n{header}Content-Length: {System.Text.Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}"));
            }
        });
    }

    public void Dispose() => _listener.Stop();
}
