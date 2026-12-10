using System.Net;
using System.Net.Sockets;
using Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.VerificationMethod;

/// <summary>
/// allowPrivateHosts: false must hold where the socket is opened, not only in the URL check that runs before it
/// (a name that answers a public address to that check and 127.0.0.1 to the connection: DNS rebinding).
/// </summary>
public class StrictTransportTests
{
    // Go's default client has no such guard (the default stays permissive); only the strict option adds it.
    [Fact]
    public void StrictClients_UseTheGuardedTransport_AndTheDefaultsDoNot()
    {
        Assert.Same(GoHttp.StrictClient, new VerificationMethodResolver("http://example.test", allowPrivateHosts: false).Transport);
        Assert.Same(GoHttp.StrictClient, new StatusListClient(allowPrivateHosts: false).Transport);
        Assert.Same(GoHttp.DefaultClient, new VerificationMethodResolver("http://example.test").Transport);
        Assert.Same(GoHttp.DefaultClient, new StatusListClient().Transport);
    }

    [Fact]
    public async Task StrictClient_RefusesToDialLoopback_WithoutAnyUrlCheck()
    {
        using var stub = new LoopbackRedirects(_ => (200, null, "{}"));
        var port = new Uri(stub.Url).Port;
        // "localhost" and the literal both end at 127.0.0.1; the callback sees the address it would dial.
        foreach (var host in new[] { "localhost", "127.0.0.1" })
        {
            await Assert.ThrowsAnyAsync<HttpRequestException>(() => GoHttp.StrictClient.GetStringAsync($"http://{host}:{port}/"));
        }
        Assert.Empty(stub.Paths);
        // Control: the same stub answers a client that is not guarded.
        Assert.Equal("{}", await GoHttp.DefaultClient.GetStringAsync(stub.Url));
    }

    [Fact]
    public async Task GuardedHandler_JudgesTheAddressItDials_NotTheName()
    {
        using var stub = new LoopbackRedirects(_ => (200, null, "{}"));
        var port = new Uri(stub.Url).Port;
        // A name the pre-check would never have seen: whatever it resolves to is what is judged.
        var handler = ResolverGuard.CreateGuardedHandler(allowPrivateHosts: false);
        Assert.False(handler.UseProxy);
        Assert.False(handler.AllowAutoRedirect);
        using var guarded = new HttpClient(handler);
        await Assert.ThrowsAnyAsync<HttpRequestException>(() => guarded.GetStringAsync($"http://localhost:{port}/"));
        Assert.Empty(stub.Paths);

        // Same handler with the loopback address allowed: it connects, so the refusal above was the address check.
        var open = new SocketsHttpHandler();
        ResolverGuard.GuardConnections(open, allowed: _ => true);
        using var allowed = new HttpClient(open);
        Assert.Equal("{}", await allowed.GetStringAsync($"http://localhost:{port}/"));
    }

    [Fact]
    public async Task StrictMode_RefusesAClientThatFollowsRedirectsOnItsOwn()
    {
        using var stub = new LoopbackRedirects(p => p == "/a" ? (302, "/b", "") : (200, null, "{}"));
        using var following = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = true });
        var error = await Assert.ThrowsAsync<HttpRequestException>(async () =>
            (await GoHttp.GetAsync(following, new Uri(stub.Url + "/a"), default, refuseClientRedirects: true)).Dispose());
        Assert.Contains("followed a redirect", error.Message);

        // A client that leaves redirects to the caller is fine, and the caller sees the 302.
        using var manual = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false });
        using var response = await GoHttp.GetAsync(manual, new Uri(stub.Url + "/b"), default, refuseClientRedirects: true);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // Owner rule (2026-11-19): untrusted-fetch limits follow Go, which reads a body without a limit (and a schema
    // without a timeout); a cap is something the caller asks for.
    [Fact]
    public void FetchLimits_DefaultToGosNone_AndStayConfigurable()
    {
        Assert.Equal(int.MaxValue, new VerificationMethodResolver("http://x.test").MaxResponseBytes);
        Assert.Equal(int.MaxValue, new StatusListClient().MaxResponseBytes);
        Assert.Equal(int.MaxValue, new StatusListClient().MaxListBytes);
        Assert.Equal(int.MaxValue, Pila.CredentialSdk.DidComm.Credential.Common.Schema.CredentialSchemaValidator.MaxSchemaBytes);
        Assert.Equal(Timeout.InfiniteTimeSpan, GoHttp.NoTimeoutClient.Timeout);

        // A document past the old 16 MiB schema cap and well past any small cap is read; with a cap it is refused.
        var padding = new string('a', 20 << 20);
        using var stub = new LoopbackRedirects(_ => (200, null, "{\"id\":\"did:x\",\"pad\":\"" + padding + "\"}"));
        Assert.Equal("did:x", new VerificationMethodResolver(stub.Url).ResolveDocument("d").Id);
        Assert.ThrowsAny<Exception>(() => new VerificationMethodResolver(stub.Url) { MaxResponseBytes = 1 << 20 }.ResolveDocument("d"));
    }
}
