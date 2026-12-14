using System.Net;
using System.Net.Sockets;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.VerificationMethod;

public class ResolverCancellationTests // CM-A15: Go's resolver takes a context
{
    [Fact]
    public async Task CancellingStopsAStalledResolution()
    {
        // Accepts the connection and never answers.
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var resolver = new VerificationMethodResolver($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}");
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
            var started = DateTime.UtcNow;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => resolver.ResolveDocumentAsync("did:example:a", cts.Token));
            Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(5));
        }
        finally { listener.Stop(); }
    }

    [Fact]
    public void ACancelledTokenStopsAnyResolver()
    {
        IDidDocumentResolver resolver = new StaticDidResolver();
        Assert.ThrowsAny<OperationCanceledException>(
            () => resolver.ResolveDocument("did:example:a", new CancellationToken(canceled: true)));
    }
}
