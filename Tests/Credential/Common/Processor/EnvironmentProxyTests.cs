using System.Net;
using System.Net.Sockets;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Processor;

public class EnvironmentProxyTests
{
    private const string Host = "proxy-probe.invalid";

    // HTTP_PROXY, HTTPS_PROXY and ALL_PROXY become HttpClient.DefaultProxy, which .NET reads once per process, so
    // the test sets that property. Only the probe host is proxied: tests running in parallel are not affected.
    private sealed class ProbeProxy(Uri proxy) : IWebProxy
    {
        public ICredentials? Credentials { get; set; }
        public Uri GetProxy(Uri destination) => proxy;
        public bool IsBypassed(Uri host) => host.Host != Host;
    }

    [Fact]
    public async Task DefaultGuardedClientsIgnoreTheEnvironmentProxy() // DI-196
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var hits = 0;
        var serving = Task.Run(async () =>
        {
            while (true)
            {
                using var socket = await listener.AcceptTcpClientAsync();
                Interlocked.Increment(ref hits);
                var stream = socket.GetStream();
                _ = await stream.ReadAsync(new byte[4096]);
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}"));
            }
        });
        var previous = HttpClient.DefaultProxy;
        HttpClient.DefaultProxy = new ProbeProxy(
            new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}"));
        try
        {
            // The probe works: an ordinary client goes through it.
            using var ordinary = new HttpClient(new SocketsHttpHandler());
            Assert.Equal("{}", await ordinary.GetStringAsync($"http://{Host}/"));
            Assert.Equal(1, hits);

            // New instances: a handler keeps the proxy it saw on its first request.
            foreach (var client in new[] { ContextFetcher.CreatePublicOnlyClient(), SafeHttp.NewDefaultClient() })
            {
                using (client)
                {
                    var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"http://{Host}/"));
                    // It looked the destination itself up. Through the proxy it would have been asked to connect to
                    // 127.0.0.1 and refused it as non-public instead.
                    Assert.IsType<SocketException>(error.GetBaseException());
                }
            }
            Assert.Equal(1, hits);
        }
        finally
        {
            HttpClient.DefaultProxy = previous;
            listener.Stop();
        }
    }
}
