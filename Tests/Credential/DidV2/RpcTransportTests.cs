using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Numerics;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;

/// <summary>Go dials http, ws and IPC endpoints; so does EthRpcClient.</summary>
public class RpcTransportTests
{
    private static readonly byte[] Reply = Encoding.UTF8.GetBytes("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x2a\"}\n");

    [Fact]
    public async Task WebSocketEndpoint()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var server = Task.Run(async () =>
        {
            var context = await listener.GetContextAsync();
            var socket = (await context.AcceptWebSocketAsync(null)).WebSocket;
            await socket.ReceiveAsync(new byte[4096].AsMemory(), default);
            await socket.SendAsync(Reply[..10], WebSocketMessageType.Text, false, default); // split frames
            await socket.SendAsync(Reply[10..], WebSocketMessageType.Text, true, default);
        });
        Assert.Equal(new BigInteger(42), new EthRpcClient($"ws://127.0.0.1:{port}/").ChainId());
        await server;
    }

    [Fact]
    public async Task IpcEndpoint()
    {
        var path = Path.Combine(Path.GetTempPath(), $"rpc-{Environment.ProcessId}.ipc");
        File.Delete(path);
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen(1);
        var server = Task.Run(async () =>
        {
            using var peer = await listener.AcceptAsync();
            await peer.ReceiveAsync(new byte[4096]);
            await peer.SendAsync(Reply[..10]);
            await Task.Delay(20);
            await peer.SendAsync(Reply[10..]);
        });
        try
        {
            Assert.Equal(new BigInteger(42), new EthRpcClient(path).ChainId());
            await server;
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void UnknownSchemeIsRefused() =>
        Assert.Throws<InvalidOperationException>(() => new EthRpcClient("ftp://node").ChainId());

    // As Go's url.Parse: without a scheme, a first path segment with a colon is no path ("127.0.0.1:8545" fails in
    // ethclient.Dial), while a colon after a slash, a query or a fragment leaves an IPC path.
    [Theory]
    [InlineData("127.0.0.1:8545", false)]
    [InlineData("[::1]:8545", false)]
    [InlineData("my_host:8545", false)]
    [InlineData("localhost:8545", false)]
    [InlineData("/tmp/x.ipc", true)]
    [InlineData("./a:b", true)]
    [InlineData("a/b:c", true)]
    [InlineData("/a:b", true)]
    [InlineData("x.ipc?q:1", true)]
    [InlineData("a#b:c", true)]
    [InlineData("1abc.ipc", true)]
    public void SchemelessHostPortIsNotAnIpcPath(string url, bool supported)
    {
        Assert.Equal(supported, JsonRpcTransport.Supports(url));
        var contract = new DidRegistryContract(new DidContractConfig { ContractAddress = "0x" + new string('1', 40), ChainId = 1, RpcUrl = url });
        // An unsupported URL builds no client, so the read fails as with no URL at all.
        var e = Assert.ThrowsAny<Exception>(() => contract.GetNonce("0x" + new string('2', 40)));
        Assert.Equal(supported, !e.Message.Contains("not initialized"));
    }

    // go-ethereum's hexutil.Bytes reads 0X like 0x, and "" as no bytes; odd length or a doubled prefix is refused.
    [Theory]
    [InlineData("0x0102", "0102")]
    [InlineData("0X0102", "0102")]
    [InlineData("0x", "")]
    [InlineData("", "")]
    [InlineData("0x012", null)]
    [InlineData("0x0x01", null)]
    [InlineData("0102", null)]
    public void CallResultTakesUpperCasePrefix(string result, string? want)
    {
        using var node = new RpcStub((_, _) => result);
        var client = new EthRpcClient(node.Url);
        var to = "0x" + new string('1', 40);
        if (want == null) Assert.ThrowsAny<Exception>(() => client.CallContract(to, []));
        else Assert.Equal(want, Convert.ToHexString(client.CallContract(to, [])).ToLowerInvariant());
    }

    // A node that takes the connection and never replies ends the call at the deadline over ws and over IPC, as the
    // HttpClient timeout does over http (the real one is the HttpClient default of 100 s).
    [Fact]
    public async Task SilentNodeEndsAtTheDeadline()
    {
        var path = Path.Combine(Path.GetTempPath(), $"silent-{Environment.ProcessId}.ipc");
        File.Delete(path);
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen(1);
        var server = Task.Run(async () =>
        {
            using var peer = await listener.AcceptAsync();
            await peer.ReceiveAsync(new byte[4096]);
            await Task.Delay(1000);
        });
        try
        {
            await Assert.ThrowsAsync<TimeoutException>(() => JsonRpcTransport.SendAsync(path, "{}", default, TimeSpan.FromMilliseconds(200)));
            await server;
        }
        finally { File.Delete(path); }

        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        using var http = new HttpListener();
        http.Prefixes.Add($"http://127.0.0.1:{port}/");
        http.Start();
        var ws = Task.Run(async () =>
        {
            var socket = (await (await http.GetContextAsync()).AcceptWebSocketAsync(null)).WebSocket;
            await socket.ReceiveAsync(new byte[4096].AsMemory(), default);
            await Task.Delay(1000);
        });
        await Assert.ThrowsAsync<TimeoutException>(() => JsonRpcTransport.SendAsync($"ws://127.0.0.1:{port}/", "{}", default, TimeSpan.FromMilliseconds(200)));
        await ws;
    }
}
