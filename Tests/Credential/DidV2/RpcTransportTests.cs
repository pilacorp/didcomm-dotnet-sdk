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
}
