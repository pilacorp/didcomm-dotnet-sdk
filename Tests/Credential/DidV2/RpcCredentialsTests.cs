using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Numerics;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;

/// <summary>
/// user:password in an RPC URL as go-ethereum v1.16.7 sends it. The expected headers were printed by a Go program that
/// dialed ethclient.Dial(url).ChainID() against a server that records Authorization (http and ws).
/// </summary>
public class RpcCredentialsTests
{
    private static readonly byte[] Reply = Encoding.UTF8.GetBytes("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x2a\"}\n");

    private static HttpListener Listen(out int port)
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        return listener;
    }

    [Theory]
    [InlineData("user:secret", "Basic dXNlcjpzZWNyZXQ=")]
    [InlineData("us%40er:p%3Ass%21", "Basic dXNAZXI6cDpzcyE=")] // net/http sends the decoded pair
    [InlineData("onlyuser", "Basic b25seXVzZXI6")]
    public async Task Http_SendsBasicAuthorizationFromTheUrl(string userinfo, string expected)
    {
        using var listener = Listen(out var port);
        var server = Task.Run(async () =>
        {
            var context = await listener.GetContextAsync();
            using var reader = new StreamReader(context.Request.InputStream);
            await reader.ReadToEndAsync();
            await context.Response.OutputStream.WriteAsync(Reply);
            context.Response.Close();
            return (context.Request.Headers["Authorization"], context.Request.Url!.UserInfo);
        });
        Assert.Equal(new BigInteger(42), new EthRpcClient($"http://{userinfo}@127.0.0.1:{port}/").ChainId());
        Assert.Equal((expected, ""), await server);
    }

    [Theory]
    [InlineData("user:secret", "Basic dXNlcjpzZWNyZXQ=")]
    [InlineData("us%40er:p%3Ass%21", "Basic dXMlNDBlcjpwJTNBc3MlMjE=")] // go-ethereum sends Userinfo.String(): re-escaped
    [InlineData("onlyuser", "Basic b25seXVzZXI=")]                       // and no colon without a password
    public async Task WebSocket_SendsBasicAuthorizationFromTheUrl(string userinfo, string expected)
    {
        using var listener = Listen(out var port);
        var server = Task.Run(async () =>
        {
            var context = await listener.GetContextAsync();
            var header = context.Request.Headers["Authorization"];
            var socket = (await context.AcceptWebSocketAsync(null)).WebSocket;
            await socket.ReceiveAsync(new byte[4096].AsMemory(), default);
            await socket.SendAsync(Reply, WebSocketMessageType.Text, true, default);
            return header;
        });
        Assert.Equal(new BigInteger(42), new EthRpcClient($"ws://{userinfo}@127.0.0.1:{port}/").ChainId());
        Assert.Equal(expected, await server);
    }

    // DID v2 generator with a ws URL: Go's ethclient.Dial takes it, so the nonce is read from the node.
    [Fact]
    public async Task DidV2Generator_SyncsNonceOverWebSocket()
    {
        using var listener = Listen(out var port);
        var server = Task.Run(async () =>
        {
            var context = await listener.GetContextAsync();
            var socket = (await context.AcceptWebSocketAsync(null)).WebSocket;
            await socket.ReceiveAsync(new byte[4096].AsMemory(), default);
            await socket.SendAsync(Encoding.UTF8.GetBytes("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x12c\"}"),
                WebSocketMessageType.Text, true, default);
        });
        var signer = new DefaultDidSigner(new string('1', 64));
        var holder = new DefaultDidSigner(new string('2', 64));
        DidGenerator Generator(string rpc) => new(DidOptions.WithRpc(rpc), DidOptions.WithIssuerSigner(signer));
        var viaWs = Generator($"ws://127.0.0.1:{port}").GenerateSetDocumentHashByIssuerTransaction(
            GoVectors.DocHash, holder.GetAddress(), DidOptions.WithSyncNonce(true));
        await server;
        var offline = Generator("").GenerateSetDocumentHashByIssuerTransaction(
            GoVectors.DocHash, holder.GetAddress(), DidOptions.WithNonce(300));
        Assert.Equal(offline.TxHex, viaWs.TxHex);
        // An empty URL stays no client, as Go's Dial fails there.
        Assert.Contains("RPC client is not initialized", Assert.Throws<InvalidOperationException>(
            () => Generator("").GenerateSetDocumentHashByIssuerTransaction(GoVectors.DocHash, holder.GetAddress(),
                DidOptions.WithSyncNonce(true))).Message);
    }
}
