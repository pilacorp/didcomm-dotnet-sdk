using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;

/// <summary>A local JSON-RPC node: <c>result(method, params)</c> gives the result token (a thrown exception becomes an RPC error).</summary>
internal sealed class RpcStub : IDisposable
{
    private readonly HttpListener _listener = new();
    public string Url { get; }
    public List<(string Method, JArray Params)> Requests { get; } = [];

    public RpcStub(Func<string, JArray, JToken?> result)
    {
        var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        var port = ((IPEndPoint)tcp.LocalEndpoint).Port;
        tcp.Stop();
        Url = $"http://127.0.0.1:{port}/";
        _listener.Prefixes.Add(Url);
        _listener.Start();
        _ = Task.Run(async () =>
        {
            while (_listener.IsListening)
            {
                HttpListenerContext context;
                try { context = await _listener.GetContextAsync(); }
                catch (Exception) { return; }
                var request = JObject.Parse(await new StreamReader(context.Request.InputStream).ReadToEndAsync());
                var (method, args) = ((string)request["method"]!, (JArray)request["params"]!);
                lock (Requests) Requests.Add((method, args));
                var reply = new JObject { ["jsonrpc"] = "2.0", ["id"] = request["id"] };
                try { reply["result"] = result(method, args) ?? JValue.CreateNull(); }
                catch (Exception e) { reply["error"] = new JObject { ["code"] = -32000, ["message"] = e.Message }; }
                var body = Encoding.UTF8.GetBytes(reply.ToString());
                context.Response.OutputStream.Write(body);
                context.Response.Close();
            }
        });
    }

    public void Dispose() => _listener.Close();
}

public class RpcTests
{
    private const string HolderPublicKey = "0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27";
    private static readonly string CapId = "0x" + string.Concat(Enumerable.Repeat("ab", 32));
    private static readonly DefaultDidSigner Issuer_ = new(new string('1', 64));
    private static readonly DefaultDidSigner Holder = new(new string('2', 64));
    private static readonly string One = "0x" + new string('0', 63) + "1";

    private static RpcStub Node() => new((method, _) => method switch
    {
        "eth_call" => "0x" + 7.ToString("x").PadLeft(64, '0'),
        "eth_getTransactionCount" => "0x12c",
        _ => throw new InvalidOperationException("unexpected " + method)
    });

    [Fact]
    public void SyncEpochAndNonceReadTheChain()
    {
        using var node = Node();
        var generator = new DidGenerator(DidOptions.WithRpc(node.Url), DidOptions.WithIssuerSigner(Issuer_));
        var offline = new DidGenerator(DidOptions.WithRpc(""), DidOptions.WithIssuerSigner(Issuer_));
        DidOption[] manual = [DidOptions.WithCapId(CapId), DidOptions.WithDidSigner(Holder), DidOptions.WithEpoch(7), DidOptions.WithNonce(300)];
        DidOption[] synced = [DidOptions.WithCapId(CapId), DidOptions.WithDidSigner(Holder), DidOptions.WithNonce(1),
            DidOptions.WithSyncEpoch(true), DidOptions.WithSyncNonce(true)];

        Assert.Equal(offline.GenerateDidTx(DidTypes.People, HolderPublicKey, "", null, manual).Transaction.TxHex,
            generator.GenerateDidTx(DidTypes.People, HolderPublicKey, "", null, synced).Transaction.TxHex);

        // The requests are those go-ethereum's ethclient sends.
        var call = node.Requests[0];
        Assert.Equal("eth_call", call.Method);
        Assert.True(JToken.DeepEquals(JArray.Parse(
            $$"""[{"from":"0x0000000000000000000000000000000000000000","input":"0x5882b6b7000000000000000000000000{{Issuer_.GetAddress()[2..]}}","to":"0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a"},"latest"]"""),
            call.Params), call.Params.ToString());
        Assert.Equal([Holder.GetAddress(), "pending"], node.Requests[1].Params.Select(p => (string)p!));

        generator.GenerateSetDocumentHashByIssuerTransaction(GoVectors.DocHash, Holder.GetAddress(), DidOptions.WithSyncNonce(true));
        Assert.Equal(Issuer_.GetAddress(), (string)node.Requests[^1].Params[0]!);
        generator.GenerateSetDocumentHashTransaction(GoVectors.DocHash, Holder.GetAddress(), new IssuerSignature { V = 27, R = 1, S = 1 },
            DidOptions.WithSyncNonce(true), DidOptions.WithDidSigner(Holder));
        Assert.Equal(Holder.GetAddress(), (string)node.Requests[^1].Params[0]!);
    }

    [Fact]
    public void RpcFailuresFailTheCall()
    {
        using var node = new RpcStub((_, _) => throw new InvalidOperationException("boom"));
        var generator = new DidGenerator(DidOptions.WithRpc(node.Url), DidOptions.WithIssuerSigner(Issuer_), DidOptions.WithDidSigner(Holder));
        Assert.Contains("boom", Assert.Throws<InvalidOperationException>(
            () => generator.GenerateDidTx(DidTypes.People, HolderPublicKey, "", null, DidOptions.WithSyncEpoch(true))).Message);
        Assert.Contains("boom", Assert.Throws<InvalidOperationException>(
            () => generator.GenerateDidTx(DidTypes.People, HolderPublicKey, "", null, DidOptions.WithSyncNonce(true))).Message);
    }

    [Theory]
    [InlineData("0x")]
    [InlineData("0x00")]
    [InlineData("0x0000000000000000000000000000000000000000000000000000000000000002")]
    [InlineData("0x000000000000000000000000000000000000000000000000000000000000000100")]
    public void HasRoleWantsExactlyOneBool(string output)
    {
        using var node = new RpcStub((_, _) => output);
        Assert.Throws<InvalidOperationException>(() => DidRegistry.HasRole(new EthRpcClient(node.Url),
            DidV2Config.DefaultDidSmcAddress, DidRegistry.SubtreeWriterRole, Issuer_.GetAddress()));
    }

    [Fact]
    public void HasRoleAndChainReads()
    {
        using var node = new RpcStub((method, _) => method switch
        {
            "eth_call" => One,
            "eth_chainId" => "0x2c0",
            "eth_getTransactionReceipt" => null,
            _ => "0x01" // a leading zero is not a quantity
        });
        var client = new EthRpcClient(node.Url);
        Assert.Equal("0x6fc0b0d6b98862e3c914d0800fe475986e8788ba7b923ff2cc748cdb21b43243", DidRegistry.SubtreeWriterRole);
        Assert.True(DidRegistry.HasRole(client, DidV2Config.DefaultDidSmcAddress, DidRegistry.SubtreeWriterRole, Issuer_.GetAddress()));
        Assert.Equal($"0x91d14854{DidRegistry.SubtreeWriterRole[2..]}000000000000000000000000{Issuer_.GetAddress()[2..]}",
            (string)node.Requests[0].Params[0]!["input"]!);
        Assert.Equal(704, client.ChainId());
        Assert.Equal("not found", Assert.Throws<InvalidOperationException>(() => client.TransactionReceipt(CapId)).Message);
        Assert.Throws<InvalidOperationException>(() => client.PendingNonceAt(Issuer_.GetAddress()));
    }

    [Fact]
    public void ReceiptIsDecodedFromJson()
    {
        var log = DidRegistry.EncodeWriterAnchorLog(DidV2Config.DefaultDidSmcAddress, Issuer_.GetAddress(),
            [Holder.GetAddress()], [new BigInteger(5)], [CapId]);
        using var node = new RpcStub((_, _) => JObject.FromObject(new
        {
            status = "0x1",
            cumulativeGasUsed = "0x1", gasUsed = "0x1", logsBloom = "0x" + new string('0', 512), transactionHash = CapId,
            logs = new object?[] { null, new { address = log.Address, topics = log.Topics, data = log.Data, logIndex = "0x7", transactionHash = CapId } }
        }));
        var receipt = new EthRpcClient(node.Url).TransactionReceipt(CapId);
        Assert.Equal(1, receipt.Status);
        var anchor = Assert.Single(DidRegistry.DecodeWriterAnchors(receipt, DidV2Config.DefaultDidSmcAddress));
        Assert.Equal((Issuer_.GetAddress(), Holder.GetAddress(), new BigInteger(5), CapId), (anchor.Writer, anchor.Did, anchor.TreeIndex, anchor.Root));
    }
}
