using System.Diagnostics;
using System.Net.Sockets;
using System.Numerics;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;

/// <summary>Go's chain calls take the caller's ctx; here the same calls take a CancellationToken.</summary>
public class RpcCancellationTests
{
    private static readonly string Address = "0x" + new string('2', 40);
    private static CancellationToken Cancelled() => new(true);

    [Fact]
    public void ATokenEndsACallInFlight()
    {
        using var node = new RpcStub((_, _) => { Thread.Sleep(2000); return "0x1"; });
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        var clock = Stopwatch.StartNew();
        Assert.ThrowsAny<OperationCanceledException>(() => new EthRpcClient(node.Url).ChainId(cts.Token));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(1.5), clock.Elapsed.ToString());
    }

    [Fact]
    public void ACancelledTokenSendsNothing()
    {
        using var node = new RpcStub((_, _) => "0x1");
        var client = new EthRpcClient(node.Url);
        var ct = Cancelled();
        Assert.ThrowsAny<OperationCanceledException>(() => client.ChainId(ct));
        Assert.ThrowsAny<OperationCanceledException>(() => client.PendingNonceAt(Address, ct));
        Assert.ThrowsAny<OperationCanceledException>(() => client.SuggestGasPrice(ct));
        Assert.ThrowsAny<OperationCanceledException>(() => client.EstimateGas(Address, Address, 0, [], ct));
        Assert.ThrowsAny<OperationCanceledException>(() => client.CallContract(Address, [], ct));
        Assert.ThrowsAny<OperationCanceledException>(() => client.TransactionReceipt("0x" + new string('0', 64), ct));
        Assert.ThrowsAny<OperationCanceledException>(() => DidRegistry.HasRole(client, Address, DidRegistry.SubtreeWriterRole, Address, ct));
        var contract = new DidRegistryContract(new DidContractConfig { ContractAddress = Address, ChainId = 1, RpcUrl = node.Url });
        Assert.ThrowsAny<OperationCanceledException>(() => contract.GetNonce(Address, ct));
        Assert.ThrowsAny<OperationCanceledException>(() => contract.GetCapabilityEpoch(Address, ct));
        Assert.Empty(node.Requests);
        Assert.Equal(1, (int)client.ChainId(default)); // no token: as before
    }

    [Fact]
    public void TheGeneratorsNodeReadsTakeTheTokenAsAnOption()
    {
        using var node = new RpcStub((_, _) => "0x01");
        var generator = new DidGenerator(DidOptions.WithRpc(node.Url), DidOptions.WithIssuerSigner(new DefaultDidSigner(new string('1', 64))),
            DidOptions.WithDidSigner(new DefaultDidSigner(new string('2', 64))));
        var cancelled = DidOptions.WithCancellationToken(Cancelled());
        Assert.ThrowsAny<OperationCanceledException>(() => generator.GenerateDidTx(DidTypes.People,
            "0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27", "", null, DidOptions.WithSyncNonce(true), cancelled));
        Assert.ThrowsAny<OperationCanceledException>(() => generator.GenerateDidTx(DidTypes.People,
            "0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27", "", null, DidOptions.WithSyncEpoch(true), cancelled));
        Assert.ThrowsAny<OperationCanceledException>(() => generator.GenerateSetDocumentHashByIssuerTransaction(
            GoVectors.DocHash, Address, DidOptions.WithSyncNonce(true), cancelled));
        Assert.Empty(node.Requests);
        // Offline work does not look at the token, as Go's CreateDIDTx does not look at its ctx.
        var offline = new DidGenerator(DidOptions.WithRpc(""), DidOptions.WithIssuerSigner(new DefaultDidSigner(new string('1', 64))));
        offline.GenerateDidTx(DidTypes.People, "0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27", "", null,
            DidOptions.WithDidSigner(new DefaultDidSigner(new string('2', 64))), cancelled);
    }

    // The 100 s ws/IPC deadline stays the default; a token ends the call sooner, and as the caller's cancellation, not a timeout.
    [Fact]
    public async Task ATokenEndsASilentIpcNode()
    {
        var path = Path.Combine(Path.GetTempPath(), $"cancel-{Environment.ProcessId}.ipc");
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
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => JsonRpcTransport.SendAsync(path, "{}", cts.Token));
            await server;
        }
        finally { File.Delete(path); }
    }

    // A client written before the token overloads keeps working; the token is looked at once, before its call.
    private sealed class OldClient : IChainClient
    {
        public BigInteger ChainId() => 7;
        public TransactionReceiptLike TransactionReceipt(string txHash) => new();
        public byte[] CallContract(string to, byte[] data) => [1];
    }

    [Fact]
    public void AnOldChainClientStillWorks()
    {
        IChainClient client = new OldClient();
        Assert.Equal(7, (int)client.ChainId(default));
        Assert.Equal(new byte[] { 1 }, client.CallContract(Address, [], default));
        Assert.Throws<OperationCanceledException>(() => client.ChainId(Cancelled()));
        Assert.Throws<OperationCanceledException>(() => client.CallContract(Address, [], Cancelled()));
        Assert.Throws<OperationCanceledException>(() => client.TransactionReceipt("0x", Cancelled()));
    }

    // Go: a JSON null result is not an empty answer. ethclient fails with "cannot unmarshal non-string into Go value of
    // type hexutil.Bytes" (and likewise for the quantities); "0x" and "" are the empty answers.
    [Fact]
    public void ANullResultIsAnErrorAndNotEmptyData()
    {
        using var node = new RpcStub((_, _) => null);
        var client = new EthRpcClient(node.Url);
        Assert.Throws<InvalidOperationException>(() => client.CallContract(Address, []));
        Assert.Throws<InvalidOperationException>(() => client.ChainId());
        Assert.Throws<InvalidOperationException>(() => client.PendingNonceAt(Address));
        Assert.Throws<InvalidOperationException>(() => client.SuggestGasPrice());
        Assert.Throws<InvalidOperationException>(() => client.EstimateGas(Address, Address, 0, []));
        Assert.Throws<InvalidOperationException>(() => DidRegistry.HasRole(client, Address, DidRegistry.SubtreeWriterRole, Address));
        using var empty = new RpcStub((_, _) => "0x");
        Assert.Empty(new EthRpcClient(empty.Url).CallContract(Address, []));
    }
}
