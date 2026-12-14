using System.Numerics;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;
using Pila.CredentialSdk.DidComm.Credential.DidV2.SubDid;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;

/// <summary>The tree and cases of go-credential-sdk's subdid/verifier_test.go.</summary>
public class VerifierTests
{
    private const string Leaf0 = "0xd40e8cdf47ef809607d4be35edfc75aa9cbc3bda443ab93c706956ecdba3d8a8";
    private const string Leaf1 = "0x6438c3e7fdf61c59a979cf95b40ab859cfdccb3c9f0ac33249699461ebfd8363";
    private const string Leaf2 = "0x6de90012fb12be46705b90a88415f7b49863cccefde9a86fd6943637efa2c1de";
    private const string TreeRoot = "0x740265369adf60c8f89f0a3b1f92feb3643c702d228a8894c900006384e59a9f";
    private const string Path2 = "0xdf7c4019734ba03dd33f5d2f0365ef1dd49fc152631947e894b4c67ec69a01b2";
    private const string TreeIndex = "0xddbf3a86f0876cd98e1f4fbfa04c8bad4be62d65ca7da74c6d1c40738f936453";
    private const string TxHash = "0x3c71000000000000000000000000000000000000000000000000000000000001";
    private const string Registry = "0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a";
    private const string Writer = "0x5b6a5525e2c2d2428554b04d24b3bb5c1f3f5ae3";
    private const string HighSConsent =
        "0x45b815352a92764deec8dd6bd5f8842332f3e5548f75f803602ec99086537fb6c405f70e12cd5fc2c2cc180baa2b28720aa664f1e6e00412cbb6f4b0279046f01b";
    private static readonly string[][] Paths = [[Leaf1, Leaf2], [Leaf0, Leaf2], [Path2]];

    private sealed class FakeChain : IChainClient
    {
        public bool Down;
        public long Id = 704;
        public Dictionary<string, TransactionReceiptLike> Receipts = [];
        public bool IsWriter = true;
        public bool RoleFails;
        public int Reads;

        public BigInteger ChainId() => Read(() => new BigInteger(Id));
        public TransactionReceiptLike TransactionReceipt(string txHash) => Read(() => Receipts[txHash]);

        public byte[] CallContract(string to, byte[] data) => Read(() =>
        {
            if (RoleFails || to != Registry) throw new InvalidOperationException("execution reverted");
            var output = new byte[32];
            if (IsWriter && Hex.ToHex(data[4..36]) == DidRegistry.SubtreeWriterRole && Hex.ToHex(data[48..]) == Writer) output[31] = 1;
            return output;
        });

        private T Read<T>(Func<T> read)
        {
            Reads++;
            return Down ? throw new IOException("dial tcp: connection refused") : read();
        }
    }

    private static ReceiptLog Log(params string[] roots) => DidRegistry.EncodeWriterAnchorLog(Registry, Writer,
        roots.Select(_ => SubDidDocument.DidAddress(DocumentTests.RootR1)).ToArray(),
        roots.Select(_ => new BigInteger(Hex.Decode(TreeIndex), isUnsigned: true, isBigEndian: true)).ToArray(), roots);

    private static FakeChain Proving(params ReceiptLog[] logs) => new()
    {
        Receipts = { [TxHash] = new TransactionReceiptLike { Status = 1, Logs = logs.Length > 0 ? [.. logs] : [Log(TreeRoot)] } }
    };

    private static SubDidVerifier Verifier(params (string Code, FakeChain Chain)[] chains) => new(chains
        .Select(c => new VerifierChain { Code = c.Code, EvmChainId = 704, DidRegistry = Registry, Client = c.Chain }).ToArray());

    private static ProofResponse Proof(string subDid, int index, string status, params string[] chains) => new()
    {
        Did = subDid,
        RootDid = DocumentTests.RootR1,
        TreeIndex = TreeIndex,
        Chains = chains.Select(c => new ChainProof { Chain = c, TxHash = TxHash, Root = TreeRoot, Path = [.. Paths[index]], Status = status }).ToList()
    };

    private static VerifyRequest Active(string chain, params string[] chains) => new()
    {
        SubDid = DocumentTests.Row1SubDid,
        Document = DidV2Document.ParseDidDocumentJson(DocumentTests.CreateSubDidJson),
        Proof = Proof(DocumentTests.Row1SubDid, 0, "activated", chains),
        Chain = chain
    };

    [Fact]
    public void ActiveAndRevokedLeaves()
    {
        var verifier = Verifier(("did", Proving()));
        Assert.Equal(new VerifyResult(SubDidStatus.Active, "", "did", TxHash), verifier.VerifySubDid(Active("did", "did")));
        Assert.Equal(new VerifyResult(SubDidStatus.Revoked, "", "did", TxHash), verifier.VerifySubDid(new VerifyRequest
        {
            SubDid = DocumentTests.Row2SubDid,
            Proof = Proof(DocumentTests.Row2SubDid, 1, "deactivated", "did"),
            Chain = "did"
        }));
        var request = Active("did", "did");
        request.Document = null;
        Assert.Throws<DocumentRequiredException>(() => verifier.VerifySubDid(request));
    }

    private static void AssertReason(string reason, VerifyRequest request, FakeChain chain) =>
        Assert.Equal(new VerifyResult(SubDidStatus.Invalid, reason, "did", ""), Verifier(("did", chain)).VerifySubDid(request));

    private static void AssertReason(string reason, Action<VerifyRequest> edit)
    {
        var request = Active("did", "did");
        edit(request);
        var chain = Proving();
        AssertReason(reason, request, chain);
        Assert.Equal(0, chain.Reads); // decided offline
    }

    [Fact]
    public void OfflineReasons()
    {
        AssertReason("response_mismatch", r => r.Proof!.Did = DocumentTests.Row2SubDid);
        AssertReason("response_mismatch", r => r.Proof!.RootDid = "nope");
        AssertReason("response_mismatch", r => r.Proof!.RootDid = DocumentTests.RootR1.Replace("did:nda:", "did:nda:testnet:"));
        AssertReason("response_mismatch", r => r.Proof!.RootDid = r.SubDid);
        AssertReason("response_mismatch", r => r.Proof!.TreeIndex = "0x01");
        AssertReason("response_mismatch", r => r.Proof!.TreeIndex = "");
        AssertReason("response_mismatch", r => r.Proof!.Chains[0].TxHash = TxHash.ToUpperInvariant());
        AssertReason("response_mismatch", r => r.Proof!.Chains[0].Root = TreeRoot[..^2]);
        AssertReason("response_mismatch", r => r.Proof!.Chains[0].Path[0] = "x");
        AssertReason("response_mismatch", r => r.Proof!.Chains[0].Status = "revoked");
        AssertReason("id_mismatch", r => r.Document!.Controller = DocumentTests.RootR2);
        AssertReason("id_mismatch", r => r.Document!.Id = DocumentTests.Row2SubDid);
        AssertReason("consent_invalid", r => r.Document!.DidDocumentMetadata!["rootConsent"] = HighSConsent);
        AssertReason("proof_mismatch", r => r.Proof!.Chains[0].Path = [.. Paths[1]]);
    }

    [Fact]
    public void OnChainReasons()
    {
        var failed = Proving();
        failed.Receipts[TxHash].Status = 0;
        AssertReason("no_anchor", Active("did", "did"), failed);
        AssertReason("no_anchor", Active("did", "did"), Proving(DidRegistry.EncodeWriterAnchorLog(
            Registry, Writer, [Writer], [BigInteger.One], [TreeRoot])));
        var broken = Log(TreeRoot);
        broken.Data = "0x" + new string('f', 192);
        AssertReason("no_anchor", Active("did", "did"), Proving(broken));
        AssertReason("root_mismatch", Active("did", "did"), Proving(Log(Leaf0)));
        var removed = Proving();
        removed.IsWriter = false;
        AssertReason("writer_revoked", Active("did", "did"), removed);
        // The last entry for the tree wins.
        Assert.Equal(SubDidStatus.Active,
            Verifier(("did", Proving(Log(Leaf0), Log(Leaf2, TreeRoot)))).VerifySubDid(Active("did", "did")).Status);
    }

    [Fact]
    public void UnreadableChainsAreErrorsNotVerdicts()
    {
        var verifier = Verifier(("did", new FakeChain { Down = true }), ("trace", Proving()));
        Assert.Throws<ChainUnavailableException>(() => verifier.VerifySubDid(Active("did", "did", "trace")));
        Assert.Equal("trace", verifier.VerifySubDid(Active("trace", "did", "trace")).Chain);

        var other = Proving();
        other.Id = 705;
        Assert.Throws<ChainMismatchException>(() => Verifier(("did", other)).VerifySubDid(Active("did", "did")));
        Assert.ThrowsAny<ChainUnavailableException>(() => Verifier(("did", other)).VerifySubDid(Active("did", "did")));

        Assert.Throws<ChainUnavailableException>(() => Verifier(("did", new FakeChain())).VerifySubDid(Active("did", "did")));
        var role = Proving();
        role.RoleFails = true;
        Assert.Throws<ChainUnavailableException>(() => Verifier(("did", role)).VerifySubDid(Active("did", "did")));
    }

    // As Go's ctx: a read the caller's token ended is a ChainUnavailable error that carries the cancellation, never a verdict.
    [Fact]
    public void ACancelledTokenEndsTheChainReads()
    {
        var chain = Proving();
        var e = Assert.Throws<ChainUnavailableException>(
            () => Verifier(("did", chain)).VerifySubDid(Active("did", "did"), new CancellationToken(true)));
        Assert.IsAssignableFrom<OperationCanceledException>(e.InnerException);
        Assert.Equal(0, chain.Reads);
        Assert.Equal(SubDidStatus.Active, Verifier(("did", chain)).VerifySubDid(Active("did", "did"), CancellationToken.None).Status);
    }

    [Fact]
    public void CallerErrors()
    {
        var chain = Proving();
        var verifier = Verifier(("did", chain), ("trace", chain));
        Assert.Throws<NotAnchoredException>(() => verifier.VerifySubDid(Active("did", "trace")));
        var none = Active("did");
        none.Proof!.TreeIndex = "";
        Assert.Throws<NotAnchoredException>(() => verifier.VerifySubDid(none));
        var noProof = Active("did", "did");
        noProof.Proof = null;
        Assert.Throws<InvalidOperationException>(() => verifier.VerifySubDid(noProof));
        var badDid = Active("did", "did");
        badDid.SubDid = "did:nda:0x1";
        Assert.Throws<InvalidOperationException>(() => verifier.VerifySubDid(badDid));
        Assert.Throws<InvalidOperationException>(() => verifier.VerifySubDid(Active("other", "other")));
        Assert.Equal(0, chain.Reads);

        var good = new VerifierChain { Code = "did", EvmChainId = 704, DidRegistry = Registry, Client = chain };
        Assert.Throws<InvalidOperationException>(() => new SubDidVerifier());
        Assert.Throws<InvalidOperationException>(() => new SubDidVerifier(good, good));
        foreach (var (code, id, registry, client) in new (string, long, string, IChainClient?)[]
        {
            ("", 704, Registry, chain), ("did", 0, Registry, chain), ("did", 704, "0x" + new string('0', 40), chain),
            ("did", 704, "", chain), ("did", 704, Registry, null)
        })
        {
            Assert.Throws<InvalidOperationException>(() => new SubDidVerifier(
                new VerifierChain { Code = code, EvmChainId = id, DidRegistry = registry, Client = client }));
        }
    }

    // The whole verification against a node speaking JSON-RPC.
    [Fact]
    public void VerifiesThroughTheRpcClient()
    {
        var log = Log(TreeRoot);
        using var node = new RpcStub((method, _) => method switch
        {
            "eth_chainId" => "0x2c0",
            "eth_getTransactionReceipt" => Newtonsoft.Json.Linq.JObject.FromObject(new
            {
                status = "0x1",
                cumulativeGasUsed = "0x1", gasUsed = "0x1", logsBloom = "0x" + new string('0', 512), transactionHash = TxHash,
                logs = new[] { new { address = log.Address, topics = log.Topics, data = log.Data, transactionHash = TxHash } }
            }),
            _ => "0x" + new string('0', 63) + "1"
        });
        var verifier = new SubDidVerifier(new VerifierChain { Code = "did", EvmChainId = 704, DidRegistry = Registry, Client = new EthRpcClient(node.Url) });
        Assert.Equal(SubDidStatus.Active, verifier.VerifySubDid(Active("did", "did")).Status);
    }

    [Fact]
    public void ProofResponseDecodes()
    {
        var p = ProofResponse.Parse("""{"did":"d","root_did":"r","tree_index":"t","chains":[{"chain":"c","tx_hash":"h","root":"o","path":["p"],"status":"s"}]}""");
        var c = Assert.Single(p.Chains);
        Assert.Equal(("d", "r", "t", "c", "h", "o", "p", "s"), (p.Did, p.RootDid, p.TreeIndex, c.Chain, c.TxHash, c.Root, c.Path[0], c.Status));
    }
}
