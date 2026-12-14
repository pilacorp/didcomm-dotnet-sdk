using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Did;
using Pila.CredentialSdk.DidComm.Credential.DidV1;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;
using Pila.CredentialSdk.DidComm.Credential.DidV2.SubDid;
using Pila.CredentialSdk.DidComm.Credential.VcContract;
using Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;
using Xunit;
using RpcStub = Pila.CredentialSdk.DidComm.Tests.Credential.DidV2.RpcStub;

namespace Pila.CredentialSdk.DidComm.Tests.Credential;

/// <summary>Divergences found by running Go v1.14.1 and this SDK on the same input; expectations are Go's.</summary>
public class ChainAuditTests
{
    private const string Registry = "0x1111111111111111111111111111111111111111";
    private const string Issuer = "0xabc0000000000000000000000000000000000001";
    private static readonly string Tx = "0x" + new string('c', 64);
    private static readonly string Root = "0x" + new string('b', 64);

    private static JObject Receipt() => new()
    {
        ["cumulativeGasUsed"] = "0x1",
        ["logsBloom"] = "0x" + new string('0', 512),
        ["transactionHash"] = Tx,
        ["gasUsed"] = "0x1",
        ["status"] = "0x1",
        ["logs"] = new JArray(new JObject
        {
            ["address"] = Registry,
            ["topics"] = new JArray(
                "0x17a6e7936b0c10a9e6eab46ef19fb799895f36e5a478b4877166c7277a60b462",
                "0x" + Issuer[2..].PadLeft(64, '0'),
                Root),
            ["data"] = "0x",
            ["transactionHash"] = Tx,
        }),
    };

    private static Task<bool> Anchored(RpcStub node) =>
        new CredentialRegistry(node.Url, Registry).IsRootAnchoredAsync(Tx, Issuer, Convert.FromHexString(Root[2..]));

    // go-ethereum fails to unmarshal each of these, so Go never reaches a verdict.
    [Theory]
    [InlineData("gasUsed", "\"0x01\"")]
    [InlineData("logsBloom", "\"0x00\"")]
    [InlineData("blockNumber", "5")]
    [InlineData("transactionHash", "\"0x12\"")]
    [InlineData("logs.0.removed", "\"false\"")]
    [InlineData("logs.0.logIndex", "\"1\"")]
    public async Task DamagedReceiptIsAnErrorOnBothRpcPaths(string path, string json)
    {
        var receipt = Receipt();
        var parts = path.Split('.');
        var target = parts.Length == 1 ? receipt : (JObject)receipt["logs"]![0]!;
        target[parts[^1]] = JToken.Parse(json);
        using var node = new RpcStub((_, _) => receipt);

        await Assert.ThrowsAsync<InvalidOperationException>(() => Anchored(node));
        Assert.ThrowsAny<Exception>(() => new EthRpcClient(node.Url).TransactionReceipt(Tx));
    }

    [Fact]
    public async Task ReceiptMembersMatchIgnoringCaseAsInGo()
    {
        var receipt = Receipt();
        receipt.Remove("status");
        receipt["STATUS"] = "0x1";
        using var node = new RpcStub((_, _) => receipt);

        Assert.True(await Anchored(node));
        Assert.Equal(1, new EthRpcClient(node.Url).TransactionReceipt(Tx).Status);
    }

    [Fact]
    public void UnalignedEpochAnswerIsRefused()
    {
        using var node = new RpcStub((_, _) => "0x" + new string('0', 66));
        var contract = new DidRegistryContract(new DidContractConfig { RpcUrl = node.Url, ContractAddress = Registry, ChainId = 704 });
        Assert.Throws<InvalidOperationException>(() => contract.GetCapabilityEpoch(Issuer));
    }

    [Fact]
    public void RegenerateFormatsADecodedJsonIntegerAsGoDoes()
    {
        // Newtonsoft yields long; Go's float64 prints 1e+06.
        var metadata = Newtonsoft.Json.JsonConvert.DeserializeObject<Dictionary<string, object>>("""{"type":1000000}""");
        var tx = new DidV1Generator().ReGenerateDidTx("0x" + new string('1', 64), metadata);
        Assert.Equal("0xf3d1f8605750570f570f06871e3f5f586473d284179276a195dd375315b28856", tx.TxHash);
    }

    private static DidDocument WithKey(string id, string publicKeyHex) => new()
    {
        Id = "did:nda:x",
        VerificationMethod = [new() { Id = id, Type = DidDocuments.Secp256k1VmType, PublicKeyHex = publicKeyHex }],
    };

    private const string Gx = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    private const string Gy = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

    [Fact]
    public void NextKeyNumberIsSixtyFourBit()
    {
        var doc = WithKey("did:nda:x#key-2147483647", "0x02" + Gx);
        var id = VmOps.AddVerificationMethod(doc, new() { PublicKeyHex = "0x03" + Gx });
        Assert.Equal("did:nda:x#key-2147483648", id);
    }

    [Theory]
    [InlineData("06" + Gx + Gy)] // hybrid: not a point to go-ethereum, so not the same key
    [InlineData("0x0x02" + Gx)]
    public void OnlyGoEthereumEncodingsDeduplicate(string publicKeyHex)
    {
        var doc = WithKey("did:nda:x#key-1", "0x02" + Gx);
        Assert.Equal("did:nda:x#key-2", VmOps.AddVerificationMethod(doc, new() { PublicKeyHex = publicKeyHex }));
        Assert.Throws<InvalidOperationException>(() =>
            VmOps.AddVerificationMethod(doc, new() { PublicKeyHex = "04" + Gx + Gy }));
    }

    [Fact]
    public void RootConsentVerifiesOnAResolverParsedDocument() =>
        SubDidSignature.VerifyRootConsent(DidDocument.Parse(DocumentTests.CreateSubDidJson), DocumentTests.RootR1);

    [Fact]
    public void DeeplyNestedUnknownMembersAreIgnored()
    {
        var deep = new string('[', 100) + new string(']', 100);
        Assert.Equal("d", ProofResponse.Parse($$"""{"did":"d","x":{{deep}}}""").Did);
        var key = new byte[32];
        var jwe = Encryptor.Encrypt(key, "hi");
        Assert.Equal("hi", Decryptor.DecryptJwe(jwe[..^1] + $",\"x\":{deep}}}", key));
    }
}
