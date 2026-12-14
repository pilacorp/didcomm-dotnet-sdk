using System.Text.Json;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.DidV1;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;
using Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DidV1;

public class DidV1Tests
{
    private static readonly string Key = "0x" + new string('2', 64);

    private static EthereumDidRegistry Registry(string address = DidV1Config.DefaultDidAddress) => new("", address, 6789);

    private static void AssertTx(string goJson, SignedTransaction tx)
    {
        var go = JObject.Parse(goJson);
        Assert.Equal((string)go["TxHex"]!, tx.TxHex);
        Assert.Equal((string)go["TxHash"]!, tx.TxHash);
    }

    [Fact]
    public void SetAttributeTransactionsAreByteIdenticalToGo()
    {
        var holder = GoVectors.HolderAddr;
        AssertTx(GoVectors.V1People, Registry().GenerateSetAttributeTx(Key, holder, "people"));
        AssertTx(GoVectors.V1Empty, Registry().GenerateSetAttributeTx(Key, holder, ""));
        AssertTx(GoVectors.V1Activity, Registry().GenerateSetAttributeTx(Key, holder, "activity"));
        AssertTx(GoVectors.V1Long, Registry().GenerateSetAttributeTx(Key, holder, new string('x', 40)));
        AssertTx(GoVectors.V1Utf8, Registry().GenerateSetAttributeTx(Key, holder, "é"));
        // A malformed identity is converted, not refused.
        AssertTx(GoVectors.V1BadAddr, Registry().GenerateSetAttributeTx(Key, "0xzz12", "people"));
        AssertTx(GoVectors.V1OddAddr, Registry().GenerateSetAttributeTx(Key, "abc", "people"));
        AssertTx(GoVectors.V1LongAddr, Registry().GenerateSetAttributeTx(Key, "12345678" + string.Concat(Enumerable.Repeat("0a", 20)), "people"));
        AssertTx(GoVectors.V1PartAddr, Registry().GenerateSetAttributeTx(Key, "0x1234zz99", "people"));
    }

    // Go signs whatever the chain id (go-ethereum's EIP155Signer): 0 gives a plain v of 27 or 28, a negative id hashes the
    // nothing that rlp wrote before it failed, and a v that comes out negative fails to serialise. Hashes printed by Go.
    [Theory]
    [InlineData(1, "0x96e6cf70c78bf3b91ccda6bf4c407a899c968e138473dc633b7ea58ca7a46eac")]
    [InlineData(0, "0xc6195231af6a53e7bb0ac6f8dc1b34fef88a74247fcc0283d70e726a5b0c6b3e")]
    [InlineData(-1, "0xa22f56420b3b405bee46274bd9c12fcd4ab634689ffff5bbe6272c897f760189")]
    [InlineData(-5, "0x6161d59703680b71de664a229377d0f9d597e25e22fd9cbdc6a95be1e2ec9f86")]
    [InlineData(-17, "0xae6326385e2ed4c13df01c3301d5b801bd330cffc36f5391252a8fe9a0c23229")]
    [InlineData(long.MaxValue, "0x9ec05792cda4b3ff63cfbaf9ca5b3a9e4e3cb0bc6b8747a929c929877c7e7296")]
    [InlineData(-18, null)]
    [InlineData(long.MinValue, null)]
    public void AnyChainIdIsSignedLikeGo(long chainId, string? txHash)
    {
        var registry = new EthereumDidRegistry("", DidV1Config.DefaultDidAddress, chainId);
        Func<SignedTransaction> sign = () => registry.GenerateSetAttributeTx("0x" + new string('1', 64), "0x" + new string('2', 40), "people");
        if (txHash != null) Assert.Equal(txHash, sign().TxHash);
        else Assert.Equal("failed to serialize transaction: rlp: cannot encode negative big.Int",
            Assert.Throws<InvalidOperationException>(() => sign()).Message);
    }

    [Fact]
    public void RegenerateStringifiesTheTypeLikeGo()
    {
        var values = new object?[] { "people", true, 1.0, 1e21, 123456789.0, 0.00001, null, 7 };
        var vectors = new[] { GoVectors.V1Regen0, GoVectors.V1Regen1, GoVectors.V1Regen2, GoVectors.V1Regen3,
            GoVectors.V1Regen4, GoVectors.V1Regen5, GoVectors.V1Regen6, GoVectors.V1Regen7 };
        for (var i = 0; i < values.Length; i++)
        {
            var metadata = new Dictionary<string, object> { ["type"] = values[i]! };
            AssertTx(vectors[i], new DidV1Generator().ReGenerateDidTx(i % 2 == 0 ? Key : Key[2..], metadata));
        }
        var json = JsonSerializer.Deserialize<Dictionary<string, object>>("""{"type":"people"}""")!;
        AssertTx(GoVectors.V1Regen0, new DidV1Generator().ReGenerateDidTx(Key, json));
        var composite = new Dictionary<string, object> { ["b"] = 1.5, ["a"] = new object?[] { true, null, "s", 1e30 } };
        AssertTx(GoVectors.V1Composite, new DidV1Generator().ReGenerateDidTx(Key, new Dictionary<string, object> { ["type"] = composite }));
        AssertTx(GoVectors.V1Composite, new DidV1Generator().ReGenerateDidTx(Key,
            new Dictionary<string, object> { ["type"] = JObject.FromObject(composite) }));
        AssertTx(GoVectors.V1Cfg, new DidV1Generator(new DidV1Config { DidAddress = "0x00000000000000000000000000000000000000ff", ChainId = 1 })
            .ReGenerateDidTx(Key, new Dictionary<string, object> { ["type"] = "item" }));
    }

    [Fact]
    public void RegenerateRefusals()
    {
        var generator = new DidV1Generator();
        var people = new Dictionary<string, object> { ["type"] = "people" };
        foreach (var bad in new[] { "", "0x1", "zz", "11", new string('0', 64), new string('f', 64) })
        {
            Assert.StartsWith("failed to parse private key", Assert.Throws<ArgumentException>(() => generator.ReGenerateDidTx(bad, people)).Message);
        }
        foreach (var metadata in new[]
        {
            null, new Dictionary<string, object>(), new Dictionary<string, object> { ["type"] = "" },
            JsonSerializer.Deserialize<Dictionary<string, object>>("""{"type":""}""")
        })
        {
            Assert.Equal("did type is required", Assert.Throws<InvalidOperationException>(() => generator.ReGenerateDidTx(Key, metadata)).Message);
        }
    }

    [Fact]
    public void InputHelpers()
    {
        Assert.Equal("invalid private key: empty or odd length", Assert.Throws<ArgumentException>(() => EthereumDidRegistry.ParsePrivateKey("0x")).Message);
        Assert.Throws<ArgumentException>(() => EthereumDidRegistry.ParsePrivateKey("123"));
        Assert.Throws<ArgumentException>(() => EthereumDidRegistry.ParsePrivateKey("1234"));
        Assert.Equal("identity is empty", Assert.Throws<InvalidOperationException>(() => EthereumDidRegistry.PrepareAttributeInputs("", "n", "v")).Message);
        Assert.Equal("name is empty", Assert.Throws<InvalidOperationException>(() => EthereumDidRegistry.PrepareAttributeInputs("a", "", "v")).Message);
        Assert.Equal("name exceeds 32 bytes", Assert.Throws<InvalidOperationException>(
            () => EthereumDidRegistry.PrepareAttributeInputs("a", new string('é', 17), "v")).Message);
        var inputs = EthereumDidRegistry.PrepareAttributeInputs("0x1", "type", "v");
        Assert.Equal("0x74797065" + new string('0', 56), Hex.ToHex(inputs.Name));
        Assert.Equal(86400UL, inputs.Validity);
        Assert.StartsWith("invalid configuration", Assert.Throws<InvalidOperationException>(() => Registry("")).Message);
        Assert.Matches("^[0-9a-f]{20}$", DidV1Generator.RandomHex(10));
    }

    [Fact]
    public void ConfigDefaultsOnlyThroughNew()
    {
        var d = DidV1Config.New();
        Assert.Equal(("https://rpc-testnet.pila.vn", 6789L, "0x0000000000000000000000000000000000018888", "did:nda"), (d.Rpc, d.ChainId, d.DidAddress, d.Method));
        var partial = DidV1Config.New(new DidV1Config { ChainId = 5, Method = "did:x" });
        Assert.Equal((d.Rpc, 5L, d.DidAddress, "did:x"), (partial.Rpc, partial.ChainId, partial.DidAddress, partial.Method));
        // Handed to the generator as is: nothing is filled in.
        Assert.Throws<InvalidOperationException>(() => new DidV1Generator(new DidV1Config { ChainId = 1 }).GenerateDid("people"));
        // An unset chain id is no refusal: Go signs for chain 0 (AnyChainIdIsSignedLikeGo).
        Assert.NotEmpty(new DidV1Generator(new DidV1Config { DidAddress = d.DidAddress }).GenerateDid("people").Transaction.TxHex);
    }

    [Fact]
    public void GenerateDid()
    {
        var metadata = new Dictionary<string, object> { ["z"] = 1, ["a"] = "b", ["type"] = "old" };
        var result = new DidV1Generator().GenerateDid("people", "h", metadata);
        var signer = new DefaultDidSigner(result.Secret!.PrivateKeyHex);
        var did = "did:nda:" + signer.GetAddress();
        Assert.Equal(did, result.Did);
        var publicKey = result.Document.VerificationMethod[0].PublicKeyHex!;
        Assert.Matches("^0x0[23][0-9a-f]{64}$", publicKey);
        Assert.Equal(
            $$$"""{"@context":["https://w3id.org/security/v1","https://www.w3.org/ns/did/v1"],"id":"{{{did}}}","controller":"{{{did}}}","verificationMethod":[{"id":"{{{did}}}#key-1","type":"EcdsaSecp256k1VerificationKey2019","controller":"{{{did}}}","publicKeyHex":"{{{publicKey}}}"}],"authentication":["{{{did}}}#key-1"],"assertionMethod":["{{{did}}}#key-1"],"didDocumentMetadata":{"a":"b","hash":"h","type":"people","z":1}}""",
            DidV2Document.ToJson(result.Document));
        Assert.Equal(new DidV1Generator().ReGenerateDidTx(result.Secret.PrivateKeyHex, result.Document.DidDocumentMetadata!).TxHex,
            result.Transaction.TxHex);

        var untyped = new DidV1Generator().GenerateDid();
        Assert.Empty(untyped.Document.DidDocumentMetadata!);
    }

    [Fact]
    public void RpcBasedTransactionUsesNodeNonceGasPriceAndEstimate()
    {
        using var node = new RpcStub((method, _) => method switch
        {
            "eth_getTransactionCount" => "0x9",
            "eth_gasPrice" => "0x64",
            "eth_estimateGas" => "0xc350",
            _ => throw new InvalidOperationException(method)
        });
        var tx = new EthereumDidRegistry(node.Url, DidV1Config.DefaultDidAddress, 6789).ReGenerateSetAttributeTx(Key, "people");
        var fields = Rlp.DecodeList(Hex.Decode(tx.TxHex));
        Assert.Equal(["09", "64", "c350"], fields.Take(3).Select(f => Hex.ToHex(f, prefix: false)));
        Assert.Equal(Rlp.DecodeList(Hex.Decode((string)JObject.Parse(GoVectors.V1People)["TxHex"]!))[5], fields[5]);
        var estimate = node.Requests.Single(r => r.Method == "eth_estimateGas").Params[0];
        Assert.Equal(("0x64", GoVectors.HolderAddr), ((string)estimate["gasPrice"]!, (string)estimate["from"]!));
        Assert.Throws<ArgumentException>(() => new EthereumDidRegistry(node.Url, "0x1", 1).ReGenerateSetAttributeTx("zz", "people"));
    }
}
