using System.Numerics;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;

public class GeneratorTests
{
    private const string HolderPublicKey = "0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27";
    private static readonly string CapId = "0x" + string.Concat(Enumerable.Repeat("ab", 32));
    private static readonly DefaultDidSigner Issuer_ = new(new string('1', 64));
    private static readonly DefaultDidSigner Holder = new("0x" + new string('2', 64));

    private static DidGenerator Generator(params DidOption[] extra) =>
        new([DidOptions.WithRpc(""), DidOptions.WithIssuerSigner(Issuer_), .. extra]);

    private static void AssertTx(string goJson, SignedTransaction tx)
    {
        var go = JObject.Parse(goJson);
        Assert.Equal((string)go["TxHex"]!, tx.TxHex);
        Assert.Equal((string)go["TxHash"]!, tx.TxHash);
    }

    [Fact]
    public void DefaultSignerReturnsRsvWithRecoveryIdZeroOrOne()
    {
        Assert.Equal(GoVectors.IssuerAddr, Issuer_.GetAddress());
        Assert.Equal(GoVectors.RawSig, Hex.ToHex(Issuer_.Sign(Hex.Decode(new string('3', 64))), prefix: false));
        Assert.ThrowsAny<Exception>(() => Issuer_.Sign(new byte[31]));
        foreach (var bad in new[] { new string('0', 64), new string('f', 64), new string('1', 63), "0X" + new string('1', 64), "" })
        {
            Assert.ThrowsAny<Exception>(() => new DefaultDidSigner(bad));
        }
    }

    [Fact]
    public void IssuerSignatureAndItsJsonMatchGo()
    {
        var sig = Generator().GenerateIssuerSignature(DidTypes.Item, Holder.GetAddress(), Issuer_.GetAddress(),
            DidOptions.WithCapId(CapId), DidOptions.WithEpoch(7));
        Assert.Equal(GoVectors.IssuerSig, JsonConvert.SerializeObject(sig));
        var back = JsonConvert.DeserializeObject<IssuerSignature>(GoVectors.IssuerSig)!;
        Assert.Equal((sig.V, sig.R, sig.S), (back.V, back.R, back.S));
    }

    [Fact]
    public void ThreeTransactionsAreByteIdenticalToGo()
    {
        var generator = Generator();
        DidOption[] options = [DidOptions.WithCapId(CapId), DidOptions.WithEpoch(7), DidOptions.WithNonce(5), DidOptions.WithDidSigner(Holder)];
        var metadata = new Dictionary<string, object> { ["name"] = "a<b>&é", ["n"] = 1.5 };
        var result = generator.GenerateDidTx(DidTypes.Item, HolderPublicKey, "0xfeed", metadata, options);

        var go = JObject.Parse(GoVectors.DidTx);
        Assert.Equal((string)go["did"]!, result.Did);
        Assert.Null(result.Secret);
        Assert.Equal(GoVectors.DocHash, DidV2Document.HashDidDocument(result.Document));
        Assert.True(JToken.DeepEquals(go, JObject.Parse(result.ToJson())), result.ToJson());
        AssertTx(go["transaction"]!.ToString(), result.Transaction);

        var sig = generator.GenerateIssuerSignature(DidTypes.Item, Holder.GetAddress(), Issuer_.GetAddress(),
            DidOptions.WithCapId(CapId), DidOptions.WithEpoch(7));
        AssertTx(GoVectors.SetDocHash, generator.GenerateSetDocumentHashTransaction(GoVectors.DocHash, Holder.GetAddress(), sig,
            DidOptions.WithCapId(CapId), DidOptions.WithNonce(300), DidOptions.WithDidSigner(Holder)));
        AssertTx(GoVectors.SetDocHashByIssuer, generator.GenerateSetDocumentHashByIssuerTransaction(GoVectors.DocHash,
            Holder.GetAddress(), DidOptions.WithNonce(1)));
    }

    [Fact]
    public void GenerateDidPublishesOneKeyAndReturnsTheSecret()
    {
        var other = new DefaultDidSigner(new string('3', 64));
        var result = Generator(DidOptions.WithDidSigner(other)).GenerateDid(DidTypes.People, "", null);
        var key = new DefaultDidSigner(result.Secret!.PrivateKeyHex);
        Assert.Equal("did:nda:" + key.GetAddress(), result.Did);
        var vm = Assert.Single(result.Document.VerificationMethod);
        Assert.Null(vm.PublicKeyMultibase);
        Assert.DoesNotContain("https://www.w3.org/ns/cid/v1", result.Document.Context);
        // The new key signs the transaction, not the caller's DID signer.
        var fields = Rlp.DecodeList(Hex.Decode(result.Transaction.TxHex));
        var unsigned = Rlp.EncodeList([.. fields.Take(6).Select(Rlp.EncodeBytes), Rlp.EncodeInteger(704L), Rlp.EncodeBytes([]), Rlp.EncodeBytes([])]);
        var v = (long)new BigInteger(fields[6], isUnsigned: true, isBigEndian: true);
        byte[] compact = [.. Hex.Pad32(fields[7]), .. Hex.Pad32(fields[8]), (byte)(v - 35 - 2 * 704)];
        Assert.Equal(key.GetAddress(), EthCrypto.RecoverAddress(EthCrypto.Keccak256(unsigned), compact));
        Assert.Contains("\"secret\":{\"privateKeyHex\":\"0x", result.ToJson());
    }

    [Fact]
    public void GenerateDidWithP256AddsKey2()
    {
        var result = Generator(DidOptions.WithP256VerificationMethod()).GenerateDid(DidTypes.People, "", null);
        Assert.Equal(2, result.Document.VerificationMethod.Count);
        var second = result.Document.VerificationMethod[1];
        Assert.Equal(result.Did + "#key-2", second.Id);
        Assert.StartsWith("zDn", second.PublicKeyMultibase);
        Assert.Contains("https://www.w3.org/ns/cid/v1", result.Document.Context);
        DidV2Document.ValidateDidDocument(result.Document);

        // An extra VM on a reserved fragment is refused before any transaction.
        var clash = DidV2Document.NewSpec(new VerificationMethodEntry { Id = "x#key-1", Type = "Multikey", PublicKeyMultibase = "z1" });
        var ex = Assert.Throws<InvalidOperationException>(() => Generator().GenerateDidTx(DidTypes.People, HolderPublicKey, "", null,
            DidOptions.WithDidSigner(Holder), DidOptions.WithVerificationMethods(clash, clash)));
        Assert.StartsWith("invalid DID document", ex.Message);
        Assert.StartsWith("invalid DID document", Assert.Throws<InvalidOperationException>(() => Generator().GenerateDidTx(
            DidTypes.People, HolderPublicKey, "", null, DidOptions.WithVerificationMethods(DidV2Document.NewSpec(clash.Vm, "keyAgreement")))).Message);
    }

    [Fact]
    public void MissingSignersAndSignatureAreRefused()
    {
        var bare = new DidGenerator(DidOptions.WithRpc(""));
        Assert.Equal("issuer signer is required", Assert.Throws<InvalidOperationException>(
            () => bare.GenerateDidTx(DidTypes.People, HolderPublicKey, "", null)).Message);
        Assert.Equal("tx signer is required", Assert.Throws<InvalidOperationException>(
            () => Generator().GenerateDidTx(DidTypes.People, HolderPublicKey, "", null)).Message);
        Assert.Equal("did signer is required", Assert.Throws<InvalidOperationException>(
            () => Generator().GenerateSetDocumentHashTransaction(GoVectors.DocHash, Holder.GetAddress(), new IssuerSignature())).Message);
        Assert.Equal("issuer signature is required", Assert.Throws<InvalidOperationException>(
            () => Generator().GenerateSetDocumentHashTransaction(GoVectors.DocHash, Holder.GetAddress(), null!,
                DidOptions.WithDidSigner(Holder))).Message);
        Assert.Equal("issuer signer is required", Assert.Throws<InvalidOperationException>(
            () => bare.GenerateSetDocumentHashByIssuerTransaction(GoVectors.DocHash, Holder.GetAddress())).Message);
    }

    [Fact]
    public void ConfigurationRules()
    {
        Assert.Equal("contract address is required", Assert.Throws<InvalidOperationException>(
            () => new DidGenerator(DidOptions.WithDidAddressSmc(""))).Message);
        Assert.Throws<InvalidOperationException>(() => new DidGenerator(DidOptions.WithDidChainId(0)));

        var c = DidV2Config.Default();
        Assert.Equal(("https://rpc-new.pila.vn", 704L, "0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a", "did:nda", 0UL, 0UL),
            (c.Rpc, c.ChainId, c.DidSmcAddr, c.Method, c.Epoch, c.Nonce));
        Assert.False(c.SyncEpoch || c.SyncNonce || c.EnableP256Vm || c.ExtraVms.Count > 0);

        var spec = DidV2Document.NewSpec(DidV2Document.NewSecp256k1Vm("did:a", "#k", HolderPublicKey));
        DidOptions.WithVerificationMethods(spec)(c);
        DidOptions.WithVerificationMethods(spec)(c);
        Assert.Equal(2, c.ExtraVms.Count);

        var target = DidV2Config.Default();
        DidOptions.WithDidConfig(new DidConfig { Rpc = "", DidSmcAddr = "0x75E7B09A24BCE5A921BABE27B62EC7BFE2230D6A", ExtraVms = [spec], EnableP256Vm = true })(target);
        Assert.Equal(("", "0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a", 1, true), (target.Rpc, target.DidSmcAddr, target.ExtraVms.Count, target.EnableP256Vm));

        // Registry, chain id and RPC come from construction: per-call values change nothing.
        DidOption[] fixedValues = [DidOptions.WithCapId(CapId), DidOptions.WithDidSigner(Holder)];
        var plain = Generator().GenerateDidTx(DidTypes.People, HolderPublicKey, "", null, fixedValues);
        var overridden = Generator().GenerateDidTx(DidTypes.People, HolderPublicKey, "", null,
            [.. fixedValues, DidOptions.WithDidChainId(1), DidOptions.WithDidAddressSmc("0x" + new string('1', 40)), DidOptions.WithRpc("http://x")]);
        Assert.Equal(plain.Transaction.TxHex, overridden.Transaction.TxHex);
        // Per-call options never reach the base config.
        var generator = Generator(DidOptions.WithDidSigner(Holder));
        var extra = DidV2Document.NewSpec(DidV2Document.NewSecp256k1Vm("did:a", "#x", HolderPublicKey));
        Assert.Equal(2, generator.GenerateDidTx(DidTypes.People, HolderPublicKey, "", null, DidOptions.WithVerificationMethods(extra))
            .Document.VerificationMethod.Count);
        Assert.Single(generator.GenerateDidTx(DidTypes.People, HolderPublicKey, "", null).Document.VerificationMethod);
        // A random cap id per call.
        Assert.NotEqual(Generator().GenerateDidTx(DidTypes.People, HolderPublicKey, "", null, DidOptions.WithDidSigner(Holder)).Transaction.TxHex,
            Generator().GenerateDidTx(DidTypes.People, HolderPublicKey, "", null, DidOptions.WithDidSigner(Holder)).Transaction.TxHex);
    }

    [Fact]
    public void CapabilityPayloadAndItsRefusals()
    {
        IssueDidPayload Payload() => new()
        {
            ContractAddress = DidV2Config.DefaultDidSmcAddress,
            IssuerAddress = Issuer_.GetAddress(),
            DidAddress = Holder.GetAddress(),
            DidType = 9,
            Epoch = 0x0102030405060708,
            CapId = CapId
        };
        var expected = "1900" + DidV2Config.DefaultDidSmcAddress[2..] + Hex.ToHex("CAP_CREATE"u8.ToArray(), false)
            + Issuer_.GetAddress()[2..] + Holder.GetAddress()[2..] + "09" + "0102030405060708" + CapId[2..];
        Assert.Equal(expected, Hex.ToHex(Issuer.BuildIssueDidPayload(Payload()), prefix: false));
        foreach (Action<IssueDidPayload> breakIt in new Action<IssueDidPayload>[]
        {
            p => p.ContractAddress = "0x1", p => p.IssuerAddress = "", p => p.DidAddress = "zz",
            p => p.CapId = CapId[2..], p => p.CapId = "0x" + new string('z', 64), p => p.CapId = "0X" + CapId[2..],
            p => p.CapId = new string('a', 66)
        })
        {
            var payload = Payload();
            breakIt(payload);
            Assert.ThrowsAny<Exception>(() => Issuer.BuildIssueDidPayload(payload));
        }
        Assert.Throws<InvalidOperationException>(() => Issuer.GenerateIssueDidSignature(Payload(), null!));
        Assert.Throws<InvalidOperationException>(() => Issuer.SignatureFromBytes(new byte[64]));
    }

    [Fact]
    public void TransactionRequestsAreValidated()
    {
        var contract = new DidRegistryContract(new DidContractConfig { ContractAddress = DidV2Config.DefaultDidSmcAddress, ChainId = 704 });
        var hash = new string('a', 64);
        var good = new CreateDidRequest { IssuerAddress = Holder.GetAddress(), IssuerSig = new IssuerSignature { V = 27, R = 1, S = 1 }, DocHash = hash, CapId = "0x" + hash };
        contract.CreateDidTx(good, Holder);
        Assert.Equal("tx signer is required", Assert.Throws<InvalidOperationException>(() => contract.CreateDidTx(good, null!)).Message);
        foreach (var (issuer, sig, docHash, capId) in new (string, IssuerSignature?, string, string)[]
        {
            ("0x12", good.IssuerSig, hash, hash), (good.IssuerAddress, null, hash, hash), (good.IssuerAddress, good.IssuerSig, hash[2..], hash),
            (good.IssuerAddress, good.IssuerSig, hash, "0X" + hash), (good.IssuerAddress, good.IssuerSig, new string('z', 64), hash)
        })
        {
            Assert.Throws<InvalidOperationException>(() => contract.CreateDidTx(
                new CreateDidRequest { IssuerAddress = issuer, IssuerSig = sig, DocHash = docHash, CapId = capId }, Holder));
        }
        Assert.Throws<InvalidOperationException>(() => contract.SetDocumentHashTx(
            new SetDocumentHashRequest { DidAddress = Holder.GetAddress(), DocHash = hash, CapId = hash }, Holder));
        Assert.Throws<InvalidOperationException>(() => contract.SetDocumentHashByIssuerTx(
            new SetDocumentHashByIssuerRequest { DidAddress = "nope", DocHash = hash }, Holder));
        // Reads need a node.
        Assert.Contains("RPC client is not initialized", Assert.Throws<InvalidOperationException>(() => contract.GetNonce(Holder.GetAddress())).Message);
        Assert.Contains("RPC client is not initialized", Assert.Throws<InvalidOperationException>(() => contract.GetCapabilityEpoch(Holder.GetAddress())).Message);
        Assert.Equal("signer address is required", Assert.Throws<InvalidOperationException>(() => contract.GetCapabilityEpoch("")).Message);
    }

    [Fact]
    public void KeyPairs()
    {
        var dual = DidKeys.GenerateDualCurveKeyPair();
        Assert.Matches("^0x[0-9a-f]{64}$", dual.PrivateKeyHex);
        Assert.Matches("^0x0[23][0-9a-f]{64}$", dual.PublicKeyHex);
        Assert.Equal(new DefaultDidSigner(dual.PrivateKeyHex).GetAddress(), dual.Address);
        Assert.StartsWith("zDn", DidV2Document.NewP256MultikeyVm("did:a", "#k", dual.P256PublicKeyXy!).PublicKeyMultibase);
        Assert.Equal("did:nda:" + dual.Address, dual.GetDid("DID:nda"));
        Assert.Equal("", dual.GetDid(""));
        Assert.Equal("", new DidKeyPair().GetDid("did:nda"));
        Assert.Null(DidKeys.GenerateEcdsaKeyPair().P256PublicKeyXy);
        Assert.Equal("did:nda:0xab", DidIds.ToDid("did:NDA", "0xAB"));
        Assert.Equal(["people", "item", "location", "activity", "unknown"], new byte[] { 0, 1, 2, 3, 4 }.Select(DidTypes.ToName));
    }

    [Fact]
    public void AddressFromPublicKey()
    {
        var uncompressed = Hex.ToHex(EthCrypto.DecompressSecp256k1(Hex.Decode(HolderPublicKey)));
        foreach (var good in new[] { HolderPublicKey, HolderPublicKey[2..], uncompressed })
        {
            Assert.Equal(GoVectors.HolderAddr, EthCrypto.AddressFromPublicKeyHex(good));
        }
        foreach (var bad in new[] { "zz", "0X" + HolderPublicKey[2..], "0x05" + HolderPublicKey[4..], HolderPublicKey + "00", uncompressed[..^2] + "00", "0x02aa" })
        {
            Assert.ThrowsAny<Exception>(() => EthCrypto.AddressFromPublicKeyHex(bad));
        }
    }

    [Fact]
    public void DocumentBuildersAndContext()
    {
        const string did = "did:nda:0xabc", issuer = "did:nda:0xissuer";
        Assert.Equal(
            """{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/v1"],"id":"did:nda:0xabc","controller":"did:nda:0xissuer","verificationMethod":[{"id":"did:nda:0xabc#key-1","type":"EcdsaSecp256k1VerificationKey2019","controller":"did:nda:0xabc","publicKeyHex":"0x02aa"}],"authentication":["did:nda:0xabc#key-1"],"assertionMethod":["did:nda:0xabc#key-1"],"didDocumentMetadata":{"type":"people"}}""",
            DidV2Document.ToJson(DidV2Document.GenerateDidDocument("0x02aa", did, "", issuer)));
        Assert.Equal(GoVectors.UnknownType, DidV2Document.ToJson(DidV2Document.GenerateDidDocument(HolderPublicKey, did, "", issuer, 9,
            new Dictionary<string, object> { ["type"] = "x", ["hash"] = "keep" })));

        // W3C ecdsa-rdfc-2019 P-256 worked example.
        var secret = Multibase.DecodeBase58Btc("z42twTcNeSYcnqg1FLuSFs2bsGH3ZqbRHFmvS9XMsYhjxvHN")[2..];
        var point = Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp256r1").G
            .Multiply(new Org.BouncyCastle.Math.BigInteger(1, secret)).Normalize().GetEncoded(false);
        var xy = new P256Xy { X = Hex.ToHex(point[1..33], false), Y = Hex.ToHex(point[33..], false) };
        var vm = DidV2Document.NewP256MultikeyVm(did, "#sign", xy);
        Assert.Equal((did + "#sign", "Multikey", did, "zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP"),
            (vm.Id, vm.Type, vm.Controller, vm.PublicKeyMultibase));
        Assert.Null(vm.PublicKeyHex);
        var secpXy = DidKeys.GenerateEcdsaKeyPair().PublicKeyHex;
        var secp = EthCrypto.DecompressSecp256k1(Hex.Decode(secpXy));
        Assert.Throws<InvalidOperationException>(() => DidV2Document.NewP256MultikeyVm(did, "#k",
            new P256Xy { X = Hex.ToHex(secp[1..33], false), Y = Hex.ToHex(secp[33..], false) }));
        Assert.Throws<InvalidOperationException>(() => DidV2Document.NewP256MultikeyVm(did, "#k", null!));

        Assert.Equal("bare", DidV2Document.NewSecp256k1Vm(did, "bare", "0x02").Id);
        var empty = DidV2Document.NewVerificationMethods();
        Assert.Equal((0, 0, 0), (empty.Vms.Count, empty.Authentication.Count, empty.AssertionMethod.Count));
        var built = DidV2Document.NewVerificationMethods(
            DidV2Document.NewSpec(vm, "assertionMethod"), DidV2Document.NewSpec(DidV2Document.NewSecp256k1Vm(did, "#a", "0x02")));
        Assert.Equal([did + "#sign", did + "#a"], built.Vms.Select(m => m.Id));
        Assert.Equal([did + "#a"], built.Authentication);
        Assert.Equal([did + "#sign", did + "#a"], built.AssertionMethod);
        Assert.NotSame(built.Authentication, built.AssertionMethod);
        Assert.NotSame(vm, built.Vms[0]);
        Assert.Contains("unsupported purpose", Assert.Throws<InvalidOperationException>(
            () => DidV2Document.GenerateDidDocument("0x02", did, "", issuer, 0, null, DidV2Document.NewSpec(vm, "keyAgreement"))).Message);
        var two = DidV2Document.GenerateDidDocument("0x02aa", did, "", issuer, 0, null, DidV2Document.NewSpec(vm, "assertionMethod"));
        Assert.Equal([did + "#key-1"], two.Authentication);
        Assert.Contains("https://www.w3.org/ns/cid/v1", two.Context);
    }

    // Hash and Validate result of Go after json.Unmarshal into did.DIDDocument.
    [Theory]
    [InlineData("{}", GoVectors.Parsed0)]
    [InlineData("""{"id":"did:nda:0xabc","verificationMethod":[null],"authentication":[null],"service":[1]}""", GoVectors.Parsed1)]
    [InlineData("""{"@context":[],"id":"a","controller":null,"verificationMethod":[],"authentication":[],"assertionMethod":null,"didDocumentMetadata":{}}""", GoVectors.Parsed2)]
    [InlineData("""{"id":"a","verificationMethod":[{"id":"a#1","type":"JsonWebKey2020","publicKeyJwk":{"kty":"RSA","n":"abc","e":"AQAB","x5c":["q"],"z":1.50}}]}""", GoVectors.Parsed3)]
    [InlineData("""{"id":"a","verificationMethod":[{"id":"a#1","publicKeyJwk":{}}]}""", GoVectors.Parsed4)]
    [InlineData("""{"id":"first","ID":"last","CONTROLLER":"c","@Context":["x"],"VerificationMethod":[{"ID":"last#1","TYPE":"Multikey","publickeymultibase":"z1","Revoked":"2025-01-01T00:00:00Z"}],"Authentication":["#1"],"DidDocumentMetadata":{"K":1}}""", GoVectors.Parsed5)]
    public void ParsedDocumentsHashAndValidateLikeGo(string json, string goResult)
    {
        var go = JArray.Parse(goResult);
        var doc = DidV2Document.ParseDidDocumentJson(json);
        Assert.Equal((string)go[0]!, DidV2Document.HashDidDocument(doc));
        var error = (string)go[1]!;
        if (error == "<nil>") DidV2Document.ValidateDidDocument(doc);
        else Assert.Equal(error, Assert.Throws<InvalidOperationException>(() => DidV2Document.ValidateDidDocument(doc)).Message);
    }

    [Theory]
    [InlineData("""{"didDocumentMetadata":"x"}""")]
    [InlineData("""{"authentication":"x"}""")]
    [InlineData("""{"id":1}""")]
    [InlineData("""{"verificationMethod":{}}""")]
    public void WrongJsonTypesAreRefused(string json) => Assert.ThrowsAny<Exception>(() => DidV2Document.ParseDidDocumentJson(json));

    [Fact]
    public void ValidateRules()
    {
        Assert.Throws<InvalidOperationException>(() => DidV2Document.ValidateDidDocument(null!));
        DidV2Document.ValidateDidDocument(new DidDocument());
        VerificationMethodEntry Vm(string id, string type = "EcdsaSecp256k1VerificationKey2019", string? hex = "0x02", string? mb = null, Jwk? jwk = null) =>
            new() { Id = id, Type = type, PublicKeyHex = hex, PublicKeyMultibase = mb, PublicKeyJwk = jwk };
        DidDocument Doc(List<string>? auth, params VerificationMethodEntry[] vms) =>
            new() { Id = "did:a", VerificationMethod = [.. vms], Authentication = auth };
        DidV2Document.ValidateDidDocument(Doc(["#1", "did:a#2"], Vm("did:a#1"), Vm("did:a#2")));
        foreach (var bad in new[]
        {
            Doc(null, Vm("")), Doc(null, Vm("did:a#1"), Vm("did:a#1")), Doc(["#9"], Vm("did:a#1")), Doc(["did:a#9"], Vm("did:a#1")),
            new DidDocument { Id = "did:a", AssertionMethod = ["#1"] },
            Doc(null, Vm("did:a#1", hex: null)), Doc(null, Vm("did:a#1", mb: "z1")), Doc(null, Vm("did:a#1", jwk: new Jwk())),
            Doc(null, Vm("did:a#1", hex: null, mb: "z1")), Doc(null, Vm("did:a#1", "Multikey")), Doc(null, Vm("did:a#1", ""))
        })
        {
            Assert.Throws<InvalidOperationException>(() => DidV2Document.ValidateDidDocument(bad));
        }
    }
}
