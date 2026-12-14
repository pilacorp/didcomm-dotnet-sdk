using System.Numerics;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;
using Pila.CredentialSdk.DidComm.Credential.DidV2.SubDid;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;

public class SubDidRuleTests
{
    private const string RootKey = "1111111111111111111111111111111111111111111111111111111111111111";
    private const string SubKey = "46c9a6cf35b07f7d3f5d37f75bf671cc1251d9399a2db28e35b0942765cde8e8";
    private const string CreateSignature =
        "0x73ffc216c50a9cbdf28d8eac72954f337974e390e83427abe79d3ed5bea8ee7e602b23159cf8ce401bf7e5fc2de553568e9c3a9359267fc393e5033f7fa59ce61b";
    private const string RegisterSignature =
        "0xb9131a83b97882708749b2dedd49b19777f44d36c0b7d6debdda895cb15e6ad37f5e752ceb3f8556e4e6c8f25f2ebe2da8b11bf5706a44ed69d95433f77de4311b";

    private static DidDocument Created() => DidV2Document.ParseDidDocumentJson(DocumentTests.CreateSubDidJson);

    [Theory]
    [InlineData(DocumentTests.CreateSubDidJson, CreateSignature)]
    [InlineData(DocumentTests.RegisterSubDidJson, RegisterSignature)]
    public void DocumentSignatureVerifiesWithEitherV(string json, string signature)
    {
        var doc = DidV2Document.ParseDidDocumentJson(json);
        var sig = Hex.Decode(signature);
        SubDidSignature.VerifyDocumentSignature(doc, sig);
        sig[64] -= 27;
        SubDidSignature.VerifyDocumentSignature(doc, sig);
    }

    [Fact]
    public void PossessionRefusals()
    {
        var sig = Hex.Decode(CreateSignature);
        Assert.Throws<PossessionInvalidException>(() => SubDidSignature.VerifyDocumentSignature(
            DidV2Document.ParseDidDocumentJson(DocumentTests.RegisterSubDidJson), sig));
        Assert.Throws<PossessionInvalidException>(() => SubDidSignature.VerifyDocumentSignature(Created(), sig[..64]));
        Assert.Throws<PossessionInvalidException>(() => SubDidSignature.VerifyDocumentSignature(Created(), [.. sig[..64], 2]));
        var highS = (byte[])sig.Clone();
        highS.AsSpan(32, 32).Fill(0xff);
        Assert.Throws<PossessionInvalidException>(() => SubDidSignature.VerifyDocumentSignature(Created(), highS));
        foreach (var edit in new Action<DidDocument>[] { d => d.Controller = null, d => d.AssertionMethod = null })
        {
            var doc = Created();
            edit(doc);
            Assert.NotEqual(DocumentTests.CreateSubDidDocHash, DidV2Document.HashDidDocument(doc));
            Assert.Throws<PossessionInvalidException>(() => SubDidSignature.VerifyDocumentSignature(doc, sig));
        }
    }

    [Fact]
    public void ConsentRefusals()
    {
        SubDidSignature.VerifyRootConsent(Created(), DocumentTests.RootR1);
        Assert.Throws<ConsentInvalidException>(() => SubDidSignature.VerifyRootConsent(Created(), DocumentTests.RootR2));
        var consent = DocumentTests.RootConsentR1;
        foreach (object? bad in new object?[] { null, 1, consent[2..], consent.ToUpperInvariant(), consent[..^2] + "00", consent[..^2] })
        {
            var doc = Created();
            if (bad == null) doc.DidDocumentMetadata!.Remove("rootConsent");
            else doc.DidDocumentMetadata!["rootConsent"] = bad;
            Assert.Throws<ConsentInvalidException>(() => SubDidSignature.VerifyRootConsent(doc, DocumentTests.RootR1));
        }
    }

    [Fact]
    public void ValidateRefusals()
    {
        foreach (var edit in new Action<DidDocument>[]
        {
            d => d.Controller = DocumentTests.RootR2,
            d => d.VerificationMethod[0].PublicKeyHex = DocumentTests.Row2PublicKeyHex,
            d => d.VerificationMethod.Insert(0, new VerificationMethodEntry
                { Id = "#key-1", Type = "EcdsaSecp256k1VerificationKey2019", PublicKeyHex = DocumentTests.Row1PublicKeyHex }),
            d => d.Id = DocumentTests.RootR1,
            d => d.Id = "did:nda:0xABC",
            d => { d.VerificationMethod[0].Id = d.Id + "#key-2"; d.Authentication = null; d.AssertionMethod = null; },
            d => { d.VerificationMethod[0].PublicKeyHex = null; d.VerificationMethod[0].PublicKeyMultibase = "z1"; d.VerificationMethod[0].Type = "Multikey"; },
            d => d.VerificationMethod[0].PublicKeyHex = DocumentTests.Row1PublicKeyHex[2..],
            d => d.DidDocumentMetadata = null,
            d => d.VerificationMethod[0].PublicKeyHex = "0x02" + new string('f', 64) // not a point on the curve
        })
        {
            var doc = Created();
            edit(doc);
            Assert.Throws<InvalidOperationException>(() => SubDidDocument.ValidateSubDid(doc, DocumentTests.RootR1));
        }
        Assert.Throws<InvalidOperationException>(() => SubDidDocument.ValidateSubDid(Created(), "did:nda:testnet:" + DocumentTests.RootR1[8..]));
        Assert.Throws<InvalidOperationException>(() => SubDidDocument.ValidateSubDid(null!, DocumentTests.RootR1));
    }

    [Fact]
    public void SubDidForTakesEitherEncodingOfASecpKey()
    {
        var uncompressed = Hex.ToHex(EthCrypto.DecompressSecp256k1(Hex.Decode(DocumentTests.Row1PublicKeyHex)));
        Assert.Equal(DocumentTests.Row1SubDid, SubDidDocument.SubDidFor(DocumentTests.RootR1, uncompressed));
        Assert.Throws<InvalidOperationException>(() => SubDidDocument.SubDidFor("did:x", DocumentTests.Row1PublicKeyHex));
        Assert.Throws<InvalidOperationException>(() => SubDidDocument.SubDidFor(DocumentTests.RootR1, "0x02aa"));
    }

    [Fact]
    public void GenerateRefusalsMetadataAndExtraMethods()
    {
        DefaultDidSigner root = new(RootKey), sub = new(SubKey);
        SubDidResult Generate(string publicKey = DocumentTests.Row1PublicKeyHex, string subId = DocumentTests.SubIdS1, byte type = 0,
            IDidSigner? r = null, IDidSigner? s = null, Dictionary<string, object>? metadata = null, params VerificationMethodSpec[] extra) =>
            SubDidGenerate.GenerateSubDid(DocumentTests.RootR1, subId, publicKey, type, metadata, r ?? root, s ?? sub, extra);

        var overwritten = Generate(metadata: new() { ["subId"] = "x", ["type"] = "x", ["rootConsent"] = "x" });
        Assert.Equal(DocumentTests.CreateSubDidJson, DidV2Document.ToJson(overwritten.Document));
        Assert.Equal(CreateSignature, overwritten.Signature);

        var uncompressed = Hex.ToHex(EthCrypto.DecompressSecp256k1(Hex.Decode(DocumentTests.Row1PublicKeyHex)));
        foreach (var bad in new[] { uncompressed, DocumentTests.Row1PublicKeyHex[2..], "0x" + DocumentTests.Row1PublicKeyHex[2..].ToUpperInvariant() })
        {
            Assert.ThrowsAny<InvalidOperationException>(() => Generate(bad));
        }
        Assert.Throws<InvalidOperationException>(() => Generate(subId: ""));
        Assert.Throws<InvalidOperationException>(() => Generate(type: 4));
        Assert.Throws<InvalidOperationException>(() =>
            SubDidGenerate.GenerateSubDid(DocumentTests.RootR1, DocumentTests.SubIdS1, DocumentTests.Row1PublicKeyHex, 0, null, null!, sub));

        var second = DidV2Document.NewSecp256k1Vm(DocumentTests.Row1SubDid, "#key-2", DocumentTests.Row2PublicKeyHex);
        var two = Generate(extra: DidV2Document.NewSpec(second));
        Assert.Equal([DocumentTests.Row1SubDid + "#key-1", second.Id], two.Document.VerificationMethod.Select(v => v.Id));
        Assert.Throws<InvalidOperationException>(() => Generate(extra: DidV2Document.NewSpec(second, "keyAgreement")));
    }

    [Fact]
    public void KeyOutOfRangeIsRefused()
    {
        foreach (var bad in new[] { new string('0', 64), "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", "zz" })
        {
            Assert.Throws<InvalidOperationException>(() => SubDidKey.DeriveSubDidKey(bad, DocumentTests.SubIdS1));
        }
    }

    [Fact]
    public void MerkleLimits()
    {
        var leaf = "0x" + new string('1', 64);
        Assert.Throws<InvalidOperationException>(() => Merkle.Root([]));
        Assert.Throws<InvalidOperationException>(() => Merkle.Root(Enumerable.Repeat(leaf, 8193).ToArray()));
        Assert.Throws<InvalidOperationException>(() => Merkle.Proof([leaf], 1));
        Assert.False(Merkle.VerifyProof(leaf, Enumerable.Repeat(leaf, 14).ToArray(), leaf));
        Assert.Empty(Merkle.Proof([leaf], 0));
        for (var n = 1; n <= 9; n++)
        {
            var leaves = Enumerable.Range(1, n).Select(i => "0x" + new string((char)('0' + i), 64)).ToArray();
            for (var i = 0; i < n; i++)
            {
                var proof = Merkle.Proof(leaves, i);
                Assert.True(Merkle.VerifyProof(leaves[i], proof, Merkle.Root(leaves)));
                if (proof.Count == 0) continue;
                proof[^1] = leaf.Replace('1', 'f');
                Assert.False(Merkle.VerifyProof(leaves[i], proof, Merkle.Root(leaves)));
            }
        }
    }

    [Fact]
    public void WriterAnchorDecodeRefusals()
    {
        const string writer = "0x5b6a5525e2c2d2428554b04d24b3bb5c1f3f5ae3";
        var registry = DidV2Config.DefaultDidSmcAddress;
        List<WriterAnchor> Decode(ReceiptLog log) =>
            DidRegistry.DecodeWriterAnchors(new TransactionReceiptLike { Status = 0, Logs = [null!, log] }, registry);
        ReceiptLog Log() => DidRegistry.EncodeWriterAnchorLog(registry, writer, [writer], [BigInteger.One], ["0x" + new string('1', 64)]);

        Assert.Single(Decode(Log())); // a failed receipt is still decoded
        Assert.Throws<InvalidOperationException>(() => Decode(DidRegistry.EncodeWriterAnchorLog(registry, writer, [writer, writer], [BigInteger.One], ["0x" + new string('1', 64)])));
        var topics = Log();
        topics.Topics.Add(topics.Topics[1]);
        Assert.Throws<InvalidOperationException>(() => Decode(topics));
        // A hostile length or offset is refused before anything is allocated.
        var huge = Log();
        var data = Hex.Decode(huge.Data);
        data[96 + 28] = 0x7f;
        huge.Data = Hex.ToHex(data);
        Assert.Throws<InvalidOperationException>(() => Decode(huge));
        data[0] = 0xff;
        huge.Data = Hex.ToHex(data);
        Assert.Throws<InvalidOperationException>(() => Decode(huge));
        Assert.Throws<InvalidOperationException>(() => DidRegistry.DecodeWriterAnchors(null, registry));
        Assert.Throws<InvalidOperationException>(() => DidRegistry.DecodeWriterAnchors(new TransactionReceiptLike(), "0x" + new string('0', 40)));
    }
}
