using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Did;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Did;

public class VmOpsTests
{
    private const string Did = "did:nda:0x0000000000000000000000000000000000000001";

    [Fact]
    public void AddRotateRevoke_CopiesPurposesAndKeepsRevokedVm()
    {
        var doc = DidDocuments.BuildDidDocument(SecpHex(1), Did);
        var id2 = VmOps.AddVerificationMethod(doc, new VerificationMethodEntry { PublicKeyHex = SecpHex(2) }, ["authentication"]);
        Assert.Equal($"{Did}#key-2", id2);
        Assert.Contains(id2, doc.Authentication!);

        var newId = VmOps.RotateVerificationMethod(doc, $"{Did}#key-1", new VerificationMethodEntry { PublicKeyHex = SecpHex(3) });
        Assert.Equal($"{Did}#key-3", newId);
        var old = doc.VerificationMethod.First(vm => vm.Id == $"{Did}#key-1");
        Assert.False(string.IsNullOrEmpty(old.Revoked));
        Assert.Equal("superseded", old.RevocationReason);
        Assert.Contains(newId, doc.Authentication!);
        Assert.Contains(newId, doc.AssertionMethod!);
        Assert.Contains(doc.VerificationMethod, vm => vm.Id == $"{Did}#key-1");
        Assert.Contains("https://www.w3.org/ns/cid/v1", doc.Context);
    }

    [Fact]
    public void RejectsDuplicateIdsSecondRevokeAndPurposesOnRevoked()
    {
        var doc = DidDocuments.BuildDidDocument(SecpHex(1), Did);
        Assert.Throws<InvalidOperationException>(() =>
            VmOps.AddVerificationMethod(doc, new VerificationMethodEntry { Id = "#key-1", PublicKeyHex = SecpHex(2) }));
        VmOps.RevokeVerificationMethod(doc, "#key-1", "compromised");
        var ex = Assert.Throws<AlreadyRevokedException>(() => VmOps.RevokeVerificationMethod(doc, "#key-1", "again"));
        Assert.Contains("already revoked", ex.Message);
        Assert.Throws<AlreadyRevokedException>(() =>
            VmOps.RotateVerificationMethod(doc, "#key-1", new VerificationMethodEntry { PublicKeyHex = SecpHex(2) }));
        Assert.Throws<InvalidOperationException>(() =>
            VmOps.AddVerificationMethodPurposes(doc, "#key-1", ["authentication"]));
    }

    // Go #184: a soft-revoked key can be raised to keyCompromise once; the first revoked time stays.
    [Fact]
    public void SoftRevokeThenKeyCompromise()
    {
        var doc = DidDocuments.BuildDidDocument(SecpHex(1), Did);
        doc.Context.Remove(DidDocuments.CidContext);
        VmOps.RevokeVerificationMethod(doc, "#key-1", "superseded", new DateTimeOffset(2026, 11, 4, 10, 0, 0, TimeSpan.Zero));
        doc.Context.Remove(DidDocuments.CidContext);
        VmOps.RevokeVerificationMethod(doc, "#key-1", "keyCompromise", new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var vm = doc.VerificationMethod[0];
        Assert.Equal("keyCompromise", vm.RevocationReason);
        Assert.Equal("2026-11-04T10:00:00Z", vm.Revoked);
        Assert.Contains(DidDocuments.CidContext, doc.Context);

        var ex = Assert.Throws<AlreadyRevokedException>(() => VmOps.RevokeVerificationMethod(doc, "#key-1", "keyCompromise"));
        Assert.EndsWith("at 2026-11-04T10:00:00Z (reason: keyCompromise)", ex.Message);
    }

    // Hashes from Go's RotateVerificationMethod / RevokeVerificationMethod + DIDDocument.Hash on the same document.
    [Fact]
    public void RotateAndRevokeHashLikeGo()
    {
        var utc = new DateTimeOffset(2026, 11, 4, 10, 0, 0, TimeSpan.Zero);
        var off = new DateTimeOffset(2026, 11, 4, 17, 0, 0, 500, TimeSpan.FromHours(7));
        var newVm = () => new VerificationMethodEntry { PublicKeyHex = DocumentTests.Row2PublicKeyHex };

        var doc = Load();
        VmOps.RotateVerificationMethod(doc, "#key-1", newVm(), "", utc);
        Assert.Equal("0xe921f2bbd4ddc741a35764cf9b51423a33e3ac7e33943ea2bf6e7dd2958a9025", DidV2Document.HashDidDocument(doc));

        doc = Load();
        VmOps.RotateVerificationMethod(doc, "#key-1", newVm(), "", off);
        Assert.Equal("2026-11-04T17:00:00.5+07:00", doc.VerificationMethod[0].Revoked);
        Assert.Equal("0x14c6b52cf60af405d9e6fd5d91df6590c77f61d1ff4a1a881a274695db416185", DidV2Document.HashDidDocument(doc));

        doc = Load();
        VmOps.RevokeVerificationMethod(doc, "#key-1", "superseded", utc);
        Assert.Equal("0x2867f36ae368dcf3950f925f6b12d4c3ca80bcae220f57a034cba6fa08e58550", DidV2Document.HashDidDocument(doc));
        VmOps.RevokeVerificationMethod(doc, "#key-1", "keyCompromise", off);
        Assert.Equal("0x1539c896c37a8784b5091e7926c87482c4fe6341b8d2a6e4dc734aa35ba3b3b5", DidV2Document.HashDidDocument(doc));
    }

    [Fact]
    public void ZeroRevokedAtMeansNow()
    {
        var doc = DidDocuments.BuildDidDocument(SecpHex(1), Did);
        var before = DateTimeOffset.UtcNow.AddSeconds(-1);
        VmOps.RevokeVerificationMethod(doc, "#key-1", "superseded", default(DateTimeOffset));
        Assert.True(Rfc3339.Parse(doc.VerificationMethod[0].Revoked!) >= before);
    }

    private static DidDocument Load() => DidV2Document.ParseDidDocumentJson(DocumentTests.CreateSubDidJson);

    [Fact]
    public void AddRefusalsLeaveTheDocumentUntouched()
    {
        var doc = DidDocuments.BuildDidDocument(SecpHex(1), Did);
        var before = DidV2Document.ToJson(doc);
        var uncompressed = Hex.ToHex(EthCrypto.DecompressSecp256k1(Hex.Decode(SecpHex(1))), prefix: false).ToUpperInvariant();
        foreach (var (vm, purposes) in new (VerificationMethodEntry, string[])[]
        {
            (new() { }, []),
            (new() { PublicKeyHex = SecpHex(2), PublicKeyMultibase = "z1" }, []),
            (new() { PublicKeyHex = SecpHex(2), PublicKeyJwk = new Jwk() }, []),
            (new() { PublicKeyHex = SecpHex(2), Type = "Multikey" }, []),
            (new() { PublicKeyHex = SecpHex(2) }, ["authentication", "keyAgreement"]),
            (new() { Id = $"{Did}#key-1", PublicKeyHex = SecpHex(2) }, []),
            (new() { PublicKeyHex = uncompressed }, [])
        })
        {
            Assert.Throws<InvalidOperationException>(() => VmOps.AddVerificationMethod(doc, vm, purposes));
            if (purposes.Length == 0) Assert.Throws<InvalidOperationException>(() => VmOps.RotateVerificationMethod(doc, "#key-1", vm));
        }
        Assert.Throws<InvalidOperationException>(() => VmOps.RotateVerificationMethod(doc, "", new() { PublicKeyHex = SecpHex(2) }));
        Assert.Throws<InvalidOperationException>(() => VmOps.RotateVerificationMethod(doc, "#key-9", new() { PublicKeyHex = SecpHex(2) }));
        Assert.Throws<InvalidOperationException>(() => VmOps.RevokeVerificationMethod(doc, "", "superseded"));
        Assert.Throws<InvalidOperationException>(() => VmOps.RevokeVerificationMethod(doc, "#key-1", ""));
        Assert.Throws<InvalidOperationException>(() => VmOps.RevokeVerificationMethod(doc, "#key-9", "superseded"));
        foreach (var change in new Action<DidDocument, string, IReadOnlyList<string>>[]
            { VmOps.AddVerificationMethodPurposes, VmOps.RemoveVerificationMethodPurposes })
        {
            Assert.Throws<InvalidOperationException>(() => change(doc, "#key-9", ["authentication"]));
            Assert.Throws<InvalidOperationException>(() => change(doc, "#key-1", []));
            Assert.Throws<InvalidOperationException>(() => change(doc, "#key-1", ["keyAgreement"]));
        }
        Assert.Throws<InvalidOperationException>(() => VmOps.AddVerificationMethod(new DidDocument(), new() { PublicKeyHex = SecpHex(2) }));
        Assert.Equal(before, DidV2Document.ToJson(doc));
        Assert.Null(VmOps.FindVerificationMethod(doc, "#key-9"));
        Assert.Same(VmOps.FindVerificationMethod(doc, "#key-1"), VmOps.FindVerificationMethod(doc, $"{Did}#key-1"));
    }

    [Fact]
    public void FragmentsExpandAndContextIsAddedOnce()
    {
        var doc = DidDocuments.BuildDidDocument(SecpHex(1), Did);
        var id = VmOps.AddVerificationMethod(doc, new() { Id = "#sign", PublicKeyMultibase = "zA" });
        Assert.Equal($"{Did}#sign", id);
        Assert.Equal((Did, "Multikey"), (doc.VerificationMethod[1].Controller, doc.VerificationMethod[1].Type));
        Assert.DoesNotContain(id, doc.Authentication!.Concat(doc.AssertionMethod!));
        Assert.Throws<InvalidOperationException>(() => VmOps.AddVerificationMethod(doc, new() { PublicKeyMultibase = "zA" }));
        VmOps.AddVerificationMethod(doc, new() { PublicKeyMultibase = "za", Type = "Multikey" });
        Assert.Equal(1, doc.Context.Count(c => c == DidDocuments.CidContext));

        VmOps.AddVerificationMethodPurposes(doc, "#sign", ["authentication"]);
        Assert.Equal([$"{Did}#key-1", id], doc.Authentication);
        VmOps.RemoveVerificationMethodPurposes(doc, "#sign", ["authentication", "assertionMethod"]);
        Assert.Equal([$"{Did}#key-1"], doc.Authentication);

        // A document parsed without any list can still be edited.
        var bare = DidV2Document.ParseDidDocumentJson($$"""{"id":"{{Did}}"}""");
        Assert.Equal($"{Did}#key-1", VmOps.AddVerificationMethod(bare, new() { PublicKeyMultibase = "z1" }));
        Assert.Equal([DidDocuments.CidContext], bare.Context);
        Assert.Null(bare.Authentication);
    }

    [Fact]
    public void DedupesPurposeRefsAndAddsCidContextForMultikey()
    {
        var doc = DidDocuments.BuildDidDocument(SecpHex(1), Did);
        VmOps.AddVerificationMethodPurposes(doc, "#key-1", ["authentication", "assertionMethod"]);
        Assert.Single(doc.Authentication!);

        var p256 = P256Uncompressed(2);
        var id = VmOps.AddVerificationMethod(doc, new VerificationMethodEntry
        {
            PublicKeyMultibase = Multikey.EncodeP256(P256Public(p256))
        }, ["assertionMethod"]);
        Assert.Equal($"{Did}#key-2", id);
        Assert.Contains("https://www.w3.org/ns/cid/v1", doc.Context);
        VmOps.RemoveVerificationMethodPurposes(doc, "#key-2", ["assertionMethod"]);
        Assert.DoesNotContain(id, doc.AssertionMethod ?? []);
    }

    private static string SecpHex(byte seed)
    {
        var priv = Enumerable.Repeat(seed, 32).ToArray();
        var curve = SecNamedCurves.GetByName("secp256k1");
        var domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H);
        var q = domain.G.Multiply(new BigInteger(1, priv)).Normalize();
        return "0x" + Convert.ToHexString(q.GetEncoded(true)).ToLowerInvariant();
    }

    private static byte[] P256Uncompressed(byte seed)
    {
        var priv = Enumerable.Repeat(seed, 32).ToArray();
        priv[0] = 0;
        var curve = SecNamedCurves.GetByName("secp256r1") ?? SecNamedCurves.GetByName("prime256v1");
        var domain = new ECDomainParameters(curve!.Curve, curve.G, curve.N, curve.H);
        var q = domain.G.Multiply(new BigInteger(1, priv)).Normalize();
        return q.GetEncoded(false);
    }

    private static ECPublicKeyParameters P256Public(byte[] uncompressed)
    {
        var curve = SecNamedCurves.GetByName("secp256r1") ?? SecNamedCurves.GetByName("prime256v1");
        var domain = new ECDomainParameters(curve!.Curve, curve.G, curve.N, curve.H);
        var point = curve.Curve.DecodePoint(uncompressed);
        return new ECPublicKeyParameters("EC", point, domain);
    }
}
