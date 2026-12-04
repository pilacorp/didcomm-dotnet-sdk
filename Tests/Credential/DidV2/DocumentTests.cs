using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.SubDid;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;

public class DocumentTests
{
    public const string RootR1 = "did:nda:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";
    public const string RootR2 = "did:nda:0x681248d5c48008ce14e5aebab76ce15476ad2509";
    public const string SubIdS1 = "0b8e6f3c-5a1d-4c27-9f40-3e2a7d91c6b5";
    public const string Row1PublicKeyHex = "0x03354b9ae48c3cecaf6636ba88e321847edbf450a2777a012240d6d51705de73d7";
    public const string Row1SubDid = "did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071";
    public const string Row2PublicKeyHex = "0x03eea1acf8f417b7825a00be2bf446ef87da146f58e664f36f85f91e74d4f79dc1";
    public const string Row2SubDid = "did:nda:0x97c19e066bdaa1bc4788e3c2e6c35c7e7bfc73af";
    public const string RootConsentR1 =
        "0x45b815352a92764deec8dd6bd5f8842332f3e5548f75f803602ec99086537fb63bfa08f1ed32a03d3d33e7f455d4d78cb00877f4c8689c28f41b69dca8a5fa511c";
    public const string CreateSubDidJson =
        """{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/v1"],"id":"did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071","controller":"did:nda:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a","verificationMethod":[{"id":"did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071#key-1","type":"EcdsaSecp256k1VerificationKey2019","controller":"did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071","publicKeyHex":"0x03354b9ae48c3cecaf6636ba88e321847edbf450a2777a012240d6d51705de73d7"}],"authentication":["did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071#key-1"],"assertionMethod":["did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071#key-1"],"didDocumentMetadata":{"rootConsent":"0x45b815352a92764deec8dd6bd5f8842332f3e5548f75f803602ec99086537fb63bfa08f1ed32a03d3d33e7f455d4d78cb00877f4c8689c28f41b69dca8a5fa511c","subId":"0b8e6f3c-5a1d-4c27-9f40-3e2a7d91c6b5","type":"people"}}""";
    public const string CreateSubDidDocHash = "0xd40e8cdf47ef809607d4be35edfc75aa9cbc3bda443ab93c706956ecdba3d8a8";
    public const string RegisterSubDidJson =
        """{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/v1"],"id":"did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071","controller":"did:nda:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a","verificationMethod":[{"id":"did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071#key-1","type":"EcdsaSecp256k1VerificationKey2019","controller":"did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071","publicKeyHex":"0x03354b9ae48c3cecaf6636ba88e321847edbf450a2777a012240d6d51705de73d7"}],"authentication":["did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071#key-1"],"assertionMethod":["did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071#key-1"],"didDocumentMetadata":{"rootConsent":"0x45b815352a92764deec8dd6bd5f8842332f3e5548f75f803602ec99086537fb63bfa08f1ed32a03d3d33e7f455d4d78cb00877f4c8689c28f41b69dca8a5fa511c","type":"people"}}""";
    public const string RegisterSubDidDocHash = "0x0d19356dd2d8688182a95aa166b7eb0b1f5516821f06b147d50c70e3bd743eec";

    [Fact]
    public void SubDidFor_KdfRows()
    {
        Assert.Equal(Row1SubDid, SubDidDocument.SubDidFor(RootR1, Row1PublicKeyHex));
        Assert.Equal(Row2SubDid, SubDidDocument.SubDidFor(RootR1, Row2PublicKeyHex));
    }

    [Fact]
    public void ParseSubId_Refuses()
    {
        foreach (var bad in new[] { "NV-0012", "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-a", "NV 00123", "NV.00123", "" })
        {
            Assert.Throws<InvalidOperationException>(() => SubDidDocument.ParseSubId(bad));
        }
    }

    [Fact]
    public void ValidateSubDid()
    {
        var ok = DidV2Document.GenerateDidDocument(Row1PublicKeyHex, Row1SubDid, "", RootR1, DidTypes.People, new Dictionary<string, object> { ["subId"] = SubIdS1 })!;
        SubDidDocument.ValidateSubDid(ok, RootR1);
        var second = DidV2Document.GenerateDidDocument(Row1PublicKeyHex, Row1SubDid, "", RootR1, DidTypes.People, null,
            DidV2Document.NewSpec(DidV2Document.NewSecp256k1Vm(Row1SubDid, "#key-2", Row2PublicKeyHex)))!;
        SubDidDocument.ValidateSubDid(second, RootR1);
        var wrong = DidV2Document.GenerateDidDocument(Row1PublicKeyHex, Row1SubDid, "", RootR1, DidTypes.People, null)!;
        wrong.Controller = RootR2;
        Assert.Throws<InvalidOperationException>(() => SubDidDocument.ValidateSubDid(wrong, RootR1));
    }

    [Fact]
    public void DocHashVectors()
    {
        Assert.Equal(CreateSubDidDocHash, SubDidDocument.DocHash(DidV2Document.ParseDidDocumentJson(CreateSubDidJson)));
        Assert.Equal(RegisterSubDidDocHash, SubDidDocument.DocHash(DidV2Document.ParseDidDocumentJson(RegisterSubDidJson)));
    }

    [Theory]
    [InlineData("abcdefgh\n")]
    [InlineData("did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071\n")]
    public void PatternsDoNotMatchBeforeATrailingNewline(string s)
    {
        Assert.Throws<InvalidOperationException>(() => SubDidDocument.ParseSubId(s));
        Assert.Throws<InvalidOperationException>(() => SubDidDocument.CheckDid(s));
    }

    // Hashes from Go: json.Unmarshal into did.DIDDocument, then DIDDocument.Hash.
    [Theory]
    [InlineData("""{"type":"people","n":1.50,"i":12345678901234567890,"b":true,"z":null,"o":{"y":[1,2.0,"t"],"d":"2020-01-01T00:00:00Z"}}""",
        "0xb5639af8d3bd1d2a0291e94f5eabc4dcc7276a62caf1b01066637768950ebea9")]
    [InlineData("""{"type":"people","s":"\ud800x","o":{"k":"\udc00😀"}}""",
        "0x8bfd81b04486bec8225ff17399e08b24866886acfb6a9607dc852bc2a5cb648c")]
    public void MetadataKeepsItsJsonTypes(string metadata, string goHash)
    {
        var doc = DidV2Document.ParseDidDocumentJson(WithMetadata(metadata));
        Assert.Equal(goHash, DidV2Document.HashDidDocument(doc));
        Assert.Equal(goHash, DidV2Document.HashDidDocument(DidV2Document.ParseDidDocumentJson(DidV2Document.ToJson(doc))));
    }

    [Fact]
    public void DeepMetadataHashesLikeGo()
    {
        var nest = string.Concat(Enumerable.Repeat("{\"a\":", 250)) + "1" + new string('}', 250);
        Assert.Equal("0x49a2fd7c9226a79a07ed5470cf25e4a7b2f4f0206620178583d3cebc7a605c0f",
            DidV2Document.HashDidDocument(DidV2Document.ParseDidDocumentJson(WithMetadata($$"""{"type":"people","deep":{{nest}}}"""))));
        // Go's encoding/json refuses nesting past 10000: the document, the metadata and 9998 arrays still fit.
        Assert.Equal("0x95f8aac622f68fd43157353437c96f6b11cbb92a2a80f2cb82f3ec05b5d1985e",
            DidV2Document.HashDidDocument(DidV2Document.ParseDidDocumentJson(WithMetadata(Arrays(9998)))));
        Assert.ThrowsAny<System.Text.Json.JsonException>(() => DidV2Document.ParseDidDocumentJson(WithMetadata(Arrays(9999))));
    }

    // Hashes from Go for a #key-1 carrying "revoked": value; null = Go's json.Unmarshal or Hash fails.
    [Theory]
    [InlineData("2025-06-01T12:00:00Z", "0xb0fdc93971bf6567b92a3ca4a6ae17322f71e3bebcd85bb5fe482fb233fbc48f")]
    [InlineData("2025-06-01T12:00:00,5Z", "0x880cb1e58fae46f6d18edf7c5f5d343d890bb34bc6e3d7d68130d2b8889a231d")]
    [InlineData("2025-06-01T12:00:00.500+00:00", "0x880cb1e58fae46f6d18edf7c5f5d343d890bb34bc6e3d7d68130d2b8889a231d")]
    [InlineData("2025-06-01T12:00:00.1234567891Z", "0x5a33a4f0b3adfab5c2c6a7c29caf360c0c04fe0880ac389457ab21c6549e5fde")]
    [InlineData("2025-06-01T19:00:00-00:00", "0x0c83e4abccf5f6b0e75541eff3b69689d13738c4d98035f761253280c988d911")]
    [InlineData("2025-06-01T12:00:00+07:00", "0x22771a8e89e084b24e4aec4923fd5dbfe51f0a3af8c96172ee954896c2aa7622")]
    [InlineData("2025-06-01T12:00:00+23:59", "0x01cbfdbd101944e9a77e38f4e202dc800112abe6acdb8d069927cf559a77596d")]
    [InlineData("2025-06-01T1:00:00Z", "0x80b2fc09909afa027289f235507f6e357cd8cdb5b3e18cf218d1d396c3b96c89")]
    [InlineData("2025-06-01T12:00:00+24:00", null)]
    [InlineData("", null)]
    [InlineData("nope", null)]
    [InlineData("2025-06-01T24:00:00Z", null)]
    [InlineData("2025-06-01t12:00:00z", null)]
    [InlineData("2025-06-01T12:00Z", null)]
    [InlineData("2025-06-01T12:00:00.Z", null)]
    public void RevokedIsReadAsGoTime(string revoked, string? goHash)
    {
        var json = CreateSubDidJson.Replace($"\"publicKeyHex\":\"{Row1PublicKeyHex}\"",
            $"\"publicKeyHex\":\"{Row1PublicKeyHex}\",\"revoked\":\"{revoked}\",\"revocationReason\":\"superseded\"");
        if (goHash == null)
        {
            Assert.Throws<FormatException>(() => DidV2Document.ParseDidDocumentJson(json));
            return;
        }
        Assert.Equal(goHash, DidV2Document.HashDidDocument(DidV2Document.ParseDidDocumentJson(json)));
    }

    private static string WithMetadata(string metadata) =>
        CreateSubDidJson[..CreateSubDidJson.IndexOf("\"didDocumentMetadata\":", StringComparison.Ordinal)]
        + "\"didDocumentMetadata\":" + metadata + "}";

    private static string Arrays(int depth) => "{\"deep\":" + new string('[', depth) + new string(']', depth) + "}";
}
