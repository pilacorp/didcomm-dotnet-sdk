using System.Text.Json;
using System.Text.Json.Nodes;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs.GoProofFixtures;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>Documents signed by Go must verify here, with identical digests, and fail once altered.</summary>
public class GoProofInteropTests
{
    public static TheoryData<string> Names()
    {
        var data = new TheoryData<string>();
        foreach (var p in Root.GetProperty("signed").EnumerateObject()) data.Add(p.Name);
        return data;
    }

    [Theory]
    [MemberData(nameof(Names))]
    public void GoSignedDocument_Verifies(string name) => Assert.True(Map(name).VerifyProof(Resolver()));

    [Theory]
    [MemberData(nameof(Names))]
    public void Digests_MatchGo(string name)
    {
        var fixture = Signed(name);
        var map = Map(name);
        Assert.Equal(fixture.GetProperty("legacy").GetString(), Hex(map.LegacyHexCanonicalize()));
        Assert.Equal(fixture.GetProperty("full").GetString(), Hex(map.CanonicalizeFull()));
        Assert.Equal(fixture.GetProperty("digest").GetString(), Hex(map.DocumentDigest()));
        Assert.Equal(fixture.GetProperty("hash").GetString(), Hex(map.CredentialDigest()));
    }

    // DI-019, 020: the W3C ecdsa-rdfc-2019 P-256 worked example, byte exact.
    [Fact]
    public void W3cEcdsaRdfcVector()
    {
        const string key = "zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP";
        const string did = "did:key:" + key;
        const string value = "zaHXrr7AQdydBk3ahpCDpWbxfLokDqmCToYm2dyWvpcFVyWooC2he63w1f7UNQoAMKdhaRtcnaE2KTo5o5vTCcfw";
        var map = Parse($$"""
        {"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],
         "id":"urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33","type":["VerifiableCredential","AlumniCredential"],
         "name":"Alumni Credential","description":"A minimum viable example of an Alumni Credential.",
         "issuer":"https://vc.example/issuers/5678","validFrom":"2023-01-01T00:00:00Z",
         "credentialSubject":{"id":"did:example:abcdefgh","alumniOf":"The School of Examples"},
         "proof":{"type":"DataIntegrityProof","cryptosuite":"ecdsa-rdfc-2019","created":"2023-02-24T23:36:38Z",
          "verificationMethod":"{{did}}#{{key}}","proofPurpose":"assertionMethod","proofValue":"{{value}}"} }
        """);
        Assert.Equal("517744132ae165a5349155bef0bb0cf2258fff99dfe1dbd914b938d775a36017", Hex(map.DocumentDigest()));
        Assert.Equal("3a8a522f689025727fb9d1f0fa99a618da023e8494ac74f51015d009d35abc2e517744132ae165a5349155bef0bb0cf2258fff99dfe1dbd914b938d775a36017",
            Hex(map.ProofHashData(map.DocumentDigest(), map.Proofs()[0])));
        var resolver = new MemoryDidDocumentResolver(new DidDocument
        {
            Id = did,
            VerificationMethod = [new() { Id = did + "#" + key, Type = "Multikey", PublicKeyMultibase = key }],
            AssertionMethod = [did + "#" + key],
        });
        Assert.True(map.VerifyProof(resolver));
        var proof = (JsonElement)map["proof"];
        var tampered = JsonNode.Parse(proof.GetRawText())!;
        tampered["proofValue"] = value[..^1] + "x";
        map["proof"] = JsonSerializer.SerializeToElement(tampered);
        Assert.False(map.VerifyProof(resolver));
    }

    // The subject claim every suite covers, plus (for the derived proofs) one the holder kept.
    [Theory]
    [MemberData(nameof(Names))]
    public void TamperedBody_IsRejected(string name)
    {
        var node = JsonNode.Parse(Signed(name).GetProperty("doc").GetRawText())!.AsObject();
        var credential = node["verifiableCredential"]?[0]?.AsObject() ?? node;
        credential["credentialSubject"]!.AsObject()["id"] = "did:example:mallory";
        var map = Parse(node.ToJsonString());
        bool ok;
        try { ok = map.VerifyProof(Resolver()); }
        catch (InvalidOperationException) { ok = false; }
        Assert.False(ok);
    }

    [Theory]
    [InlineData("rdfc", "challenge", "other")]
    [InlineData("rdfc", "domain", "other")]
    [InlineData("rdfc", "created", "2020-01-01T00:00:00Z")]
    [InlineData("rdfc", "proofPurpose", "authentication")]
    [InlineData("rdfcExtra", "expires", "2035-01-02T03:04:05Z")]
    [InlineData("rdfcExtra", "nonce", null)]
    [InlineData("rdfcExtra", "id", "urn:uuid:other")]
    [InlineData("rdfcExtra", "previousProof", "urn:uuid:other")]
    [InlineData("rdfcExtra", "extraProp", "changed")]
    [InlineData("rdfcExtra", "extraNum", null)]
    [InlineData("rdfcExtra", "undefinedTerm", "x")]
    [InlineData("secp", "created", "2020-01-01T00:00:00Z")]
    [InlineData("secp", "proofValue", "zabc")]
    [InlineData("sdBase", "challenge", "added")]
    [InlineData("sdDerived", "created", "2020-01-01T00:00:00Z")]
    [InlineData("sdBase", "verificationMethod", "did:example:issuer#secp")]
    [InlineData("sdSecpBase", "verificationMethod", "did:example:issuer#p256")]
    public void ChangedProofOption_IsRejected(string name, string member, string? value)
    {
        var node = JsonNode.Parse(Signed(name).GetProperty("doc").GetRawText())!.AsObject();
        var proof = node["proof"]!.AsObject();
        if (value == null) proof.Remove(member);
        else proof[member] = value;
        var map = Parse(node.ToJsonString());
        bool ok;
        try { ok = map.VerifyProof(Resolver()); }
        catch (InvalidOperationException) { ok = false; }
        Assert.False(ok);
    }

    [Fact]
    public void LegacyCanonicalization_MatchesGo()
    {
        foreach (var c in Root.GetProperty("legacy").EnumerateObject())
        {
            var doc = c.Value.GetProperty("doc").Deserialize<Dictionary<string, object?>>()!;
            if (c.Value.TryGetProperty("err", out _))
            {
                Assert.ThrowsAny<InvalidOperationException>(() => Canonicalizer.CanonicalizeDocument(doc));
                continue;
            }
            var got = System.Text.Encoding.UTF8.GetString(Canonicalizer.CanonicalizeDocument(doc));
            Assert.True(c.Value.GetProperty("out").GetString() == got, $"{c.Name}:\n{got}");
        }
    }

    [Fact]
    public void Secp256k1SuiteContext_MatchesGo()
    {
        foreach (var c in Root.GetProperty("secpContext").EnumerateObject())
        {
            var map = Parse(c.Value.GetProperty("doc").GetRawText());
            var before = JsonSerializer.Serialize(map);
            var error = Record.Exception(() => map.AddEcdsaSecp256k1Proof(SecpHex, Issuer + "#secp", "assertionMethod"));
            if (c.Value.TryGetProperty("err", out _))
            {
                Assert.True(error is InvalidOperationException, $"{c.Name}: {error}");
                Assert.Equal(before, JsonSerializer.Serialize(map));
            }
            else
            {
                Assert.True(error == null, $"{c.Name}: {error}");
                var want = c.Value.GetProperty("context").EnumerateArray().Select(e => e.GetString());
                Assert.Equal(want, JsonSerializer.SerializeToElement(map["@context"]).EnumerateArray().Select(e => e.GetString()));
            }
        }
    }

    [Fact]
    public void VerifyJsonSignature_MatchesGo()
    {
        var c = Root.GetProperty("jsonSig");
        var pub = Convert.FromHexString(c.GetProperty("pub").GetString()!);
        var message = Utf8(c.GetProperty("message").GetString()!);
        var signature = Convert.FromHexString(c.GetProperty("signature").GetString()!);
        Assert.True(Secp256k1.VerifyJsonSignature(pub, message, signature));
        Assert.True(Secp256k1.VerifyJsonSignature(pub, message, signature[..64]));
        Assert.False(Secp256k1.VerifyJsonSignature(pub, Utf8("{"), signature));
        var wrongRecovery = (byte[])signature.Clone();
        wrongRecovery[64] ^= 1;
        Assert.False(Secp256k1.VerifyJsonSignature(pub, message, wrongRecovery));
        wrongRecovery[64] = (byte)(signature[64] + 27);
        Assert.False(Secp256k1.VerifyJsonSignature(pub, message, wrongRecovery));

        var highS = Convert.FromHexString(Root.GetProperty("highS64").GetProperty("signature").GetString()!);
        Assert.False(Secp256k1.VerifySignature(pub, Utf8(c.GetProperty("canonical").GetString()!), highS));

        // go-ethereum signs RFC 6979 low-S, so SignMessage is byte-identical.
        Assert.Equal(c.GetProperty("signature").GetString(),
            Secp256k1.SignMessage(Convert.FromHexString(SecpHex), Utf8(c.GetProperty("canonical").GetString()!)));
        Assert.Throws<ArgumentException>(() => Secp256k1.KeyToBytes(SecpHex));
        Assert.Equal(32, Secp256k1.KeyToBytes("0x" + SecpHex).Length);
        Assert.Throws<ArgumentException>(() => Secp256k1.ParsePrivateKey(new byte[31]));
    }
}
