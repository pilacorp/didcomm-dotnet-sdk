using Xunit;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

public class IssueTests
{
    [Fact] // DC-006, DC-008, DC-009, DC-010, DC-011
    public async Task OutputFormAndPlainClaims()
    {
        var c = await Issue(new IssueRequest
        {
            Issuer = Iss,
            Vct = Vct,
            IssuedAt = DateTimeOffset.FromUnixTimeMilliseconds(1700000000999),
            NotBefore = DateTimeOffset.FromUnixTimeMilliseconds(1700000001500),
            Expiry = DateTimeOffset.FromUnixTimeSeconds(1800000000),
            HolderKey = HolderPublic,
            Status = new StatusRef("https://status.example/lists/1", 7),
            Claims = new Dictionary<string, object?> { ["aka_vcts"] = new[] { "urn:other" }, ["vct#integrity"] = "sha256-AAAA", ["sub"] = "u" },
            Disclose = Paths(P("iat"), P("sub")),
            MinDigests = 4,
        });
        var compact = c.Serialize();
        Assert.EndsWith("~", compact);
        var header = Jws.UnverifiedHeader(compact.Split('~')[0]);
        Assert.Equal("""{"alg":"ES256","kid":"k1","typ":"dc+sd-jwt"}""", ToJson(header));

        var payload = Payload(c);
        Assert.Equal(["_sd", "_sd_alg", "aka_vcts", "cnf", "exp", "iss", "nbf", "status", "vct", "vct#integrity"],
            payload.Keys.Order(StringComparer.Ordinal));
        Assert.Equal(4, ((List<object?>)payload["_sd"]!).Count);
        Assert.Equal("""["urn:other"]""", ToJson(payload["aka_vcts"])); // no decoys in a plain claim
        Assert.Equal(ToJson(new Dictionary<string, object?> { ["jwk"] = Jwk.FromPublicKey(HolderPublic) }), ToJson(payload["cnf"]));
        Assert.Equal("""{"status_list":{"idx":7,"uri":"https://status.example/lists/1"}}""", ToJson(payload["status"]));
        Assert.Equal("1700000001", ToJson(payload["nbf"]));
        var iat = Disclosures(c).Single(d => d.Name == "iat");
        Assert.Equal("1700000000", ToJson(iat.Value));
        Assert.Equal(2, Disclosures(c).Count);
    }

    [Fact] // DC-007, DC-020, DC-024
    public async Task OptionalForms()
    {
        var noKid = await DcCredential.IssueAsync(Request(), new IssuerSigningKey(Signing.Signer, IssuerPublic));
        Assert.Equal("""{"alg":"ES256","typ":"dc+sd-jwt"}""", ToJson(Jws.UnverifiedHeader(noKid.Serialize().Split('~')[0])));
        await Issue(Request(new Dictionary<string, object?> { ["vct#integrity"] = "" }));
        var cnf = new Dictionary<string, object?> { ["kid"] = "holder-1" };
        var c = await Issue(Request(new Dictionary<string, object?> { ["cnf"] = cnf, ["iat"] = 1.5 }));
        Assert.Equal("""{"kid":"holder-1"}""", ToJson(Payload(c)["cnf"]));
        Assert.Equal("1.5", ToJson(Payload(c)["iat"]));
    }

    public static TheoryData<string, IssueRequest> Refused()
    {
        static IssueRequest Claims(string json) => Request(Obj(json));
        var time = DateTimeOffset.FromUnixTimeSeconds(1);
        object deep = new List<object?>();
        for (var i = 0; i < 70; i++) deep = new List<object?> { deep };
        return new TheoryData<string, IssueRequest>
        {
            { "DC-013 no vct", new IssueRequest { Issuer = Iss } },
            { "DC-013 vct surrogate", new IssueRequest { Vct = "a\ud800" } },
            { "DC-013 iss surrogate", new IssueRequest { Vct = Vct, Issuer = "\udc00" } },
            { "DC-014 iss", new IssueRequest { Vct = Vct, Issuer = "https://é.example" } },
            { "DC-015 iss", Claims("""{"iss":"x"}""") },
            { "DC-015 vct", new IssueRequest { Vct = Vct, Claims = Obj("""{"vct":"x"}""") } },
            { "DC-016 iat", Claims("""{"iat":1}""") with { IssuedAt = time } },
            { "DC-016 nbf", Claims("""{"nbf":1}""") with { NotBefore = time } },
            { "DC-016 exp", Claims("""{"exp":1}""") with { Expiry = time } },
            { "DC-016 cnf", Claims("""{"cnf":{"kid":"a"}}""") with { HolderKey = HolderPublic } },
            { "DC-016 status", Claims("""{"status":{"x":1}}""") with { Status = new StatusRef("https://a.example", 0) } },
            { "DC-017 date string", Claims("""{"exp":"2030-01-01"}""") },
            { "DC-017 nbf null", Claims("""{"nbf":null}""") },
            { "DC-018 empty", Claims("""{"aka_vcts":[]}""") },
            { "DC-018 not array", Claims("""{"aka_vcts":"a"}""") },
            { "DC-018 not string", Claims("""{"aka_vcts":[1]}""") },
            { "DC-018 empty string", Claims("""{"aka_vcts":[""]}""") },
            { "DC-018 holds vct", Claims($$"""{"aka_vcts":["{{Vct}}"]}""") },
            { "DC-019 number", Claims("""{"vct#integrity":1}""") },
            { "DC-019 null", Claims("""{"vct#integrity":null}""") },
            { "DC-019 array", Claims("""{"vct#integrity":[]}""") },
            { "DC-019 md5", Claims("""{"vct#integrity":"md5-AAAA"}""") },
            { "DC-019 junk", Claims("""{"vct#integrity":"sha256-AAAA junk"}""") },
            { "DC-021 not object", Claims("""{"status":1}""") },
            { "DC-021 idx too large", Claims("""{"status":{"status_list":{"idx":1e30,"uri":"https://a.example"}}}""") },
            { "DC-022 aud number", Claims("""{"aud":1}""") },
            { "DC-022 aud mixed", Claims("""{"aud":["a",1]}""") },
            { "DC-023 not object", Claims("""{"cnf":"k"}""") },
            { "DC-023 bad jwk", Claims("""{"cnf":{"jwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}}}""") },
            { "DC-023 two members", Claims("""{"cnf":{"jwk":{},"jku":"https://a.example"}}""") },
            { "DC-025 negative", Request() with { Status = new StatusRef("https://a.example", -1) } },
            { "DC-025 uri", Request() with { Status = new StatusRef("not a uri", 0) } },
            { "DC-025 no host", Request() with { Status = new StatusRef("https:x", 0) } },
            { "DC-026 aka_vcts", Request(Obj("""{"aka_vcts":["urn:o"]}"""), Paths(P("aka_vcts", 0))) },
            { "DC-026 iss", Request(disclose: Paths(P("iss"))) },
            { "DC-026 vct", Request(disclose: Paths(P("vct"))) },
            { "DC-026 cnf", Request(disclose: Paths(P("cnf", "jwk"))) with { HolderKey = HolderPublic } },
            { "DC-027 absent", Request(disclose: Paths(P("nothing"))) },
            { "DC-028 decoys only", Request() with { MinDigests = 1 } },
            { "DC-029 cnf alone", new IssueRequest { Vct = Vct, HolderKey = HolderPublic } },
            { "DC-030 _sd in cnf", Claims("""{"cnf":{"_sd":[]}}""") },
            { "DC-031 too deep", Request(new Dictionary<string, object?> { ["a"] = deep }) },
        };
    }

    [Theory] // DC-012..031: refused with InvalidArgument before the signer is called
    [MemberData(nameof(Refused))]
    public async Task RefusesRequest(string name, IssueRequest request)
    {
        var calls = 0;
        var key = new IssuerSigningKey(JwsSigner.Digest(Jws.ES256, (_, _) => { calls++; return Task.FromResult(new byte[64]); }), IssuerPublic);
        var e = await Assert.ThrowsAsync<JoseException>(() => DcCredential.IssueAsync(request, key));
        Assert.True(e.Code == JoseError.InvalidArgument, name + ": " + e.Message);
        Assert.Equal(e.Code, Assert.Throws<JoseException>(() => DcCredential.Validate(request)).Code);
        Assert.Equal(0, calls);
    }

    [Fact] // DC-013: Go was given the bytes ED A0 80, its form of a lone surrogate, and decided the same
    public void LoneSurrogate()
    {
        var lone = new string((char)0xd800, 1); // not a literal: attribute and source encodings would replace it
        foreach (var request in new[]
        {
            new IssueRequest { Issuer = Iss, Vct = "urn:" + lone },
            new IssueRequest { Issuer = "i" + lone, Vct = Vct },
            new IssueRequest { Issuer = "urn:" + lone, Vct = Vct },
        })
            Assert.Equal(JoseError.InvalidArgument, Assert.Throws<JoseException>(() => DcCredential.Validate(request)).Code);
        DcCredential.Validate(new IssueRequest { Issuer = "i\U0001F600", Vct = "urn:\U0001F600" });
        DcCredential.Validate(new IssueRequest { Issuer = "i", Vct = "urn:v", Claims = new Dictionary<string, object?> { ["a"] = lone } });
    }

    [Fact] // DC-012, DC-032, DC-033
    public async Task KeyAndSignerErrors()
    {
        DcCredential.Validate(Request());
        var p384 = Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp384r1");
        var other = new Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters(p384.G,
            new Org.BouncyCastle.Crypto.Parameters.ECDomainParameters(p384.Curve, p384.G, p384.N, p384.H));
        IsJose(JoseError.UnsupportedKey, await Assert.ThrowsAsync<JoseException>(() => Issue(Request() with { HolderKey = other })));

        var failing = JwsSigner.Digest(Jws.ES256, (_, _) => throw new IOException("kms down"));
        var e = await Assert.ThrowsAsync<JoseException>(() => DcCredential.IssueAsync(Request(), new IssuerSigningKey(failing, IssuerPublic)));
        IsJose(JoseError.SignerFailed, e);
        e = await Assert.ThrowsAsync<JoseException>(() =>
            DcCredential.IssueAsync(Request(), new IssuerSigningKey(HolderSigner, IssuerPublic)));
        IsJose(JoseError.SelfCheck, e);
        e = await Assert.ThrowsAsync<JoseException>(() => DcCredential.IssueAsync(Request(),
            new IssuerSigningKey(JwsSigner.PrivateKey(EcKeys.PrivateKey(EcKeys.Secp256k1, [1])), IssuerPublic)));
        IsJose(JoseError.AlgKeyMismatch, e);
    }

    [Fact] // DC-034
    public async Task OversizeIsSignedButNotRead()
    {
        var c = await Issue(Request(new Dictionary<string, object?> { ["big"] = new string('a', 1 << 20) }));
        var e = await Assert.ThrowsAsync<JoseException>(() => c.PresentAsync(new PresentRequest()));
        IsJose(JoseError.Malformed, e);
    }
}
