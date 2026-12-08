using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Credential.Vp;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Vc.VcFixture;
using Fixture = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.VcFixture;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;
using Parser = Pila.CredentialSdk.DidComm.Credential.Vp.Presentation;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vp;

/// <summary>Contents and builders shared by the module 2 tests.</summary>
internal static class VpFixture
{
    public static PresentationOpt Resolver => PresentationOpts.WithResolver(Fixture.Resolver);

    public static PresentationContents Contents(string holder = Go.P256Did, params ICredential[] credentials) => new()
    {
        Context = [V2],
        Id = "urn:uuid:vp",
        Types = ["VerifiablePresentation"],
        Holder = holder,
        VerifiableCredentials = credentials.ToList(),
    };

    public static JsonPresentation SignedJson(PresentationContents? contents = null, ISignerProvider? signer = null,
        params PresentationOpt[] opts)
    {
        var vp = JsonPresentation.NewJsonPresentation(contents ?? Contents());
        vp.AddProofByProvider(signer ?? P256, [Resolver, .. opts]);
        return vp;
    }

    public static JwtPresentation SignedJwt(PresentationContents? contents = null, ISignerProvider? signer = null,
        params PresentationOpt[] opts)
    {
        var vp = JwtPresentation.NewJwtPresentation(contents ?? Contents(), [Resolver, .. opts]);
        vp.AddProofByProvider(signer ?? P256);
        return vp;
    }

    public static JosePresentation SignedJose(PresentationContents? contents = null, ISignerProvider? signer = null,
        params PresentationOpt[] opts)
    {
        var vp = JosePresentation.NewJosePresentation(contents ?? Contents(), [Resolver, .. opts]);
        vp.AddProofByProvider(signer ?? P256);
        return vp;
    }

    public static byte[] Wire(IPresentation vp) => vp.Serialize() is string token
        ? Encoding.UTF8.GetBytes(token)
        : JsonSerializer.SerializeToUtf8Bytes(vp.Serialize());

    public static Dictionary<string, object?> Payload() => new()
    {
        ["@context"] = new[] { V2 },
        ["type"] = "VerifiablePresentation",
        ["holder"] = Go.P256Did,
    };
}

/// <summary>Module 2 cases VP-001 to VP-064: parsing, contents and the three builders.</summary>
public class VpBuildAndParseTests
{
    private static JsonElement Part(object token, int index) =>
        JsonDocument.Parse(U.Base64UrlDecode(((string)token).Split('.')[index])).RootElement;

    private static string[] Names(JsonElement e) => e.EnumerateObject().Select(p => p.Name).ToArray();

    private static byte[] Bytes(string s) => Encoding.UTF8.GetBytes(s);

    // ---- parsing -----------------------------------------------------------

    [Fact]
    public void ParsePresentation_DetectsTheFormat() // VP-001 to 004, 006, 007, 008, 009
    {
        Rejects(() => Parser.ParsePresentation([]), "presentation is empty");
        Assert.Equal("JSON", Parser.ParsePresentation(Bytes("{}")).GetType()); // no shape check, no verification
        foreach (var typ in new[] { "vp+jwt", "application/vp+jwt" })
        {
            Assert.Equal("JOSE", Parser.ParsePresentation(Bytes(Token(typ, VpFixture.Payload()))).GetType());
        }
        foreach (var typ in new[] { "JWT", "at+jwt" })
        {
            Assert.Equal("JWT", Parser.ParsePresentation(Bytes(Token(typ, new { vp = VpFixture.Payload() }))).GetType());
        }
        var undecodable = "AAAA." + Segment(new { vp = new { } }) + ".AAAA"; // a header that is not JSON
        Assert.Equal("JWT", Parser.ParsePresentation(Bytes(undecodable)).GetType());

        var jws = Token("JWT", new { vp = VpFixture.Payload() });
        foreach (var sd in new[] { jws + "~", jws + "~WyJzIiwibiIsInYiXQ", jws + "~junk" })
        {
            Rejects(() => Parser.ParsePresentation(Bytes(sd)), "SD-JWT disclosures, which are not supported");
        }
        foreach (var bad in new[] { "junk", "a.b", "null", "[1]" })
        {
            Rejects(() => Parser.ParsePresentation(Bytes(bad)), "failed to parse presentation");
        }
        foreach (var bad in new[] { "", "[1]", "x" })
        {
            Assert.ThrowsAny<ArgumentException>(() => JsonPresentation.ParseJsonPresentation(Bytes(bad)));
        }
    }

    [Fact]
    public void ParsePresentation_StripsQuotesAndWhitespace() // VP-005
    {
        var jws = Token("JWT", new { vp = VpFixture.Payload() });
        var jose = Token("vp+jwt", VpFixture.Payload());
        Assert.Equal(jws, Parser.ParsePresentation(Bytes("\"" + jws + "\"\n")).Serialize());
        Assert.Equal(jose, JosePresentation.ParseJosePresentation("\"" + jose + "\"").Serialize());
        Rejects(() => JosePresentation.ParseJosePresentation(" \"" + jose + "\" "), "failed to decode header"); // as Go
        Assert.Equal(jws, JwtPresentation.ParseJwtPresentation("\"" + jws + "\"").Serialize());
        Rejects(() => JwtPresentation.ParseJwtPresentation(jws + " "), "invalid JWT format");
    }

    [Fact]
    public void ParsePresentationWithValidation_ChecksProofAndCredentials() // VP-010
    {
        Rejects(() => Parser.ParsePresentationWithValidation(Bytes("{\"type\":\"VerifiablePresentation\"}")),
            "credential input is nil");
    }

    [Fact]
    public void RoundTrips() // VP-011, 012
    {
        var json = VpFixture.SignedJson(VpFixture.Contents(Go.P256Did, Fixture.SignedJson(), Fixture.SignedJson()));
        var again = JsonPresentation.ParseJsonPresentation(VpFixture.Wire(json));
        Assert.Equal(json.GetContents(), again.GetContents());
        again.Verify(VpFixture.Resolver, PresentationOpts.WithVCValidation());
        var jwt = VpFixture.SignedJwt();
        Assert.Equal(jwt.Serialize(), Parser.ParsePresentation(VpFixture.Wire(jwt)).Serialize());
    }

    [Fact]
    public void JwtAndJoseParsers_Refuse() // VP-013 to 017
    {
        Rejects(() => JwtPresentation.ParseJwtPresentation(Token("JWT", new { iss = "x" })), "vp claim not found");
        Rejects(() => JwtPresentation.ParseJwtPresentation(Token("JWT", new { vp = "x" })), "not a valid JSON object");
        Rejects(() => JosePresentation.ParseJosePresentation(Token("JWT", VpFixture.Payload())), "invalid typ header");
        foreach (var claim in new[] { "vp", "vc" })
        {
            var payload = VpFixture.Payload();
            payload[claim] = new { };
            Rejects(() => JosePresentation.ParseJosePresentation(Token("vp+jwt", payload)),
                $"'{claim}' claim MUST NOT be present");
        }
    }

    [Theory] // VP-018 to 023
    [InlineData("@context", null, "must name")]
    [InlineData("@context", "[\"https://www.w3.org/2018/credentials/v1\"]", "must name")]
    [InlineData("@context", "[\"https://www.w3.org/2018/credentials/v1\",\"https://www.w3.org/ns/credentials/v2\"]", "must name")]
    [InlineData("type", null, "must have type VerifiablePresentation")]
    [InlineData("type", "\"VerifiableCredential\"", "must have type VerifiablePresentation")]
    public void VpJwtShape(string member, string? value, string error)
    {
        var payload = VpFixture.Payload();
        if (value == null) payload.Remove(member);
        else payload[member] = JsonDocument.Parse(value).RootElement.Clone();
        Rejects(() => JosePresentation.ParseJosePresentation(Token("vp+jwt", payload)), error);
        Rejects(() => JosePresentation.ParseJosePresentation(Token("vp+jwt", new { holder = Go.P256Did })), "must name");
    }

    [Fact]
    public void VpJwtBuilder_RefusesAV1Context() // VP-024
    {
        var contents = VpFixture.Contents();
        contents.Context = [V1];
        Rejects(() => JosePresentation.NewJosePresentation(contents, VpFixture.Resolver), "must name");
    }

    [Fact]
    public void VpJwtCredentialsMustBeEnveloped() // VP-025 to 029
    {
        var token = (string)Fixture.SignedJose().Serialize();
        var envelope = new Dictionary<string, object>
        {
            ["@context"] = new[] { V2 }, ["type"] = new[] { "EnvelopedVerifiableCredential" },
            ["id"] = "data:application/vc+jwt," + token,
        };
        string With(object credential)
        {
            var payload = VpFixture.Payload();
            payload["verifiableCredential"] = credential;
            return Token("vp+jwt", payload);
        }

        foreach (var accepted in new object[] { envelope, new object[] { envelope } })
        {
            JosePresentation.ParseJosePresentation(With(accepted))
                .Verify(VpFixture.Resolver, PresentationOpts.WithVCValidation());
        }
        var json = Fixture.SignedJson().Serialize();
        var untyped = new Dictionary<string, object> { ["id"] = envelope["id"] };
        foreach (var bare in new[] { token, new object[] { token }, json, new[] { json }, untyped })
        {
            Rejects(() => JosePresentation.ParseJosePresentation(With(bare)), "must be an EnvelopedVerifiableCredential");
        }
        JosePresentation.ParseJosePresentation(Token("vp+jwt", VpFixture.Payload())).Verify(VpFixture.Resolver);
    }

    // ---- contents ------------------------------------------------------------

    private static JsonElement Doc(IPresentation vp) => JsonDocument.Parse(vp.GetContents()).RootElement;

    [Fact]
    public void Contents_ShapeOfTheDocument() // VP-030 to 033, 035, 036
    {
        Rejects(() => JsonPresentation.NewJsonPresentation(new PresentationContents()),
            "contents must have context, ID, or holder");
        var one = Doc(JsonPresentation.NewJsonPresentation(VpFixture.Contents()));
        Assert.Equal("VerifiablePresentation", one.GetProperty("type").GetString());
        Assert.False(one.TryGetProperty("validFrom", out _) || one.TryGetProperty("verifiableCredential", out _));

        var contents = VpFixture.Contents(Go.P256Did, Fixture.SignedJson(), Fixture.SignedJwt());
        contents.Types = ["VerifiablePresentation", "B"];
        contents.ValidFrom = new DateTime(2026, 1, 1, 0, 0, 0, 500, DateTimeKind.Utc);
        contents.ValidUntil = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var many = Doc(JsonPresentation.NewJsonPresentation(contents));
        Assert.Equal("[\"VerifiablePresentation\",\"B\"]", many.GetProperty("type").GetRawText());
        Assert.Equal("2026-01-01T00:00:00Z", many.GetProperty("validFrom").GetString());
        Assert.Equal("2027-01-01T00:00:00Z", many.GetProperty("validUntil").GetString());
        Assert.Equal(JsonValueKind.Object, many.GetProperty("verifiableCredential")[0].ValueKind);
        Assert.Equal(JsonValueKind.String, many.GetProperty("verifiableCredential")[1].ValueKind);

        var untyped = VpFixture.Contents();
        untyped.Types = [];
        Assert.False(Doc(JsonPresentation.NewJsonPresentation(untyped)).TryGetProperty("type", out _));
        Rejects(() => JosePresentation.NewJosePresentation(untyped, VpFixture.Resolver), "must have type");
    }

    [Theory] // VP-034
    [InlineData("null")]
    [InlineData("\"\"")]
    [InlineData("5")]
    [InlineData("{\"@context\":\"x\"}")]
    [InlineData("{\"\":\"x\"}")]
    [InlineData("{\"a\":\"\"}")]
    public void Contents_RefuseBadContextEntries(string entry)
    {
        var contents = VpFixture.Contents();
        contents.Context = [V2, JsonDocument.Parse(entry).RootElement.Clone()];
        Rejects(() => JsonPresentation.NewJsonPresentation(contents), "invalid @context");
    }

    [Fact]
    public void Builders_RefuseNullAndUnsignedCredentials() // VP-037
    {
        var contents = VpFixture.Contents(Go.P256Did, new ICredential[] { null! });
        Rejects(() => JsonPresentation.NewJsonPresentation(contents), "credential at index 0 is nil");
        Rejects(() => JwtPresentation.NewJwtPresentation(contents, VpFixture.Resolver), "credential at index 0 is nil");
        Rejects(() => JosePresentation.NewJosePresentation(contents, VpFixture.Resolver), "credential at index 0 is nil");
        Rejects(() => JsonPresentation.NewJsonPresentation(
            VpFixture.Contents(Go.P256Did, JsonCredential.NewJsonCredential(Fixture.Contents()))),
            "failed to serialize credential 0");
    }

    [Fact]
    public void Serialize_BeforeAndAfterSigning() // VP-038, 039, 040
    {
        var json = JsonPresentation.NewJsonPresentation(VpFixture.Contents());
        Rejects(() => json.Serialize(), "must have proof before serialization");
        Assert.True(((Dictionary<string, object>)VpFixture.SignedJson().Serialize()).ContainsKey("proof"));
        foreach (TokenPresentation vp in new TokenPresentation[]
                 {
                     JwtPresentation.NewJwtPresentation(VpFixture.Contents(), VpFixture.Resolver),
                     JosePresentation.NewJosePresentation(VpFixture.Contents(), VpFixture.Resolver),
                 })
        {
            Assert.Equal(2, ((string)vp.Serialize()).Split('.').Length);
        }
    }

    [Fact]
    public void Constructors_RunTheChecks() // VP-041
    {
        var expired = VpFixture.Contents();
        expired.ValidUntil = new DateTime(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var check = PresentationOpts.WithCheckExpiration();
        var vc = PresentationOpts.WithVCValidation();
        var verify = PresentationOpts.WithVerifyProof();
        Rejects(() => JsonPresentation.NewJsonPresentation(expired, check), "presentation is expired");
        Rejects(() => JwtPresentation.NewJwtPresentation(expired, VpFixture.Resolver, check), "presentation is expired");
        Rejects(() => JosePresentation.NewJosePresentation(expired, VpFixture.Resolver, check), "presentation is expired");
        Rejects(() => JsonPresentation.NewJsonPresentation(VpFixture.Contents(), vc), "credential input is nil");
        Rejects(() => JwtPresentation.NewJwtPresentation(VpFixture.Contents(), VpFixture.Resolver, verify), "not signed");
    }

    // ---- VC 1.1 JWT ----------------------------------------------------------

    [Fact]
    public void Jwt11_HeaderAndClaims() // VP-042 to 049, 051
    {
        var contents = VpFixture.Contents();
        contents.ValidFrom = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        contents.ValidUntil = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var vp = VpFixture.SignedJwt(contents, null, PresentationOpts.WithChallenge("c"), PresentationOpts.WithDomain("d"));
        var header = Part(vp.Serialize(), 0);
        Assert.Equal(["alg", "kid", "typ"], Names(header));
        Assert.Equal("JWT", header.GetProperty("typ").GetString());
        Assert.Equal("ES256", header.GetProperty("alg").GetString());
        Assert.Equal(Go.P256Did + "#key-1", header.GetProperty("kid").GetString());
        var claims = Part(vp.Serialize(), 1);
        Assert.Equal(["aud", "exp", "iat", "iss", "jti", "nbf", "nonce", "sub", "vp"], Names(claims));
        Assert.Equal(Go.P256Did, claims.GetProperty("iss").GetString());
        Assert.Equal(Go.P256Did, claims.GetProperty("sub").GetString());
        Assert.Equal("urn:uuid:vp", claims.GetProperty("jti").GetString());
        Assert.Equal(1767225600, claims.GetProperty("iat").GetInt64());
        Assert.Equal(1767225600, claims.GetProperty("nbf").GetInt64());
        Assert.Equal(1798761600, claims.GetProperty("exp").GetInt64());
        Assert.Equal("c", claims.GetProperty("nonce").GetString());
        Assert.Equal("d", claims.GetProperty("aud").GetString());
        Assert.Equal("urn:uuid:vp", vp.ExtractField("id"));
        Assert.Null(vp.ExtractField("nonce"));
        Assert.Null(vp.ExtractField("iss"));
        Assert.Equal(["iss", "jti", "sub", "vp"], Names(Part(VpFixture.SignedJwt().Serialize(), 1)));
    }

    [Fact]
    public void ChallengeAndDomainAtSigningTimeOverwrite() // VP-050, 057
    {
        foreach (var vp in new TokenPresentation[]
                 {
                     JwtPresentation.NewJwtPresentation(VpFixture.Contents(), VpFixture.Resolver, PresentationOpts.WithChallenge("old")),
                     JosePresentation.NewJosePresentation(VpFixture.Contents(), VpFixture.Resolver, PresentationOpts.WithChallenge("old")),
                 })
        {
            vp.AddProofByProvider(P256, PresentationOpts.WithChallenge("new"), PresentationOpts.WithDomain("d"));
            var claims = Part(vp.Serialize(), 1);
            Assert.Equal("new", claims.GetProperty("nonce").GetString());
            Assert.Equal("d", claims.GetProperty("aud").GetString());
            vp.Verify(VpFixture.Resolver, PresentationOpts.WithExpectedChallenge("new"), PresentationOpts.WithExpectedDomain("d"));
        }
    }

    // ---- vp+jwt --------------------------------------------------------------

    [Theory] // VP-052, 053, 054, 055, 056, 062, 063
    [InlineData(Go.P256Did, "p256", "ES256")]
    [InlineData(Go.K1Did, "k1", "ES256K")]
    public void Jose_HeaderPayloadAndHash(string holder, string curve, string alg)
    {
        var contents = VpFixture.Contents(holder);
        contents.Context = [];
        var before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var vp = VpFixture.SignedJose(contents, Go.Signer(curve), PresentationOpts.WithChallenge("c"), PresentationOpts.WithDomain("d"));
        var header = Part(vp.Serialize(), 0);
        Assert.Equal("vp+jwt", header.GetProperty("typ").GetString());
        Assert.Equal(alg, header.GetProperty("alg").GetString());
        Assert.Equal(holder + "#key-1", header.GetProperty("kid").GetString());
        var payload = Part(vp.Serialize(), 1);
        Assert.Equal(["@context", "aud", "holder", "iat", "id", "nonce", "type"], Names(payload));
        Assert.Equal("[\"" + V2 + "\"]", payload.GetProperty("@context").GetRawText());
        Assert.InRange(payload.GetProperty("iat").GetInt64(), before, before + 60);
        Assert.Equal("c", vp.ExtractField("nonce"));
        Assert.Contains("\"aud\":\"d\"", Encoding.UTF8.GetString(vp.GetContents()));
        Assert.Matches("^[0-9a-f]{64}$", vp.Hash());
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            Encoding.ASCII.GetBytes((string)vp.Serialize()))).ToLowerInvariant(), vp.Hash());
    }

    [Fact]
    public void Jose_Envelopes() // VP-058 to 061, 064
    {
        var plain = Fixture.SignedJose();
        var sd = Fixture.SignedJose(opts: CredentialOpts.WithSdSelectivePaths("credentialSubject.name"));
        var vp = VpFixture.SignedJose(VpFixture.Contents(Go.P256Did, plain, sd, sd.Present([])));
        var list = Part(vp.Serialize(), 1).GetProperty("verifiableCredential");
        Assert.Equal("{\"@context\":[\"" + V2 + "\"],\"id\":\"data:application/vc+jwt," + plain.Serialize() +
                     "\",\"type\":[\"EnvelopedVerifiableCredential\"]}", list[0].GetRawText());
        Assert.StartsWith("data:application/vc+sd-jwt,", list[1].GetProperty("id").GetString());
        Assert.StartsWith("data:application/vc+sd-jwt,", list[2].GetProperty("id").GetString());
        Parser.ParsePresentation(VpFixture.Wire(vp), VpFixture.Resolver, PresentationOpts.WithVCValidation()).Verify(VpFixture.Resolver);

        foreach (var other in new ICredential[] { Fixture.SignedJson(), Fixture.SignedJwt() })
        {
            Rejects(() => JosePresentation.NewJosePresentation(VpFixture.Contents(Go.P256Did, other), VpFixture.Resolver),
                "can only carry enveloping-secured credentials");
        }
        var unsigned = JoseCredential.NewJoseCredential(Fixture.Contents(), Fixture.WithResolver);
        Rejects(() => JosePresentation.NewJosePresentation(VpFixture.Contents(Go.P256Did, unsigned), VpFixture.Resolver),
            "is not signed");
        Rejects(() => JosePresentation.NewJosePresentation(VpFixture.Contents(), VpFixture.Resolver).Hash(), "must be signed");
    }
}
