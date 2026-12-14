using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.SdJwt;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Vc.VcFixture;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;
using Parser = Pila.CredentialSdk.DidComm.Credential.Vc.Credential;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>Module 1 cases VC-149 to VC-193: VC 1.1 JWT, vc+jwt and the issuer-forgery defences.</summary>
public class VcTokenTests
{
    private static JsonElement Part(object token, int index) =>
        JsonDocument.Parse(U.Base64UrlDecode(((string)token).Split('~')[0].Split('.')[index])).RootElement;

    private static string[] Names(JsonElement e) => e.EnumerateObject().Select(p => p.Name).ToArray();

    // ---- VC 1.1 -----------------------------------------------------------

    [Fact]
    public void Jwt11_HeaderAndClaims() // VC-149, 151
    {
        var contents = Contents();
        contents.ValidFrom = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        contents.ValidUntil = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var token = SignedJwt(contents).Serialize();
        Assert.Equal(["alg", "kid", "typ"], Names(Part(token, 0)));
        Assert.Equal("JWT", Part(token, 0).GetProperty("typ").GetString());
        var claims = Part(token, 1);
        Assert.Equal(["exp", "iat", "iss", "jti", "nbf", "sub", "vc"], Names(claims));
        Assert.Equal(1767225600, claims.GetProperty("iat").GetInt64());
        Assert.Equal(1767225600, claims.GetProperty("nbf").GetInt64());
        Assert.Equal(1798761600, claims.GetProperty("exp").GetInt64());
        Assert.Equal("did:example:subject", claims.GetProperty("sub").GetString());
        Assert.Equal(["iss", "jti", "sub", "vc"], Names(Part(SignedJwt().Serialize(), 1)));

        foreach (var (issuer, signer, alg) in new[] { (Go.K1Did, K1, "ES256K"), (Go.P256Did, P256, "ES256") })
        {
            var signed = (string)SignedJwt(Contents(issuer), signer).Serialize();
            Assert.Equal(alg, Part(signed, 0).GetProperty("alg").GetString());
            JwtCredential.ParseJwtCredential(signed).Verify(VcFixture.WithResolver);
        }
    }

    [Fact]
    public void Jwt11_SigningInputIsUnchangedSinceV1131() // VC-150
    {
        const string want =
            "eyJhbGciOiJFUzI1NiIsImtpZCI6ImRpZDpleGFtcGxlOmlzc3Vlci0xMDAja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJpYXQiOjE3NjcyMjU2MDAsImlzcyI6ImRpZDpleGFtcGxlOmlzc3Vlci0xMDAiLCJqdGkiOiJ1cm46dXVpZDpmaXh0dXJlLTEwMCIsIm5iZiI6MTc2NzIyNTYwMCwic3ViIjoiZGlkOmV4YW1wbGU6c3ViamVjdCIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy8yMDE4L2NyZWRlbnRpYWxzL3YxIl0sImNyZWRlbnRpYWxTdWJqZWN0Ijp7ImJsb29kVHlwZSI6Ik8tIiwiaWQiOiJkaWQ6ZXhhbXBsZTpzdWJqZWN0IiwibmFtZSI6IkFsaWNlIn0sImlkIjoidXJuOnV1aWQ6Zml4dHVyZS0xMDAiLCJpc3N1ZXIiOiJkaWQ6ZXhhbXBsZTppc3N1ZXItMTAwIiwidHlwZSI6IlZlcmlmaWFibGVDcmVkZW50aWFsIiwidmFsaWRGcm9tIjoiMjAyNi0wMS0wMVQwMDowMDowMFoifX0";
        var cred = JwtCredential.NewJwtCredential(Fixture100(), CredentialOpts.WithVerificationMethodKey("key-1"),
            CredentialOpts.WithResolver(Resolver100()));
        Assert.Equal(want, Encoding.ASCII.GetString(cred.GetSigningInput()));
    }

    private const string Did100 = "did:example:issuer-100";

    private static CredentialContents Fixture100() => new()
    {
        Context = [V1],
        Id = "urn:uuid:fixture-100",
        Issuer = Did100,
        Types = ["VerifiableCredential"],
        ValidFrom = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        Subject = [new Subject { Id = "did:example:subject", CustomFields = new() { ["name"] = "Alice", ["bloodType"] = "O-" } }],
    };

    private static IDidDocumentResolver Resolver100() => new StaticDidResolver(VerificationMethodBuilder.NewDidDocument(
        Did100, VerificationMethodBuilder.NewP256MultikeyVm(Did100, "key-1",
            P256Provider.FromHex(VcFixture.OtherHex).PublicKey!)));

    [Fact]
    public void Jwt11_KeySelection() // VC-152, 153, 154, 155
    {
        Rejects(() => JwtCredential.NewJwtCredential(Contents(VcFixture.Rsa), VcFixture.WithResolver), "not supported for JWT");
        var dual = JwtCredential.NewJwtCredential(Contents(VcFixture.Issuer), VcFixture.WithResolver);
        Assert.Equal(VcFixture.Issuer + "#key-2", Part(dual.Serialize(), 0).GetProperty("kid").GetString());

        var digest = System.Security.Cryptography.SHA256.HashData(dual.GetSigningInput());
        Rejects(() => dual.AddProofByProvider(K1), "pass WithVerificationMethodKey to the JWT credential");
        Rejects(() => dual.AddProof(Go.K1Hex), "does not verify against verification method");
        Rejects(() => dual.AddCustomProof(new Proof { Signature = K1.Sign(digest) }), "does not verify against");
        Assert.Equal(2, ((string)dual.Serialize()).Split('.').Length);

        var pinned = JwtCredential.NewJwtCredential(Contents(VcFixture.Issuer), VcFixture.WithResolver,
            CredentialOpts.WithVerificationMethodKey("key-1"));
        pinned.AddProofByProvider(K1);
        pinned.Verify(VcFixture.WithResolver);
    }

    [Fact]
    public void Jwt11_ExternalSignatures() // VC-156, 157, 158
    {
        var provided = SignedJwt(Contents(Go.K1Did), K1);
        var external = JwtCredential.NewJwtCredential(Contents(Go.K1Did), VcFixture.WithResolver);
        var signature = K1.Sign(System.Security.Cryptography.SHA256.HashData(external.GetSigningInput()));
        Assert.Equal(65, signature.Length);
        external.AddCustomProof(new Proof { Signature = signature });
        Assert.Equal(provided.Serialize(), external.Serialize());
        external.Verify(VcFixture.WithResolver);

        Assert.Throws<ArgumentNullException>(() => external.AddCustomProof(null!));
        Rejects(() => external.AddCustomProof(new Proof { Signature = [] }), "cannot be empty");
        Rejects(() => external.AddCustomProof(new Proof()), "cannot be empty");
    }

    [Fact]
    public void Jwt11_AParsedTokenReSignsWithoutKeyCheck() // VC-159, 160
    {
        var parsed = JwtCredential.ParseJwtCredential((string)SignedJwt().Serialize());
        parsed.AddProofByProvider(Wrong, CredentialOpts.WithReplaceProof());
        Rejects(() => parsed.Verify(VcFixture.WithResolver), "signature verification failed");

        var otherCurve = new MemoryDidDocumentResolver(VerificationMethodBuilder.NewDidDocument(Go.P256Did,
            VerificationMethodBuilder.NewSecp256k1Vm(Go.P256Did, "key-1",
                Go.Resolver.ResolveDocument(Go.K1Did).VerificationMethod![0].PublicKeyHex!)));
        Rejects(() => SignedJwt().Verify(CredentialOpts.WithResolver(otherCurve)), "does not match verification method");
    }

    [Fact]
    public void Jwt11_Unsigned() // VC-161, 162
    {
        var c = JwtCredential.NewJwtCredential(Contents(), VcFixture.WithResolver);
        Rejects(() => c.Verify(VcFixture.WithResolver), "not signed");
        var unsigned = (string)c.Serialize();
        Assert.Equal(2, unsigned.Split('.').Length);
        Rejects(() => Parser.ParseCredential(Encoding.ASCII.GetBytes(unsigned)), "failed to parse credential");
    }

    [Fact]
    public void Jwt11_Payload() // VC-163, 164
    {
        Rejects(() => JwtCredential.ParseJwtCredential(Token("JWT", new { iss = Go.P256Did })), "vc claim not found");
        Rejects(() => JwtCredential.ParseJwtCredential(Token("JWT", new { vc = "x" })), "not a valid JSON object");
        JwtCredential.ParseJwtCredential(Token("JWT", new { vc = new { } }));
    }

    private sealed class CountingResolver : IDidDocumentResolver
    {
        public int Calls;
        public DidDocument ResolveDocument(string did) { Calls++; return VcFixture.Resolver.ResolveDocument(did); }
    }

    [Fact]
    public void Jwt11_RefusesSdBeforeResolving() // VC-165, 166
    {
        var counting = new CountingResolver();
        var resolver = CredentialOpts.WithResolver(counting);
        foreach (var option in new[]
                 {
                     CredentialOpts.WithSdSelectivePaths("credentialSubject.name"), CredentialOpts.WithSdDisclosures(["x"]),
                     CredentialOpts.WithSdDecoyDigests(new DecoyConfig { Path = "credentialSubject", Count = 1 }),
                     CredentialOpts.WithSdHashAlgorithm("sha-256"), CredentialOpts.WithSdShuffle(),
                 })
        {
            Assert.Throws<SdJwtRequiresJoseException>(() => JwtCredential.NewJwtCredential(Contents(), resolver, option));
        }
        foreach (var carried in new (string, object)[]
                 {
                     ("_sd", new[] { "digest" }),
                     ("list", new object[] { new Dictionary<string, object> { ["..."] = "digest" } }),
                 })
        {
            var contents = Contents();
            contents.Subject[0].CustomFields[carried.Item1] = carried.Item2;
            Assert.Throws<SdJwtRequiresJoseException>(() => JwtCredential.NewJwtCredential(contents, resolver));
        }
        Assert.Equal(0, counting.Calls);
    }

    [Fact]
    public void Jwt11_RefusesSdTokens() // VC-167, 168, 169, 171
    {
        var plain = (string)SignedJwt().Serialize();
        foreach (var combined in new[] { plain + "~", plain + "~~", plain + "~WyJzIiwibiIsInYiXQ~" })
        {
            Assert.Throws<SdJwtRequiresJoseException>(() => JwtCredential.ParseJwtCredential(combined));
            Assert.Throws<SdJwtRequiresJoseException>(() => Parser.ParseCredential(Encoding.ASCII.GetBytes(combined)));
        }
        var digests = Document();
        digests["credentialSubject"] = new Dictionary<string, object> { ["_sd"] = new[] { "d" } };
        var inner = Document();
        inner["_sd_alg"] = "sha-256";
        foreach (var payload in new object[] { new { vc = digests }, new { vc = inner }, new { _sd_alg = "sha-256", vc = Document() } })
        {
            Assert.Throws<SdJwtRequiresJoseException>(() => JwtCredential.ParseJwtCredential(Token("JWT", payload)));
        }
#pragma warning disable CS0618
        var c = SignedJwt();
        Assert.Empty(c.DecodedDisclosures());
        Assert.Throws<SdJwtRequiresJoseException>(() => c.Present([]));
#pragma warning restore CS0618
    }

    // ---- vc+jwt -----------------------------------------------------------

    [Theory] // VC-172, 177, 182
    [InlineData(Go.P256Did, "p256", "ES256")]
    [InlineData(Go.K1Did, "k1", "ES256K")]
    public void Jose_HeaderPayloadAndRoundTrip(string issuer, string curve, string alg)
    {
        var contents = Contents(issuer);
        contents.ValidFrom = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = (string)SignedJose(contents, Go.Signer(curve)).Serialize();
        Assert.DoesNotContain('~', token);
        var header = Part(token, 0);
        Assert.Equal("vc+jwt", header.GetProperty("typ").GetString());
        Assert.Equal(alg, header.GetProperty("alg").GetString());
        Assert.Equal(issuer + "#key-1", header.GetProperty("kid").GetString());
        var payload = Part(token, 1);
        Assert.InRange(payload.GetProperty("iat").GetInt64(), before, before + 60);
        foreach (var absent in new[] { "vc", "vp", "exp", "nbf", "iss" })
        {
            Assert.False(payload.TryGetProperty(absent, out _), absent);
        }
        JoseCredential.ParseJoseCredential(token).Verify(VcFixture.WithResolver);
    }

    [Fact]
    public void Jose_BuildRules() // VC-173, 174, 175, 176
    {
        var empty = Contents();
        empty.Context = [];
        Assert.Equal("[\"" + V2 + "\"]",
            Part(SignedJose(empty).Serialize(), 1).GetProperty("@context").GetRawText());
        var v1 = Contents();
        v1.Context = [V1, V2];
        Rejects(() => JoseCredential.NewJoseCredential(v1, VcFixture.WithResolver), "first in @context");
        foreach (var type in new[] { "AlumniCredential", "VerifiablePresentation" })
        {
            var contents = Contents();
            contents.Types = [type];
            Rejects(() => JoseCredential.NewJoseCredential(contents, VcFixture.WithResolver), "must include VerifiableCredential");
        }
        Assert.False(Part(SignedJose().Serialize(), 1).TryGetProperty("vc", out _));
    }

    [Theory] // VC-175, 178, 179, 180
    [InlineData("vc+jwt", "vc", "{}", "MUST NOT be present")]
    [InlineData("vc+jwt", "vp", "{}", "MUST NOT be present")]
    [InlineData("JWT", null, null, "invalid typ header")]
    [InlineData("vp+jwt", null, null, "invalid typ header")]
    [InlineData("vc+jwt", "@context", "[\"https://www.w3.org/2018/credentials/v1\"]", "first in @context")]
    [InlineData("vc+jwt", "@context", null, "missing @context")]
    [InlineData("vc+jwt", "type", "[\"VerifiablePresentation\"]", "must include VerifiableCredential")]
    [InlineData("vc+jwt", "issuer", null, "missing issuer")]
    public void Jose_ParseRefuses(string typ, string? member, string? value, string error)
    {
        var payload = Document();
        if (member != null && value == null) payload.Remove(member);
        else if (member != null) payload[member] = JsonDocument.Parse(value!).RootElement.Clone();
        Rejects(() => JoseCredential.ParseJoseCredential(Token(typ, payload)), error);
    }

    [Fact]
    public void Jose_BareV2ContextString() // VC-181
    {
        var payload = Document();
        payload["@context"] = V2;
        JoseCredential.ParseJoseCredential(Token("vc+jwt", payload)).Verify(VcFixture.WithResolver);
    }

    [Fact]
    public void Jose_SigningPathsCheckTheSignature() // VC-183 to 188
    {
        var check = CredentialOpts.WithVerifyProof();
        foreach (var (issuer, signer) in new[] { (Go.P256Did, P256), (Go.K1Did, K1) })
        {
            var external = JoseCredential.NewJoseCredential(Contents(issuer), VcFixture.WithResolver);
            Rejects(() => external.AddCustomProof(new Proof { Signature = new byte[64] }, check), "does not verify");
            Assert.Equal(2, ((string)external.Serialize()).Split('.').Length);
            Rejects(() => external.Verify(VcFixture.WithResolver), "not signed");
            external.AddCustomProof(new Proof
            {
                Signature = signer.Sign(System.Security.Cryptography.SHA256.HashData(external.GetSigningInput())),
            }, check, VcFixture.WithResolver);
            external.Verify(VcFixture.WithResolver);
        }

        var signed = SignedJose();
        var token = signed.Serialize();
        var replace = CredentialOpts.WithReplaceProof();
        Rejects(() => signed.AddProofByProvider(Wrong, replace), "does not verify against verification method");
        Rejects(() => signed.AddCustomProof(new Proof { Signature = new byte[100] }, replace), "64-byte r||s");
        Assert.Equal(token, signed.Serialize());
    }

    // ---- issuer-forgery defences -------------------------------------------

    private const string Attacker = VcFixture.Other;

    private static void VerifiesNot(string token, string error) => Rejects(
        () => Parser.ParseCredential(Encoding.ASCII.GetBytes(token)).Verify(VcFixture.WithResolver), error);

    private static string AttackerToken(string typ, object payload) => Token(typ, payload, Attacker + "#key-1", Wrong);

    [Theory] // VC-189
    [InlineData("vc+jwt", "VerifiablePresentation", "VerifiableCredential")]
    [InlineData("application/vc+jwt", "VerifiableCredential", "VerifiablePresentation")]
    public void Forgery_ThroughProofPurposeRouting(string typ, string first, string second)
    {
        var payload = Document();
        payload["type"] = new[] { first, second };
        payload["iss"] = Attacker;
        payload["holder"] = Attacker;
        VerifiesNot(AttackerToken(typ, payload), "");
    }

    [Fact]
    public void Forgery_ThroughTheSignerBinding() // VC-190, 191, 192
    {
        var payload = Document();
        payload["iss"] = Attacker;
        VerifiesNot(AttackerToken("vc+jwt", payload), "does not match");
        payload.Remove("iss");
        VerifiesNot(AttackerToken("vc+jwt", payload), "not found");
        VerifiesNot(AttackerToken("JWT", new { vc = Document() }), "not found");
        payload["iss"] = Go.P256Did;
        JoseCredential.ParseJoseCredential(Token("vc+jwt", payload)).Verify(VcFixture.WithResolver);
    }

    [Theory] // VC-193
    [InlineData("[\"did:example:p256\"]")]
    [InlineData("{\"name\":\"x\"}")]
    [InlineData("{\"id\":5}")]
    public void Forgery_IssuerShapesThatNameNoDid(string issuer)
    {
        var payload = Document();
        payload["issuer"] = JsonDocument.Parse(issuer).RootElement.Clone();
        payload["iss"] = Go.P256Did;
        VerifiesNot(Token("vc+jwt", payload), "string or an object with a string id");
        VerifiesNot(Token("JWT", new { vc = payload, iss = Go.P256Did }), "string or an object with a string id");
    }
}
