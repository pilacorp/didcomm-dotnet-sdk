using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Pila.CredentialSdk.DidComm.Credential.Common.SdJwt;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Credential.Vp;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Vc.VcFixture;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>Module 1 cases VC-194 to VC-238: vc+sd-jwt, holder presentation and ecdsa-sd-2023.</summary>
public class VcSelectiveDisclosureTests
{
    private static CredentialContents Rich(string issuer = Go.P256Did)
    {
        var contents = Contents(issuer);
        contents.Subject[0].CustomFields["profile"] = new Dictionary<string, object> { ["name"] = "A", ["city"] = "H" };
        contents.Subject[0].CustomFields["emails"] = new[] { "a@x", "b@x" };
        return contents;
    }

    private static JsonElement Payload(object token) =>
        JsonDocument.Parse(U.Base64UrlDecode(((string)token).Split('~')[0].Split('.')[1])).RootElement;

    private static string Typ(object token) =>
        JsonDocument.Parse(U.Base64UrlDecode(((string)token).Split('.')[0])).RootElement.GetProperty("typ").GetString()!;

    private static JoseCredential Reparse(ICredential c) => JoseCredential.ParseJoseCredential((string)c.Serialize());

    private static JoseCredential Sd(params CredentialOpt[] opts) => SignedJose(Rich(), opts: opts);

    [Fact]
    public void SelectivePaths() // VC-194, 195, 196, 218
    {
        var one = Sd(CredentialOpts.WithSdSelectivePaths("credentialSubject.name"));
        var token = (string)one.Serialize();
        Assert.Equal("vc+sd-jwt", Typ(token));
        Assert.Equal("sha-256", Payload(token).GetProperty("_sd_alg").GetString());
        Assert.Equal(1, Payload(token).GetProperty("credentialSubject").GetProperty("_sd").GetArrayLength());
        Assert.EndsWith("~", token);
        Assert.Equal(3, token.Split('~').Length); // jwt~D1~
        Assert.Equal("Alice", Reparse(one).ExtractField("credentialSubject.name"));
        Reparse(one).Verify(VcFixture.WithResolver);

        var nested = Sd(CredentialOpts.WithSdSelectivePaths("credentialSubject.profile.name"));
        var profile = Payload(nested.Serialize()).GetProperty("credentialSubject").GetProperty("profile");
        Assert.True(profile.TryGetProperty("_sd", out _));
        Assert.Equal("H", profile.GetProperty("city").GetString());

        var element = Sd(CredentialOpts.WithSdSelectivePaths("credentialSubject.emails[1]"));
        var emails = Payload(element.Serialize()).GetProperty("credentialSubject").GetProperty("emails");
        Assert.Equal(2, emails.GetArrayLength());
        Assert.True(emails[1].TryGetProperty("...", out _));

        var both = Sd(CredentialOpts.WithSdSelectivePaths("credentialSubject.emails[1]", "credentialSubject.emails"));
        var outer = both.DecodedDisclosures().Single(d => d.FieldName == "emails").Disclosure;
        var reduced = both.Present([outer]);
        var list = JsonDocument.Parse(reduced.GetContents()).RootElement.GetProperty("credentialSubject").GetProperty("emails");
        Assert.Equal("a@x", list[0].GetString());
        Assert.True(list[1].TryGetProperty("...", out _));
        reduced.Verify(VcFixture.WithResolver);
    }

    [Theory] // VC-197, 200
    [InlineData("issuer")]
    [InlineData("validFrom")]
    [InlineData("validUntil")]
    [InlineData("credentialStatus")]
    [InlineData("type")]
    public void TopLevelPathsAreRefusedAtBuild(string path)
    {
        var contents = Rich();
        contents.ValidFrom = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        contents.ValidUntil = new DateTime(2099, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        contents.CredentialStatus = [new Status { Type = "T" }];
        Rejects(() => JoseCredential.NewJoseCredential(contents, VcFixture.WithResolver,
            CredentialOpts.WithSdSelectivePaths(path)), "_sd at the root");
    }

    [Fact]
    public void Decoys() // VC-198, 199, 200, 222
    {
        var decoys = Sd(CredentialOpts.WithSdDecoyDigests(new DecoyConfig { Path = "credentialSubject", Count = 3 }));
        var token = (string)decoys.Serialize();
        Assert.Equal("vc+sd-jwt", Typ(token));
        Assert.EndsWith("~", token);
        Assert.Equal(token, Reparse(decoys).Serialize());
        Assert.Equal(decoys.Hash(), Reparse(decoys).Hash());
        Assert.DoesNotContain("_sd", Encoding.UTF8.GetString(Reparse(decoys).GetContents()));
        Assert.Empty(decoys.DecodedDisclosures());
        Assert.Equal(token, decoys.Present([]).Present(null).Serialize());

        var array = Sd(CredentialOpts.WithSdDecoyDigests(new DecoyConfig { Path = "credentialSubject.emails[0]", Count = 1 }));
        Assert.Equal(3, Payload(array.Serialize()).GetProperty("credentialSubject").GetProperty("emails").GetArrayLength());
        Assert.Empty(array.DecodedDisclosures());

        Rejects(() => Sd(CredentialOpts.WithSdDecoyDigests(new DecoyConfig { Path = "", Count = 1 })), "_sd at the root");
    }

    private static (string Disclosure, string Digest) Disclosure(string name, object value, string salt = "salt")
    {
        var d = U.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(new[] { salt, name, value }));
        return (d, U.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(d))));
    }

    [Fact]
    public void PrebuiltDisclosures() // VC-201, 202
    {
        var (d, digest) = Disclosure("secret", "s");
        CredentialContents Carrying()
        {
            var contents = Contents();
            contents.Subject[0].CustomFields["_sd"] = new[] { digest };
            return contents;
        }

        var c = SignedJose(Carrying(), opts: CredentialOpts.WithSdDisclosures([d]));
        Assert.Equal("sha-256", Payload(c.Serialize()).GetProperty("_sd_alg").GetString());
        Assert.Equal("vc+sd-jwt", Typ(c.Serialize()));
        Assert.Equal("s", Reparse(c).ExtractField("credentialSubject.secret"));

        var other = Disclosure("other", "o").Disclosure;
        foreach (var disclosures in new[] { new[] { d, other }, [d, d], [other] })
        {
            Rejects(() => JoseCredential.NewJoseCredential(Carrying(), VcFixture.WithResolver,
                CredentialOpts.WithSdDisclosures(disclosures)), "invalid SD-JWT disclosures");
        }
        Rejects(() => JoseCredential.NewJoseCredential(Contents(), VcFixture.WithResolver,
            CredentialOpts.WithSdDisclosures([d])), "invalid SD-JWT disclosures");
    }

    [Theory] // VC-203, 209
    [InlineData("sha-384", 64)]
    [InlineData("sha-512", 86)]
    public void HashAlgorithmAndShuffle(string alg, int digestLength)
    {
        var c = Sd(CredentialOpts.WithSdSelectivePaths("credentialSubject.name", "credentialSubject.age"),
            CredentialOpts.WithSdHashAlgorithm(alg), CredentialOpts.WithSdShuffle());
        var payload = Payload(c.Serialize());
        Assert.Equal(alg, payload.GetProperty("_sd_alg").GetString());
        Assert.Equal(digestLength, payload.GetProperty("credentialSubject").GetProperty("_sd")[0].GetString()!.Length);
        Assert.Equal("Alice", Reparse(c).ExtractField("credentialSubject.name"));
        Rejects(() => Sd(CredentialOpts.WithSdSelectivePaths("credentialSubject.name"),
            CredentialOpts.WithSdHashAlgorithm("md5")), "unsupported hash algorithm");
        var bad = Document();
        bad["_sd_alg"] = "md5";
        Rejects(() => JoseCredential.ParseJoseCredential(Token("vc+sd-jwt", bad) + "~"), "unsupported _sd_alg");
    }

    // ---- parsing and security ----------------------------------------------

    [Theory] // VC-204, 205
    [InlineData("vc+sd-jwt", "~")]
    [InlineData("vc+sd-jwt", "")]
    [InlineData("application/vc+sd-jwt", "~")]
    public void RevealingNothingStillFoldsTheDigestsOut(string typ, string terminator)
    {
        var payload = Document();
        payload["credentialSubject"] = new Dictionary<string, object> { ["id"] = "x", ["_sd"] = new[] { "d" } };
        var token = Token(typ, payload) + terminator;
        var c = JoseCredential.ParseJoseCredential(token);
        c.Verify(VcFixture.WithResolver);
        Assert.DoesNotContain("_sd", Encoding.UTF8.GetString(c.GetContents()));
        Assert.Equal(token.TrimEnd('~') + "~", c.Serialize());
    }

    [Fact]
    public void WithoutSdAlg_TheDefaultIsSha256() // VC-205
    {
        var (d, digest) = Disclosure("name", "A");
        var payload = Document();
        payload["credentialSubject"] = new Dictionary<string, object> { ["id"] = "x", ["_sd"] = new[] { digest } };
        var token = Token("vc+sd-jwt", payload) + "~" + d + "~";
        var c = JoseCredential.ParseJoseCredential(token);
        Assert.Equal("A", c.ExtractField("credentialSubject.name"));
        Assert.Equal(token, c.Serialize());
        Assert.Equal(c.Hash(), Reparse(c).Hash());
    }

    [Fact]
    public void DisclosureListIntegrity() // VC-206, 207, 208
    {
        var c = Sd(CredentialOpts.WithSdSelectivePaths("credentialSubject.name"));
        var token = (string)c.Serialize();
        var real = c.DecodedDisclosures()[0].Disclosure;
        var fake = Disclosure("admin", true).Disclosure;
        var issuerJwt = token.Split('~')[0];
        Rejects(() => JoseCredential.ParseJoseCredential(issuerJwt + "~" + fake + "~"), "matches nothing in the payload");
        Rejects(() => JoseCredential.ParseJoseCredential(token + fake + "~"), "matches nothing in the payload");
        Rejects(() => JoseCredential.ParseJoseCredential(token + real + "~"), "sent more than once");
        Rejects(() => JoseCredential.ParseJoseCredential(token + issuerJwt), "key binding JWT");
    }

    [Fact]
    public void VcJwtMustNotCarrySdMachinery() // VC-210, 211, 212
    {
        Rejects(() => JoseCredential.ParseJoseCredential(Token("vc+jwt", Document()) + "~"), "does not match the SD-JWT format");
        var alg = Document();
        alg["_sd_alg"] = "sha-256";
        Rejects(() => JoseCredential.ParseJoseCredential(Token("vc+jwt", alg)), "does not match the SD-JWT format");
        var subject = Document();
        subject["credentialSubject"] = new Dictionary<string, object> { ["_sd"] = new[] { "d" } };
        Rejects(() => JoseCredential.ParseJoseCredential(Token("vc+jwt", subject)), "not permitted in \"credentialSubject\"");
        foreach (var typ in new[] { "vc+jwt", "vc+sd-jwt" })
        {
            var root = Document();
            root["_sd"] = new[] { "d" };
            Rejects(() => JoseCredential.ParseJoseCredential(Token(typ, root)), "_sd at the root");
        }
    }

    [Theory] // VC-213, 214
    [InlineData("credentialStatus", "{\"_sd\":[\"d\"]}")]
    [InlineData("termsOfUse", "[{\"type\":\"P\",\"nested\":{\"_sd\":[\"d\"]}}]")]
    [InlineData("type", "[\"VerifiableCredential\",{\"...\":\"d\"}]")]
    [InlineData("@context", "[\"https://www.w3.org/ns/credentials/v2\",{\"...\":\"d\"}]")]
    [InlineData("evidence", "{\"a\":[{\"...\":\"d\"}]}")]
    public void NothingOutsideTheSubjectMayBeDisclosable(string member, string value)
    {
        var payload = Document();
        payload[member] = JsonDocument.Parse(value).RootElement.Clone();
        Rejects(() => JoseCredential.ParseJoseCredential(Token("vc+sd-jwt", payload) + "~"),
            $"not permitted in \"{member}\"");
    }

    [Theory] // VC-215, 216
    [InlineData("@context")]
    [InlineData("type")]
    [InlineData("issuer")]
    [InlineData("validFrom")]
    [InlineData("validUntil")]
    [InlineData("issuanceDate")]
    [InlineData("expirationDate")]
    [InlineData("credentialStatus")]
    public void ADisclosureCannotIntroduceASecuredClaim(string claim)
    {
        // A root _sd is refused before reconstruction, whether or not the disclosure arrives.
        var (d, digest) = Disclosure(claim, "x");
        var payload = Document();
        payload.Remove(claim);
        payload["_sd"] = new[] { digest };
        var jwt = Token("vc+sd-jwt", payload);
        Rejects(() => JoseCredential.ParseJoseCredential(jwt + "~" + d + "~"), "_sd at the root");
        Rejects(() => JoseCredential.ParseJoseCredential(jwt + "~"), "_sd at the root");
    }

    [Fact]
    public void SubjectClaimsAreDisclosable() // VC-217
    {
        var c = Reparse(Sd(CredentialOpts.WithSdSelectivePaths("credentialSubject.age")));
        c.Verify(VcFixture.WithResolver);
        Assert.Equal(30L, c.ExtractField("credentialSubject.age"));
    }

    // ---- holder ------------------------------------------------------------

    [Fact]
    public void Holder_DecodesAndPresentsASubset() // VC-219, 220, 221
    {
        var c = Sd(CredentialOpts.WithSdSelectivePaths("credentialSubject.name", "credentialSubject.emails[0]"));
        var disclosures = c.DecodedDisclosures();
        var name = disclosures.Single(d => d.FieldName == "name");
        Assert.Equal("Alice", name.Value);
        Assert.NotEmpty(name.Salt);
        Assert.False(name.IsArrayElem);
        Assert.Contains(name.Disclosure, (string)c.Serialize());
        Assert.True(disclosures.Single(d => d.FieldName == "").IsArrayElem);

        var presented = c.Present([name.Disclosure]);
        Assert.Equal(((string)c.Serialize()).Split('~')[0], ((string)presented.Serialize()).Split('~')[0]);
        Assert.Equal("Alice", presented.ExtractField("credentialSubject.name"));
        Assert.DoesNotContain("a@x", Encoding.UTF8.GetString(presented.GetContents()));
        presented.Verify(VcFixture.WithResolver);

        var none = c.Present([]);
        Assert.Equal(((string)c.Serialize()).Split('~')[0] + "~", none.Serialize());
        Assert.Equal("vc+sd-jwt", Typ(none.Serialize()));
    }

    [Fact]
    public void Holder_CannotPresentWithoutDisclosuresOrSignature() // VC-223, 224
    {
        Rejects(() => SignedJose().Present([]), "no disclosures");
        Rejects(() => JoseCredential.NewJoseCredential(Rich(), VcFixture.WithResolver,
            CredentialOpts.WithSdSelectivePaths("credentialSubject.name")).Present([]), "unsigned");
    }

    // ---- ecdsa-sd-2023 -----------------------------------------------------

    private static readonly string[] Mandatory = ["/issuer", "/validFrom"];

    private static EcdsaSdCredential Base(string issuer = Go.P256Did)
    {
        var contents = Rich(issuer);
        contents.ValidFrom = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var sd = EcdsaSdCredential.NewEcdsaSdCredential(contents);
        sd.AddProofByProvider(P256, Mandatory, VcFixture.WithResolver);
        return sd;
    }

    [Fact]
    public void EcdsaSd_BaseAndDerivedVerify() // VC-225, 226, 229, 230, 231, 238
    {
        foreach (var issuer in new[] { Go.P256Did, VcFixture.Multi })
        {
            var sd = Base(issuer);
            sd.Verify(VcFixture.WithResolver);
            var before = sd.Hash();
            var derived = sd.Derive(["credentialSubject.age", "/credentialSubject/emails/1"]);
            derived.Verify(VcFixture.WithResolver);
            Assert.Equal(before, sd.Hash());
            Assert.NotNull(derived.ExtractField("issuer"));
            Assert.NotNull(derived.ExtractField("validFrom"));
            Assert.NotNull(derived.ExtractField("credentialSubject.age"));
            Assert.Null(derived.ExtractField("credentialSubject.name"));
            Assert.Contains("b@x", Encoding.UTF8.GetString(derived.GetContents()));
            Assert.DoesNotContain("a@x", Encoding.UTF8.GetString(derived.GetContents()));
        }
        var mandatoryOnly = Base().Derive([]);
        mandatoryOnly.Verify(VcFixture.WithResolver);
        Assert.Null(mandatoryOnly.ExtractField("credentialSubject.age"));
        Assert.IsType<JsonCredential>(mandatoryOnly);
        Rejects(() => EcdsaSdCredential.ParseEcdsaSdCredential(
            JsonSerializer.SerializeToUtf8Bytes(mandatoryOnly.Serialize())).Derive([]), "");
    }

    [Fact]
    public void EcdsaSd_DerivedThatRevealsNoIssuerVerifies() // VC-230, as Go
    {
        var sd = EcdsaSdCredential.NewEcdsaSdCredential(Rich(Go.P256Did));
        sd.AddProofByProvider(P256, ["/credentialSubject/id"], VcFixture.WithResolver);
        var derived = sd.Derive([]);
        Assert.Null(derived.ExtractField("issuer"));
        derived.Verify(VcFixture.WithResolver);
    }

    [Fact]
    public void EcdsaSd_Refusals() // VC-227, 235, 236
    {
        Rejects(() => Base(Go.K1Did), "unsupported key kind");
        var sd = EcdsaSdCredential.NewEcdsaSdCredential(Rich());
        Rejects(() => sd.AddProofByProvider(Wrong, null, VcFixture.WithResolver), "");
        Rejects(() => sd.Serialize(), "must have proof");
        Rejects(() => sd.Derive([]), "no ecdsa-sd-2023 proof");

        var derived = Base().Derive(["credentialSubject.age"]);
        foreach (var vm in new[]
                 {
                     VerificationMethodBuilder.NewP256Vm(Go.P256Did, "key-1",
                         Pila.CredentialSdk.DidComm.Credential.Common.Signers.P256Provider.FromHex(VcFixture.OtherHex).PublicKey!),
                     VerificationMethodBuilder.NewSecp256k1Vm(Go.P256Did, "key-1",
                         Go.Resolver.ResolveDocument(Go.K1Did).VerificationMethod![0].PublicKeyHex!),
                 })
        {
            Rejects(() => derived.Verify(CredentialOpts.WithResolver(
                new MemoryDidDocumentResolver(VerificationMethodBuilder.NewDidDocument(Go.P256Did, vm)))), "");
        }
    }

    [Fact]
    public void EcdsaSd_AnOlderSecp256k1BaseProofStillDerivesAndVerifies() // VC-228
    {
        var raw = ParseJson(new Dictionary<string, object?>(Document(Go.K1Did))
        {
            ["@context"] = new[] { V2, Examples },
            ["credentialSubject"] = new Dictionary<string, object> { ["id"] = "did:example:subject", ["name"] = "A" },
        });
        var issuerKey = Go.Resolver.ResolveDocument(Go.K1Did).VerificationMethod![0];
        raw.Data.AddEcdsaSdBaseProof(d => K1.Sign(d)[..64], Go.K1Did + "#key-1", "assertionMethod", ["/issuer"],
            VerificationMethodMaterial.EcPublicKeyFromEntry(issuerKey));
        var sd = EcdsaSdCredential.ParseEcdsaSdCredential(JsonSerializer.SerializeToUtf8Bytes(raw.Serialize()));
        sd.Verify(VcFixture.WithResolver);
        var derived = sd.Derive(["credentialSubject.name"]);
        derived.Verify(VcFixture.WithResolver);
        var node = JsonNode.Parse(derived.GetContents())!;
        node["credentialSubject"]!["name"] = "Mallory";
        Rejects(() => JsonCredential.ParseJsonCredential(Encoding.UTF8.GetBytes(node.ToJsonString()))
            .Verify(VcFixture.WithResolver), "");
    }

    [Fact]
    public void EcdsaSd_TamperedRevealIsRejected() // VC-234
    {
        var node = JsonNode.Parse(Base().Derive(["credentialSubject.age"]).GetContents())!;
        node["credentialSubject"]!["age"] = 31;
        Rejects(() => JsonCredential.ParseJsonCredential(Encoding.UTF8.GetBytes(node.ToJsonString()))
            .Verify(VcFixture.WithResolver), "");
    }

    [Fact]
    public void EcdsaSd_ADerivedCredentialInsideASignedPresentation() // VC-237
    {
        var vp = JsonPresentation.NewJsonPresentation(new PresentationContents
        {
            Context = [V2], Types = ["VerifiablePresentation"], Holder = Go.P256Did,
            VerifiableCredentials = [Base().Derive(["credentialSubject.age"])],
        });
        var resolver = PresentationOpts.WithResolver(VcFixture.Resolver);
        vp.AddProofByKey(Go.P256Hex, resolver);
        JsonPresentation.ParseJsonPresentation(JsonSerializer.SerializeToUtf8Bytes(vp.Serialize()))
            .Verify(resolver, PresentationOpts.WithVCValidation());
    }

    [Fact]
    public void ASdJwtFromV1131InsideAPresentationIsRefused() // VC-170
    {
        const string v1131 = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImRpZDpleGFtcGxlOmlzc3Vlci0xMDAja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJpYXQiOjE3NjcyMjU2MDAsImlzcyI6ImRpZDpleGFtcGxlOmlzc3Vlci0xMDAiLCJqdGkiOiJ1cm46dXVpZDpmaXh0dXJlLTEwMCIsIm5iZiI6MTc2NzIyNTYwMCwic3ViIjoiZGlkOmV4YW1wbGU6c3ViamVjdCIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy8yMDE4L2NyZWRlbnRpYWxzL3YxIl0sIl9zZF9hbGciOiJzaGEtMjU2IiwiY3JlZGVudGlhbFN1YmplY3QiOnsiX3NkIjpbIm1IQUNvTWRXWlNRVlR0VzRUaWZaZmxjdFFmdXpGV0J5djdHakRLc1NBVmsiXSwiaWQiOiJkaWQ6ZXhhbXBsZTpzdWJqZWN0IiwibmFtZSI6IkFsaWNlIn0sImlkIjoidXJuOnV1aWQ6Zml4dHVyZS0xMDAiLCJpc3N1ZXIiOiJkaWQ6ZXhhbXBsZTppc3N1ZXItMTAwIiwidHlwZSI6IlZlcmlmaWFibGVDcmVkZW50aWFsIiwidmFsaWRGcm9tIjoiMjAyNi0wMS0wMVQwMDowMDowMFoifX0.sxJUM-F2eqllXcqIxOk3uJAmW8WWxA1yaR11zuZ6m8Arh5_BD-3X_z-eKU8xdLkaGVhsuc8f2Pvxw9Zbh-1k9w~WyJnU1dreU9MZW1TSDFhcnFfZWpWWG13IiwiYmxvb2RUeXBlIiwiTy0iXQ~";
        Assert.Throws<SdJwtRequiresJoseException>(() => JwtCredential.ParseJwtCredential(v1131));
        var presentation = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["@context"] = new[] { V2 }, ["type"] = "VerifiablePresentation", ["holder"] = Go.P256Did,
            ["verifiableCredential"] = new[] { v1131 },
        });
        Rejects(() => JsonPresentation.ParseJsonPresentation(presentation, PresentationOpts.WithVCValidation()),
            "supported only as vc+sd-jwt");
    }

    [Theory] // VC-232, 233
    [InlineData("credentialSubject.name", "/credentialSubject/name")]
    [InlineData("a~b.c/d", "/a~0b/c~1d")]
    [InlineData("/a~b/c.d", "/a~b/c.d")]
    [InlineData("tên.a b", "/tên/a b")]
    [InlineData(".a", "//a")]
    [InlineData("a.", "/a/")]
    [InlineData("a..b", "/a//b")]
    public void DotPathsToPointers(string path, string pointer)
    {
        string[] input = ["", path];
        Assert.Equal([pointer], EcdsaSdCredential.DotPathsToPointers(input));
        Assert.Equal(["", path], input);
    }
}
