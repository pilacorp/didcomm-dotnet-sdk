using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.SdJwt;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Vc.VcFixture;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;
using Parser = Pila.CredentialSdk.DidComm.Credential.Vc.Credential;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>Module 1 cases VC-001 to VC-096: contents, parsing, field readers, options, schema, time, status.</summary>
public class VcContentAndOptionTests
{
    private static string Built(CredentialContents c) =>
        Encoding.UTF8.GetString(JsonCredential.NewJsonCredential(c).GetContents());

    private static JsonElement Doc(CredentialContents c) => JsonDocument.Parse(Built(c)).RootElement;

    // ---- VC-001 to VC-016 ------------------------------------------------

    [Fact]
    public void Contents_RequireTheDataModelProperties() // VC-001, 002, 003
    {
        Rejects(() => JsonCredential.NewJsonCredential(new CredentialContents()), "at least one of: context, ID, or issuer");
        var missing = new (string, Action<CredentialContents>)[]
        {
            ("@context", c => c.Context = []),
            ("type", c => c.Types = []),
            ("issuer", c => c.Issuer = ""),
            ("credentialSubject", c => c.Subject = []),
        };
        foreach (var (name, remove) in missing)
        {
            var contents = Contents();
            remove(contents);
            Rejects(() => JsonCredential.NewJsonCredential(contents), "credential is missing " + name);
        }
        Assert.False(Doc(Contents()).TryGetProperty("credentialSchema", out _));
    }

    // As Go: an empty Subject builds a JSON or JWT credential (parsing the JSON one then refuses it), not a JOSE one.
    [Fact]
    public void Contents_AnEmptySubjectBuildsAsInGo() // VC-002
    {
        var contents = Contents();
        contents.Subject = [new Subject()];
        var json = VcFixture.SignedJson(contents);
        var text = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(json.Serialize());
        Rejects(() => JsonCredential.ParseJsonCredential(text), "credential is missing credentialSubject");
        var jwt = (string)VcFixture.SignedJwt(contents).Serialize();
        JwtCredential.ParseJwtCredential(jwt, VcFixture.WithResolver, CredentialOpts.WithVerifyProof());
        Assert.ThrowsAny<Exception>(() => JoseCredential.NewJoseCredential(contents, VcFixture.WithResolver));
    }

    [Theory] // VC-004, 005
    [InlineData("null")]
    [InlineData("\"\"")]
    [InlineData("5")]
    [InlineData("{\"@context\":\"x\"}")]
    [InlineData("{\"\":\"x\"}")]
    [InlineData("{\"a\":\"\"}")]
    public void Contents_RefuseBadContextEntries(string entry)
    {
        var contents = Contents();
        contents.Context = [V2, JsonDocument.Parse(entry).RootElement.Clone()];
        Rejects(() => JsonCredential.NewJsonCredential(contents), "invalid @context");
    }

    [Fact]
    public void Contents_OneIsAValue_SeveralAreAnArray() // VC-006, 007, 008, 009, 011, 012, 013, 014
    {
        var one = Contents();
        one.Subject[0].CustomFields["id"] = "overridden";
        one.CredentialStatus = [new Status { Type = "T" }];
        one.Schemas = [new Schema()];
        one.TermsOfUse = [new TermsOfUse { Type = "P" }];
        var d = Doc(one);
        Assert.Equal("VerifiableCredential", d.GetProperty("type").GetString());
        Assert.Equal("did:example:subject", d.GetProperty("credentialSubject").GetProperty("id").GetString());
        Assert.Equal("{\"type\":\"T\"}", d.GetProperty("credentialStatus").GetRawText());
        Assert.Equal("{\"id\":\"\",\"type\":\"\"}", d.GetProperty("credentialSchema").GetRawText());
        Assert.Equal("[{\"type\":\"P\"}]", d.GetProperty("termsOfUse").GetRawText());

        var many = Contents();
        many.Types = ["VerifiableCredential", "X"];
        many.Subject.Add(new Subject { Id = "did:example:two" });
        many.CredentialStatus = [new Status { Type = "T" }, new Status { Type = "U", Id = "i" }];
        many.Schemas = [new Schema { Id = "a" }, new Schema { Id = "b" }];
        many.TermsOfUse = [new TermsOfUse { Type = "P", Id = "1" }, new TermsOfUse { Type = "Q" }];
        d = Doc(many);
        foreach (var name in new[] { "type", "credentialSubject", "credentialStatus", "credentialSchema", "termsOfUse" })
        {
            Assert.Equal(2, d.GetProperty(name).GetArrayLength());
        }
        Assert.False(Doc(Contents()).TryGetProperty("termsOfUse", out _));

        var jwt = JwtCredential.NewJwtCredential(many, VcFixture.WithResolver);
        Assert.Contains("\"termsOfUse\":[{\"id\":\"1\",\"type\":\"P\"},{\"type\":\"Q\"}]",
            Encoding.UTF8.GetString(jwt.GetContents()));
    }

    [Fact]
    public void Contents_StatusAndTermsNeedAType() // VC-010, 015
    {
        var contents = Contents();
        contents.CredentialStatus = [new Status { Id = "x" }];
        Rejects(() => JsonCredential.NewJsonCredential(contents), "credentialStatus[0].type is required");
        contents = Contents();
        contents.TermsOfUse = [new TermsOfUse { Type = "P" }, new TermsOfUse()];
        Rejects(() => JsonCredential.NewJsonCredential(contents), "termsOfUse[1].type is required");
    }

    [Fact]
    public void Contents_TimesAreRfc3339WithoutFraction() // VC-016
    {
        var contents = Contents();
        contents.ValidFrom = new DateTime(2026, 1, 2, 3, 4, 5, 999, DateTimeKind.Utc);
        var d = Doc(contents);
        Assert.Equal("2026-01-02T03:04:05Z", d.GetProperty("validFrom").GetString());
        Assert.False(d.TryGetProperty("validUntil", out _));
    }

    // Go main writes a time.Time in any zone with its own offset (time.RFC3339: Z for offset 0, else +hh:mm, the
    // fraction dropped): the strings below are what its NewJSONCredential and NewJSONPresentation gave. ValidFromAt and
    // ValidUntilAt carry the offset a DateTime cannot. .NET holds offsets of whole minutes within +-14:00; Go's
    // FixedZone takes any, "+24:00" included, which a DateTimeOffset cannot hold.
    [Theory]
    [InlineData(0, "2026-01-02T03:04:05Z", "2030-12-31T23:59:59Z")]
    [InlineData(60, "2026-01-02T03:04:05+01:00", "2030-12-31T23:59:59-01:00")]
    [InlineData(-60, "2026-01-02T03:04:05-01:00", "2030-12-31T23:59:59+01:00")]
    [InlineData(420, "2026-01-02T03:04:05+07:00", "2030-12-31T23:59:59-07:00")]
    [InlineData(-720, "2026-01-02T03:04:05-12:00", "2030-12-31T23:59:59+12:00")]
    [InlineData(840, "2026-01-02T03:04:05+14:00", "2030-12-31T23:59:59-14:00")]
    [InlineData(330, "2026-01-02T03:04:05+05:30", "2030-12-31T23:59:59-05:30")]
    [InlineData(345, "2026-01-02T03:04:05+05:45", "2030-12-31T23:59:59-05:45")]
    [InlineData(-570, "2026-01-02T03:04:05-09:30", "2030-12-31T23:59:59+09:30")]
    public void Contents_TimesKeepTheirOwnOffset_AsGo(int offsetMinutes, string validFrom, string validUntil)
    {
        var from = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.FromMinutes(offsetMinutes)).AddTicks(6);
        var until = new DateTimeOffset(2030, 12, 31, 23, 59, 59, TimeSpan.FromMinutes(-offsetMinutes));

        var contents = Contents();
        contents.ValidFromAt = from;
        contents.ValidUntilAt = until;
        var d = Doc(contents);
        Assert.Equal(validFrom, d.GetProperty("validFrom").GetString());
        Assert.Equal(validUntil, d.GetProperty("validUntil").GetString());

        // The DateTimeOffset wins over the DateTime.
        contents.ValidFrom = new DateTime(1999, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        Assert.Equal(validFrom, Doc(contents).GetProperty("validFrom").GetString());

        var presentation = new Pila.CredentialSdk.DidComm.Credential.Vp.PresentationContents
        {
            Context = [V2], Types = ["VerifiablePresentation"], Holder = "did:ex:h", ValidFromAt = from, ValidUntilAt = until,
        };
        var vp = JsonDocument.Parse(Pila.CredentialSdk.DidComm.Credential.Vp.JsonPresentation.NewJsonPresentation(presentation).GetContents()).RootElement;
        Assert.Equal(validFrom, vp.GetProperty("validFrom").GetString());
        Assert.Equal(validUntil, vp.GetProperty("validUntil").GetString());
    }

    // Go: the zero time omits the member in whatever zone it is shown in.
    [Fact]
    public void Contents_ZeroTimeInAnyZone_IsOmitted_AsGo()
    {
        var contents = Contents();
        contents.ValidFromAt = new DateTimeOffset(1, 1, 1, 1, 0, 0, TimeSpan.FromHours(1));
        Assert.False(Doc(contents).TryGetProperty("validFrom", out _));
    }

    // VC-018, 019: an undeclared term of use type is signed as a relative IRI, not rejected.
    [Theory]
    [InlineData(true, "<http://example.org/MyPolicy>")]
    [InlineData(false, "<MyPolicy>")]
    public void TermsOfUseType_CanonicalizesAsDeclared(bool vocab, string iri)
    {
        var context = vocab ? "[\"" + V2 + "\",{\"@vocab\":\"http://example.org/\"}]" : "[\"" + V2 + "\"]";
        // Go's test uses the legacy canonicalizer, which does not run in safe mode.
        var contents = Contents();
        contents.Context = vocab ? [V2, new Dictionary<string, object> { ["@vocab"] = "http://example.org/" }] : [V2];
        contents.Subject = [new Subject { Id = "did:example:s" }];
        contents.TermsOfUse = [new TermsOfUse { Type = "MyPolicy" }];
        var document = JsonSerializer.Deserialize<Dictionary<string, object?>>(
            JsonCredential.NewJsonCredential(contents).GetContents())!;
        Assert.Contains(iri, Encoding.UTF8.GetString(
            Pila.CredentialSdk.DidComm.Credential.Common.Crypto.Canonicalizer.CanonicalizeDocument(document)));
    }

    // ---- VC-021 to VC-034 ------------------------------------------------

    [Fact]
    public void ParseCredential_RejectsWhatIsNoCredential() // VC-021, 022, 023, 034
    {
        Rejects(() => Parser.ParseCredential([]), "JSON string is empty");
        foreach (var bad in new[] { "{invalid}", "abc", "a.b", "[1]" })
        {
            Rejects(() => Parser.ParseCredential(Encoding.UTF8.GetBytes(bad)), "failed to parse credential");
        }
        Rejects(() => Parser.ParseCredential("{}"u8.ToArray()), "credential is missing");
        Rejects(() => JsonCredential.ParseJsonCredential("[]"u8.ToArray()), "invalid JSON format");
    }

    [Fact]
    public void ParseCredential_DetectsTheFormat() // VC-024 to 028
    {
        var json = Parser.ParseCredential(Encoding.UTF8.GetBytes(
            "{\"@context\":[\"" + V1 + "\"],\"type\":\"VerifiableCredential\",\"issuer\":\"did:a:b\",\"credentialSubject\":{\"id\":\"x\"},\"extra\":1,\"proof\":{\"type\":\"Unknown\"}}"));
        Assert.IsType<JsonCredential>(json);
        Assert.Equal(1d, Convert.ToDouble(json.ExtractField("extra")));

        var jwt = (string)SignedJwt().Serialize();
        Assert.IsType<JwtCredential>(Parser.ParseCredential(Encoding.UTF8.GetBytes(" \"" + jwt + "\" ")));
        Assert.IsType<JwtCredential>(Parser.ParseCredential(Encoding.UTF8.GetBytes("\"" + jwt + "\"\n")));
        Assert.IsType<JwtCredential>(Parser.ParseCredential(Encoding.UTF8.GetBytes(
            Token("at+jwt", new { vc = Document() }))));

        foreach (var typ in new[] { "vc+jwt", "application/vc+jwt", "vc+sd-jwt", "application/vc+sd-jwt" })
        {
            var token = Token(typ, Document()) + (typ.Contains("sd") ? "~" : "");
            Assert.Equal("JOSE", Parser.ParseCredential(Encoding.UTF8.GetBytes(token)).GetType());
        }
        Rejects(() => Parser.ParseCredential(Encoding.UTF8.GetBytes(Token("dc+sd-jwt", Document()) + "~")),
            "unsupported SD-JWT typ");
    }

    [Fact]
    public void ParseCredential_UnwrapsAnEnvelopeOnce() // VC-029 to 032
    {
        byte[] Envelope(string media, string token, string type = "EnvelopedVerifiableCredential") =>
            JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
            {
                ["@context"] = new[] { V2 }, ["type"] = new[] { type }, ["id"] = $"data:application/{media},{token}",
            });

        var jose = (string)SignedJose().Serialize();
        var parsed = Parser.ParseCredential(Envelope("vc+jwt", jose), VcFixture.WithResolver, CredentialOpts.WithVerifyProof());
        Assert.Equal(jose, parsed.Serialize());
        var sd = (string)SignedJose(opts: CredentialOpts.WithSdSelectivePaths("credentialSubject.name")).Serialize();
        Assert.Equal(sd, Parser.ParseCredential(Envelope("vc+sd-jwt", sd)).Serialize());

        Rejects(() => Parser.ParseCredential(Envelope("vc+jwt", jose, "VerifiableCredential")),
            "not EnvelopedVerifiableCredential");
        Rejects(() => Parser.ParseCredential(Envelope("vc+jwt", (string)SignedJwt().Serialize())), "invalid typ header");
    }

    [Fact]
    public void ParseCredentialWithValidation_ChecksSchemaAndProof() // VC-033
    {
        Rejects(() => Parser.ParseCredentialWithValidation(JsonSerializer.SerializeToUtf8Bytes(SignedJson().Serialize())),
            "credentialSchema is required");
    }

    // ---- VC-035 to VC-047 ------------------------------------------------

    [Fact]
    public void ExtractField_WalksObjectsOnly() // VC-035, 036, 037, 038, 039
    {
        var contents = Contents();
        contents.Subject[0].CustomFields["list"] = new[] { new Dictionary<string, object> { ["a"] = 1 } };
        contents.Subject[0].CustomFields["nested"] = new Dictionary<string, object> { ["a"] = "b" };
        ICredential[] credentials = [SignedJson(contents), SignedJwt(contents), SignedJose(contents)];
        foreach (var credential in credentials)
        {
            Assert.Equal("b", credential.ExtractField("credentialSubject.nested.a")); // constructor-built too
            Assert.Equal("urn:uuid:1", credential.ExtractField("id"));
            foreach (var missing in new[] { "credentialSubject.list[0]", "credentialSubject.list.a", "nope", "", "id.x" })
            {
                Assert.Null(credential.ExtractField(missing));
            }
            Assert.StartsWith("{\"@context\"", Encoding.UTF8.GetString(credential.GetContents()));
        }
        Assert.Equal(["JSON", "JWT", "JOSE"], credentials.Select(c => c.GetType()));
        Assert.Equal("JSON", EcdsaSdCredential.NewEcdsaSdCredential(contents).GetType());
    }

    [Theory] // VC-040, 041
    [InlineData("\"did:a:b\"", "did:a:b")]
    [InlineData("{\"id\":\"did:a:b\"}", "did:a:b")]
    [InlineData("{\"name\":\"x\"}", null)]
    [InlineData("\"\"", null)]
    [InlineData("null", null)]
    public void Issuer_IsAStringOrAnObjectWithId(string issuer, string? want) =>
        Assert.Equal(want, Pila.CredentialSdk.DidComm.Credential.Common.JsonMap.JsonMap.DidFromField(
            JsonDocument.Parse(issuer).RootElement));

    [Fact]
    public void SubjectFromJson_SplitsTheId() // VC-042, 043
    {
        var subject = Subject.FromJson(new Dictionary<string, object> { ["id"] = "did:a:b", ["name"] = "x" });
        Assert.Equal("did:a:b", subject.Id);
        Assert.Equal("name", Assert.Single(subject.CustomFields).Key);
        Rejects(() => Subject.FromJson(new Dictionary<string, object> { ["id"] = 5 }), "field \"id\" must be a string");
    }

    [Fact] // an integer beyond 2^53 is written as given, as Go writes an int64
    public void Contents_KeepLargeIntegers()
    {
        var contents = Contents();
        contents.Subject[0].CustomFields["n"] = 9007199254740993L;
        Assert.Contains("\"n\":9007199254740993", Built(contents));
        Assert.Contains("\"n\":9007199254740993", Encoding.UTF8.GetString(
            JoseCredential.NewJoseCredential(contents, VcFixture.WithResolver).GetContents()));
    }

    // ---- VC-048 to VC-062 ------------------------------------------------

    [Fact]
    public void Options_Defaults() // VC-048, 049, 050
    {
        var o = Parser.GetOptions();
        Assert.False(o.IsValidateSchema || o.IsVerifyProof || o.IsCheckExpiration || o.IsCheckRevocation);
        Assert.Null(o.Resolver);
        Assert.Equal(CredentialConfig.BaseUrl, o.DidBaseUrl); // global: other tests call Init
        Assert.Equal("", o.VerificationMethodKey);
        o = Parser.GetOptions(CredentialOpts.WithResolver(null!), CredentialOpts.WithBaseUrl("http://x"),
            CredentialOpts.WithVerificationMethodKey("key-2"), CredentialOpts.WithVerificationMethodKey(""));
        Assert.Null(o.Resolver); // the HTTP resolver is built when needed
        Assert.Equal("http://x", o.DidBaseUrl);
        Assert.Equal("key-2", o.VerificationMethodKey);
    }

    [Fact]
    public void Constructors_RunTheChecksAndIgnoreTheKeyOption() // VC-051, 052, 054
    {
        // Nothing is signed yet, so asking a constructor to verify fails.
        Rejects(() => JsonCredential.NewJsonCredential(Contents(), VcFixture.WithResolver, CredentialOpts.WithVerifyProof()),
            "no proof");
        Rejects(() => JwtCredential.NewJwtCredential(Contents(), VcFixture.WithResolver, CredentialOpts.WithVerifyProof()),
            "not signed");
        JsonCredential.NewJsonCredential(Contents(), CredentialOpts.WithVerificationMethodKey("nope"));
        var signed = JsonSerializer.SerializeToUtf8Bytes(SignedJson().Serialize());
        JsonCredential.ParseJsonCredential(signed, CredentialOpts.WithVerificationMethodKey("nope"));
        Rejects(() => SignedJson().Verify(VcFixture.WithResolver, CredentialOpts.WithSchemaValidation()), "credentialSchema");
    }

    [Fact]
    public void Checks_RunBeforeExpiry() // VC-053
    {
        var contents = Contents();
        contents.ValidUntil = new DateTime(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var c = JsonCredential.NewJsonCredential(contents);
        Rejects(() => c.Verify(VcFixture.WithResolver, CredentialOpts.WithCheckExpiration()), "no proof");
    }

    [Fact]
    public void Signing_StripsVerifyProof_AndRunsContentChecksFirst() // VC-055, 056
    {
        var verify = CredentialOpts.WithVerifyProof();
        JsonCredential.NewJsonCredential(Contents()).AddProofByProvider(P256, VcFixture.WithResolver, verify);
        JwtCredential.NewJwtCredential(Contents(), VcFixture.WithResolver).AddProofByProvider(P256, verify);
        JoseCredential.NewJoseCredential(Contents(), VcFixture.WithResolver).AddProofByProvider(P256, verify);

        var expired = Contents();
        expired.ValidUntil = new DateTime(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var untouched = new Spy();
        var check = CredentialOpts.WithCheckExpiration();
        var json = JsonCredential.NewJsonCredential(expired);
        var sd = EcdsaSdCredential.NewEcdsaSdCredential(expired);
        var jwt = JwtCredential.NewJwtCredential(expired, VcFixture.WithResolver);
        Rejects(() => json.AddProofByProvider(untouched, VcFixture.WithResolver, check), "expired");
        Rejects(() => sd.AddProofByProvider(untouched, null, VcFixture.WithResolver, check), "expired");
        Rejects(() => jwt.AddProofByProvider(untouched, check), "expired");
        Rejects(() => json.AddCustomProof(new() { Type = "X" }, check), "expired");
        Assert.Equal(0, untouched.Calls);
        Rejects(() => json.Serialize(), "must have proof");
        Assert.Equal(2, ((string)jwt.Serialize()).Split('.').Length);
    }

    private sealed class Spy : Pila.CredentialSdk.DidComm.Credential.Common.Signers.ISignerProvider
    {
        public int Calls;
        public byte[] Sign(byte[] digest) { Calls++; return P256.Sign(digest); }
    }

    [Fact]
    public void JwtSigning_RefusesBuildTimeOptions() // VC-057
    {
        var spy = new Spy();
        foreach (var option in new[]
                 {
                     CredentialOpts.WithVerificationMethodKey("key-1"), CredentialOpts.WithSdShuffle(),
                     CredentialOpts.WithSdHashAlgorithm("sha-256"), CredentialOpts.WithSdSelectivePaths("a"),
                     CredentialOpts.WithSdDisclosures(["x"]),
                     CredentialOpts.WithSdDecoyDigests(new DecoyConfig { Path = "a", Count = 1 }),
                 })
        {
            Rejects(() => JwtCredential.NewJwtCredential(Contents(), VcFixture.WithResolver).AddProofByProvider(spy, option),
                "cannot be applied when signing");
            Rejects(() => JoseCredential.NewJoseCredential(Contents(), VcFixture.WithResolver)
                .AddCustomProof(new() { Signature = new byte[64] }, option), "cannot be applied when signing");
        }
        Assert.Equal(0, spy.Calls);
    }

    [Fact]
    public void JsonAddCustomProof_RefusesTheKeyOption() // VC-058
    {
        var c = JsonCredential.NewJsonCredential(Contents());
        Rejects(() => c.AddCustomProof(new() { Type = "X" }, CredentialOpts.WithVerificationMethodKey("key-1")),
            "proof.VerificationMethod");
        Rejects(() => c.Serialize(), "must have proof");
    }

    [Fact]
    public void ASignatureIsNotReplacedSilently() // VC-059, 060
    {
        foreach (var credential in new TokenCredential[] { SignedJwt(), SignedJose() })
        {
            var hash = credential.Hash();
            Rejects(() => credential.AddProofByProvider(P256), "already signed");
            Assert.Equal(hash, credential.Hash());
            credential.AddProofByProvider(P256, CredentialOpts.WithReplaceProof());
            Assert.NotEqual(hash, credential.Hash());
            credential.Verify(VcFixture.WithResolver);
        }
    }

    [Fact]
    public void JsonLdSigning_RefusesReplaceProof_AndNullSigners() // VC-061, 062
    {
        var replace = CredentialOpts.WithReplaceProof();
        var json = JsonCredential.NewJsonCredential(Contents());
        var sd = EcdsaSdCredential.NewEcdsaSdCredential(Contents());
        Rejects(() => json.AddProofByProvider(P256, VcFixture.WithResolver, replace), "does not apply to JSON-LD");
        Rejects(() => json.AddProof(Go.P256Hex, VcFixture.WithResolver, replace), "does not apply to JSON-LD");
        Rejects(() => json.AddCustomProof(new() { Type = "X" }, replace), "does not apply to JSON-LD");
        Rejects(() => sd.AddProofByProvider(P256, null, VcFixture.WithResolver, replace), "does not apply to JSON-LD");
        Rejects(() => json.Serialize(), "must have proof");

        Assert.Throws<ArgumentNullException>(() => json.AddProofByProvider(null!, VcFixture.WithResolver));
        Assert.Throws<ArgumentNullException>(() => sd.AddProofByProvider(null!, null, VcFixture.WithResolver));
        Assert.Throws<ArgumentNullException>(() => SignedJwt().AddProofByProvider(null!));
        Assert.Throws<ArgumentNullException>(() => SignedJose().AddProofByProvider(null!));
    }

    // ---- VC-063 to VC-072 ------------------------------------------------

    private const string Schema = """
        {"type":"object","required":["credentialSubject"],"properties":{"credentialSubject":
          {"type":"object","required":["age"],"properties":{"age":{"type":"number","minimum":0}}}}}
        """;

    private static CredentialOpt[] SchemaOpts(string schema = Schema) =>
    [
        CredentialOpts.WithSchemaValidation(), CredentialOpts.WithSchemaLoader(_ => Encoding.UTF8.GetBytes(schema)),
        VcFixture.WithResolver,
    ];

    private static CredentialContents WithSchema(object? age = null, params string[] ids)
    {
        var contents = Contents();
        if (age != null) contents.Subject[0].CustomFields["age"] = age;
        contents.Schemas = (ids.Length == 0 ? ["https://example.org/s"] : ids)
            .Select(id => new Schema { Id = id, Type = "JsonSchema" }).ToList();
        return contents;
    }

    [Fact] // VC-063 to 066
    public void SchemaValidation_AcceptsAValidSubject_AndRejectsABadOne()
    {
        var asked = new List<string>();
        var loader = CredentialOpts.WithSchemaLoader(id => { asked.Add(id); return Encoding.UTF8.GetBytes(Schema); });
        var signed = SignedJwt(WithSchema());
        signed.Verify(VcFixture.WithResolver, CredentialOpts.WithSchemaValidation(), loader);
        Assert.Equal(["https://example.org/s"], asked);

        foreach (var bad in new object[] { -1, "thirty" })
        {
            Rejects(() => JwtCredential.NewJwtCredential(WithSchema(bad), SchemaOpts()), "credential validation failed");
        }
        var missing = WithSchema();
        missing.Subject[0].CustomFields.Remove("age");
        Rejects(() => JwtCredential.NewJwtCredential(missing, SchemaOpts()), "credential validation failed");
        var empty = WithSchema();
        empty.Subject = [];
        Rejects(() => JwtCredential.NewJwtCredential(empty, SchemaOpts()), "missing credentialSubject");
    }

    [Fact]
    public void SchemaValidation_Errors() // VC-067 to 071
    {
        Rejects(() => JsonCredential.NewJsonCredential(WithSchema(), CredentialOpts.WithSchemaValidation(),
            CredentialOpts.WithSchemaLoader(_ => [])), "schema is empty");
        Rejects(() => JsonCredential.NewJsonCredential(WithSchema(), CredentialOpts.WithSchemaValidation(),
            CredentialOpts.WithSchemaLoader(_ => throw new InvalidOperationException("boom"))), "boom");
        Rejects(() => JsonCredential.NewJsonCredential(Contents(), SchemaOpts()), "credentialSchema is required");
        Rejects(() => JsonCredential.NewJsonCredential(WithSchema(null, ""), SchemaOpts()), "credentialSchema.id");
        Rejects(() => JsonCredential.NewJsonCredential(WithSchema(null, "a", "b"), CredentialOpts.WithSchemaValidation(),
            CredentialOpts.WithSchemaLoader(id => Encoding.UTF8.GetBytes(id == "a" ? Schema : "{\"required\":[\"nope\"]}"))),
            "credential validation failed");
    }

    [Fact]
    public void SchemaValidation_ARefInALoadersSchema_ReadsAFileAsGoDoes_UnlessPublicOnly()
    {
        var file = Path.GetTempFileName();
        try
        {
            File.WriteAllText(file, """{"required":["credentialSubject"]}""");
            var schema = "{\"allOf\":[{\"$ref\":\"file://" + file + "\"}]}";
            JwtCredential.NewJwtCredential(WithSchema(), SchemaOpts(schema));
            Rejects(() => JwtCredential.NewJwtCredential(WithSchema(), [.. SchemaOpts(schema), CredentialOpts.WithSchemaRefsPublicOnly()]),
                "failed to validate schema");
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void SchemaValidation_RunsOnTheReconstructedSdJwt() // VC-072
    {
        var sd = SignedJose(WithSchema(), opts: CredentialOpts.WithSdSelectivePaths("credentialSubject.age"));
        JoseCredential.ParseJoseCredential((string)sd.Serialize(), SchemaOpts());
        Rejects(() => JoseCredential.ParseJoseCredential((string)sd.Present([]).Serialize(), SchemaOpts()),
            "credential validation failed");
    }

    // ---- VC-073 to VC-089 ------------------------------------------------

    private static JsonCredential Window(object? from, object? until)
    {
        var document = Document();
        if (from != null) document["validFrom"] = from;
        if (until != null) document["validUntil"] = until;
        document["proof"] = new { type = "X" };
        return ParseJson(document);
    }

    private static string At(int seconds) => DateTimeOffset.UtcNow.AddSeconds(seconds).ToString("yyyy-MM-ddTHH:mm:ssK");

    private static void Check(JsonCredential c, int leeway = 0) => JsonCredential.ParseJsonCredential(
        JsonSerializer.SerializeToUtf8Bytes(c.Serialize()), CredentialOpts.WithCheckExpiration(),
        CredentialOpts.WithLeeway(TimeSpan.FromSeconds(leeway)));

    [Fact]
    public void ValidityWindow() // VC-073 to 081
    {
        Check(Window(null, null));
        Check(Window(At(-60), At(60)));
        Rejects(() => Check(Window(At(60), null)), "credential is not valid yet");
        Rejects(() => Check(Window(null, At(-60))), "credential is expired");
        Rejects(() => Check(Window("yesterday", null)), "failed to parse validFrom");
        Rejects(() => Check(Window(null, "2026-01-01")), "failed to parse validUntil");
        Rejects(() => Check(Window(5, null)), "failed to parse validFrom");
        Check(Window(At(30), At(-30)), leeway: 120);
        Rejects(() => Check(Window(At(300), null), leeway: 120), "not valid yet");
        Rejects(() => Check(Window(null, At(-300)), leeway: 120), "expired");
        Assert.Equal(TimeSpan.Zero, Parser.GetOptions(CredentialOpts.WithLeeway(TimeSpan.FromHours(-1))).Leeway);
        Window(At(60), At(-60)); // no option, no check

        var old = Document();
        old["expirationDate"] = "2000-01-01T00:00:00Z";
        old["issuanceDate"] = "2999-01-01T00:00:00Z";
        JsonCredential.ParseJsonCredential(JsonSerializer.SerializeToUtf8Bytes(old), CredentialOpts.WithCheckExpiration());
    }

    private static long Unix(int seconds) => DateTimeOffset.UtcNow.ToUnixTimeSeconds() + seconds;

    [Theory] // VC-082 to 085
    [InlineData("exp", 0, 0, "signature expired at")]
    [InlineData("exp", -120, 60, "signature expired at")]
    [InlineData("exp", -30, 60, null)]
    [InlineData("nbf", 120, 60, "not valid before")]
    [InlineData("nbf", 30, 60, null)]
    public void TimeClaims(string claim, int offset, int leeway, string? error)
    {
        var token = Token("JWT", new Dictionary<string, object> { ["vc"] = Document(), [claim] = Unix(offset) });
        var opts = new[] { CredentialOpts.WithCheckExpiration(), CredentialOpts.WithLeeway(TimeSpan.FromSeconds(leeway)) };
        if (error == null) JwtCredential.ParseJwtCredential(token, opts);
        else Rejects(() => JwtCredential.ParseJwtCredential(token, opts), error);
    }

    [Theory] // VC-084, 085
    [InlineData("\"1\"", "invalid exp")]
    [InlineData("0", "invalid exp")]
    [InlineData("-5", "invalid exp")]
    [InlineData("null", null)]
    public void TimeClaims_MustBePositiveNumbers(string exp, string? error)
    {
        var token = Token("JWT", new { vc = Document(), exp = JsonDocument.Parse(exp).RootElement });
        if (error == null) JwtCredential.ParseJwtCredential(token, CredentialOpts.WithCheckExpiration());
        else Rejects(() => JwtCredential.ParseJwtCredential(token, CredentialOpts.WithCheckExpiration()), error);
    }

    [Fact]
    public void VcJwtTimeClaims_NeedTheExpiryOption_VcJoseDoesNot() // VC-080, 086, 087, 088, 089
    {
        foreach (var claim in new[] { ("exp", -60), ("nbf", 600) })
        {
            var token = Token("JWT", new Dictionary<string, object> { ["vc"] = Document(), [claim.Item1] = Unix(claim.Item2) });
            var c = JwtCredential.ParseJwtCredential(token);
            c.Verify(VcFixture.WithResolver);
            Rejects(() => c.Verify(VcFixture.WithResolver, CredentialOpts.WithCheckExpiration()), claim.Item1);
        }

        var document = Document();
        document["exp"] = Unix(-60);
        Rejects(() => JoseCredential.ParseJoseCredential(Token("vc+jwt", document)).Verify(VcFixture.WithResolver), "expired");

        document["exp"] = Unix(600);
        document["validUntil"] = "2999-01-01T00:00:00Z";
        JoseCredential.ParseJoseCredential(Token("vc+jwt", document))
            .Verify(VcFixture.WithResolver, CredentialOpts.WithCheckExpiration());
    }

    // ---- VC-090 to VC-096 ------------------------------------------------

    private static Status Entry(string index) => new()
    {
        Type = "BitstringStatusListEntry", StatusPurpose = "revocation", StatusListIndex = index,
        StatusListCredential = "https://status.example/1",
    };

    [Fact]
    public void Revocation_SetAndClearBits() // VC-090, 091, 092
    {
        var check = CredentialOpts.WithCheckRevocation();
        foreach (var status in new object?[] { null, new Dictionary<string, object>() })
        {
            var document = Document();
            document["credentialStatus"] = status;
            JsonCredential.ParseJsonCredential(JsonSerializer.SerializeToUtf8Bytes(document), check);
        }
        JsonCredential.NewJsonCredential(Contents(), check);

        var contents = Contents();
        contents.CredentialStatus = [Entry("9")];
        // Constructor-built and parsed credentials, JSON, JWT and vc+jwt.
        Rejects(() => JsonCredential.NewJsonCredential(contents, check, StatusList(9)), "credential is revoked");
        JsonCredential.NewJsonCredential(contents, check, StatusList(8));
        var jwt = SignedJwt(contents);
        Rejects(() => jwt.Verify(VcFixture.WithResolver, check, StatusList(9)), "credential is revoked");
        jwt.Verify(VcFixture.WithResolver, check, StatusList(8));
        var jose = SignedJose(contents);
        Rejects(() => jose.Verify(VcFixture.WithResolver, check, StatusList(9)), "credential is revoked");
        jose.Verify(VcFixture.WithResolver, check, StatusList(9, "suspension"));
    }

    [Theory] // VC-093, 094, 095
    [InlineData("[{\"statusListCredential\":\"u\",\"statusListIndex\":\"1\"}]", "must be an object")]
    [InlineData("\"x\"", "must be an object")]
    [InlineData("{\"statusListIndex\":\"1\"}", "statusListCredential")]
    [InlineData("{\"statusListCredential\":\"\",\"statusListIndex\":\"1\"}", "statusListCredential")]
    [InlineData("{\"statusListCredential\":\"u\"}", "statusListIndex")]
    [InlineData("{\"statusListCredential\":\"u\",\"statusListIndex\":1}", "statusListIndex")]
    [InlineData("{\"statusListCredential\":\"u\",\"statusListIndex\":\"1.5\"}", "invalid credentialStatus.statusListIndex")]
    [InlineData("{\"statusListCredential\":\"u\",\"statusListIndex\":\" 1\"}", "invalid credentialStatus.statusListIndex")]
    public void Revocation_MalformedStatus(string status, string error)
    {
        var document = Document();
        document["credentialStatus"] = JsonDocument.Parse(status).RootElement;
        Rejects(() => JsonCredential.ParseJsonCredential(JsonSerializer.SerializeToUtf8Bytes(document),
            CredentialOpts.WithCheckRevocation(), StatusList(0)), error);
    }

    [Fact]
    public void Revocation_FailsClosed() // VC-096
    {
        var contents = Contents();
        contents.CredentialStatus = [Entry("1")];
        var down = CredentialOpts.WithStatusListClient(
            new Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus.StatusListClient(
                _ => throw new HttpRequestException("down")));
        Rejects(() => JsonCredential.NewJsonCredential(contents, CredentialOpts.WithCheckRevocation(), down),
            "failed to check revocation");
    }
}
