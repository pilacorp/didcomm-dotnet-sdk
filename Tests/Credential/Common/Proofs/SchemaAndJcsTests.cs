using System.Net;
using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Schema;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Tests.Credential.Vc;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>DI-227 to DI-241.</summary>
[Collection("ContextFetcher")] // a loader's $ref goes through ContextFetcher, whose client other tests swap
public class SchemaAndJcsTests
{
    private static Dictionary<string, object> Vc(string schema = """{"id":"https://schema.example/1","type":"JsonSchema"}""", string subject = """{"id":"did:a:s","age":5}""") =>
        JsonSerializer.Deserialize<Dictionary<string, object>>(
            $$"""{"@context":["urn:c"],"type":["VerifiableCredential"],"issuer":"did:a:i","credentialSchema":{{schema}},"credentialSubject":{{subject}}}""")!;

    private static string? Error(Dictionary<string, object> vc, string schema) =>
        Record.Exception(() => CredentialSchemaValidator.Validate(vc, _ => Encoding.UTF8.GetBytes(schema)))?.Message;

    [Theory]
    [InlineData("credentialSchema")]
    [InlineData("@context")]
    [InlineData("type")]
    [InlineData("issuer")]
    [InlineData("credentialSubject")]
    public void RequiresTheMembers(string member)
    {
        foreach (var empty in new string?[] { null, "null", "\"\"", "[]", "{}" })
        {
            var vc = Vc();
            if (empty == null) vc.Remove(member);
            else vc[member] = JsonDocument.Parse(empty).RootElement;
            Assert.Equal($"{member} is required", Error(vc, "{}"));
        }
    }

    [Theory]
    [InlineData("""{"type":"JsonSchema"}""", "credentialSchema.id is required")]
    [InlineData("""{"id":""}""", "must be a non-empty string")]
    [InlineData("""{"id":5}""", "must be a non-empty string")]
    [InlineData("\"https://schema.example/1\"", "not an object")]
    public void RequiresASchemaId(string entry, string message) => Assert.Contains(message, Error(Vc(entry), "{}"));

    [Fact]
    public void ValidatesTheWholeCredential_WithEverySchema()
    {
        var ids = new List<string>();
        CredentialSchemaValidator.Validate(Vc("""[{"id":"urn:s:1"},{"id":"urn:s:2"}]"""), id =>
        {
            ids.Add(id);
            return "{\"type\":\"object\"}"u8.ToArray();
        });
        Assert.Equal(new[] { "urn:s:1", "urn:s:2" }, ids);
        Assert.Contains("schema is empty", Error(Vc(), ""));
        Assert.Contains("credential validation failed", Error(Vc(), """{"required":["nope"]}"""));
        Assert.Contains("failed to validate schema", Error(Vc(), "{"));
        var second = 0;
        Assert.ThrowsAny<InvalidOperationException>(() => CredentialSchemaValidator.Validate(
            Vc("""[{"id":"urn:s:1"},{"id":"urn:s:2"}]"""),
            _ => Encoding.UTF8.GetBytes(++second == 1 ? "{}" : "false")));
    }

    // The draft 4 to 7 keyword mix gojsonschema accepts, formats asserted.
    [Theory]
    [InlineData("""{"properties":{"credentialSubject":{"properties":{"age":{"type":"integer","minimum":0}}}}}""", true)]
    [InlineData("""{"properties":{"credentialSubject":{"properties":{"age":{"type":"string"}}}}}""", false)]
    [InlineData("""{"properties":{"credentialSubject":{"properties":{"age":{"minimum":6}}}}}""", false)]
    [InlineData("""{"$schema":"http://json-schema.org/draft-04/schema#","properties":{"credentialSubject":{"properties":{"age":{"minimum":5,"exclusiveMinimum":true}}}}}""", false)]
    [InlineData("""{"$schema":"http://json-schema.org/draft-04/schema#","properties":{"credentialSubject":{"properties":{"age":{"maximum":5,"exclusiveMaximum":false}}}}}""", true)]
    [InlineData("""{"properties":{"issuer":{"const":"did:a:i"}}}""", true)]
    [InlineData("""{"properties":{"issuer":{"const":"did:a:x"}}}""", false)]
    [InlineData("""{"properties":{"issuer":{"format":"email"}}}""", false)]
    [InlineData("""{"definitions":{"s":{"type":"string"}},"properties":{"issuer":{"$ref":"#/definitions/s"}}}""", true)]
    [InlineData("""{"definitions":{"s":{"type":"number"}},"properties":{"issuer":{"$ref":"#/definitions/s"}}}""", false)]
    // Decisions printed by Go for the same schemas.
    [InlineData("""{"allOf":[]}""", true)]
    [InlineData("""{"anyOf":[],"oneOf":[],"enum":[],"type":[]}""", true)]
    [InlineData("""{"properties":{"issuer":{"allOf":[]}}}""", true)]
    [InlineData("""{"allOf":[],"required":["zz"]}""", false)]
    [InlineData("""{"required":["issuer","issuer"]}""", false)]
    [InlineData("""{"enum":[1,1]}""", false)]
    [InlineData("""{"allOf":{}}""", false)]
    public void Keywords(string schema, bool valid) => Assert.Equal(valid, Error(Vc(), schema) == null);

    // Expected values printed by Go (gojsonschema.NewReferenceLoader) for the same files: the result for {a} and {b}.
    [Theory]
    [InlineData("file://{D}/s.json", "a")]
    [InlineData("file:///{D}/s.json", "a")]
    [InlineData("FILE://{D}/s.json", "a")]
    [InlineData("file://{D}/s.json#", "a")]
    [InlineData("file://{D}/s.json#abc", "a")]
    [InlineData("file://{D}/s.json#/definitions/d", "b")]
    [InlineData("file://{D}/s.json#/definitions/r", "b")]
    [InlineData("file://{D}/s.json#/definitions/nope", "")]
    [InlineData("file://{D}/a b.json", "a")]
    [InlineData("file://{D}/a%20b.json", "a")]
    [InlineData("file://{D}/plus+.json", "b")]
    [InlineData("file://{D}/plus%2B.json", "a")]
    [InlineData("file://{D}/trailing.json", "a")]
    [InlineData("file://{D}/dup.json", "a")]
    [InlineData("file://{D}/rel.json", "b")]
    [InlineData("file://{D}/abs.json", "b")]
    [InlineData("file:{D}/s.json", "")]
    [InlineData("{D}/s.json", "")]
    [InlineData("s.json", "")]
    [InlineData("file://localhost{D}/s.json", "")]
    [InlineData("file://{D}/s.json?x=1", "")]
    [InlineData("file://{D}/missing.json", "")]
    [InlineData("file://{D}", "")]
    [InlineData("file://{D}/secret.env", "")]
    public void WithoutALoader_LoadsByReference(string reference, string accepts)
    {
        var dir = Directory.CreateTempSubdirectory("schema").FullName;
        void Put(string name, string text) => File.WriteAllText(Path.Combine(dir, name), text);
        const string schema = """{"required":["a"],"definitions":{"d":{"required":["b"]},"r":{"$ref":"#/definitions/d"}}}""";
        Put("s.json", schema);
        Put("a b.json", schema);
        Put("plus+.json", schema);
        Put("plus .json", """{"required":["b"]}""");
        Put("defs.json", """{"required":["b"]}""");
        Put("trailing.json", """{"required":["a"]} garbage""");
        Put("dup.json", """{"required":["b"],"required":["a"]}""");
        Put("rel.json", """{"allOf":[{"$ref":"defs.json"}]}""");
        Put("abs.json", $$"""{"allOf":[{"$ref":"file://{{dir}}/defs.json"}]}""");
        Put("secret.env", "SECRETTOKEN=abc");
        try
        {
            var got = "";
            foreach (var member in new[] { "a", "b" })
            {
                var vc = Vc(JsonSerializer.Serialize(new { id = reference.Replace("{D}", dir) }));
                vc[member] = 1;
                var error = Record.Exception(() => CredentialSchemaValidator.Validate(vc));
                if (error == null) got += member;
                else
                {
                    // nothing read from a file is repeated
                    Assert.Null(error.InnerException);
                    Assert.DoesNotContain("SECRET", error.Message);
                    Assert.DoesNotContain("'S'", error.Message);
                    Assert.DoesNotContain("Required properties", error.Message);
                }
            }
            Assert.Equal(accepts, got);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void WithoutALoader_FetchesAnyHost_ALoadersRefsAreReadAsGoReadsThem_UnlessPublicOnly()
    {
        using var stub = new LoopbackRedirects(path => path switch
        {
            "/moved" => (302, "/root", ""),
            "/root" => (200, null, """{"properties":{"issuer":{"$ref":"string"}}}"""),
            _ => (200, null, """{"type":"number"}"""),
        });
        var e = Record.Exception(() => CredentialSchemaValidator.Validate(Vc($$"""{"id":"{{stub.Url}}/moved"}""")));
        Assert.StartsWith("credential validation failed", e!.Message);
        Assert.Equal(new[] { "/moved", "/root", "/string" }, stub.Paths);

        // A $ref in a loader's schema is read as Go reads it: a loopback host and a file are both read ...
        var file = Path.GetTempFileName();
        try
        {
            File.WriteAllText(file, """{"type":"string"}""");
            Assert.Null(Error(Vc(), "{\"properties\":{\"issuer\":{\"$ref\":\"file://" + file + "\"}}}"));
        }
        finally
        {
            File.Delete(file);
        }
        Assert.StartsWith("credential validation failed", Error(Vc(), "{\"properties\":{\"issuer\":{\"$ref\":\"" + stub.Url + "/string\"}}}"));
        Assert.Equal(4, stub.Paths.Count);

        // ... unless the caller asks for public http(s) only.
        foreach (var target in new[] { stub.Url + "/string", "file:///etc/passwd" })
        {
            var schema = "{\"properties\":{\"issuer\":{\"$ref\":\"" + target + "\"}}}";
            var restricted = Record.Exception(() => CredentialSchemaValidator.Validate(Vc(), _ => Encoding.UTF8.GetBytes(schema), publicRefsOnly: true))?.Message;
            Assert.StartsWith("failed to validate schema", restricted);
        }
        Assert.Equal(4, stub.Paths.Count);
    }

    // VC-063 (Go TestCreateJWTCredentialWithValidateSchema): only WithSchemaValidation, no custom loader.
    [Fact]
    public async Task DefaultFetchValidatesAtBuildAndAtVerify()
    {
        using var listener = new HttpListener();
        var port = Random.Shared.Next(20000, 60000);
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var asked = new List<string>();
        var served = Task.Run(async () =>
        {
            while (asked.Count < 3)
            {
                var context = await listener.GetContextAsync();
                asked.Add(context.Request.Url!.AbsolutePath);
                context.Response.ContentType = "application/json";
                context.Response.OutputStream.Write(
                    """{"properties":{"credentialSubject":{"required":["age"],"properties":{"age":{"minimum":0}}}}}"""u8);
                context.Response.Close();
            }
        });

        CredentialContents WithAge(int age)
        {
            var contents = VcFixture.Contents();
            contents.Subject[0].CustomFields["age"] = age;
            contents.Schemas = [new Schema { Id = $"http://127.0.0.1:{port}/schema", Type = "JsonSchema" }];
            return contents;
        }
        var validate = CredentialOpts.WithSchemaValidation();
        JwtCredential Build(int age) => JwtCredential.NewJwtCredential(WithAge(age), VcFixture.WithResolver, validate);

        var credential = Build(30);
        credential.AddProofByProvider(VcFixture.P256);
        credential.Verify(VcFixture.WithResolver, validate);
        Assert.Contains("credential validation failed", Record.Exception(() => Build(-1))!.Message);
        await served;
        Assert.Equal(["/schema", "/schema", "/schema"], asked);
    }

    private static string C(string json) => Encoding.UTF8.GetString(Rfc8785.Transform(Encoding.UTF8.GetBytes(json)));

    [Fact]
    public void Jcs_Leftovers()
    {
        Assert.Equal("{\"a\":\"x\",\"b\":1}", C("{\"b\": 1.0, \"a\": \"x\"}"));
        foreach (var bad in new[] { "{\"a\":\"\\q\"}", "{\"a\":\"\u0001\"}", "{\"a\":\"\\ud800x\"}", "{é:1}", "{\"a\":}", "{\"a\":NaN}" })
        {
            Assert.Throws<InvalidOperationException>(() => C(bad));
        }
        Assert.Equal("1e+30", Rfc8785.NumberToJson(1e30));
        Assert.Throws<InvalidOperationException>(() => Rfc8785.NumberToJson(double.NaN));
        Assert.Throws<InvalidOperationException>(() => Rfc8785.NumberToJson(double.PositiveInfinity));
    }
}
