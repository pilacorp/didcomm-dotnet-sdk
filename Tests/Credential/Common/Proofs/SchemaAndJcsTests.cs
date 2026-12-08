using System.Net;
using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;
using Pila.CredentialSdk.DidComm.Credential.Common.Schema;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Tests.Credential.Vc;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>DI-227 to DI-241.</summary>
[Collection("ContextFetcher")]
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
    public void Keywords(string schema, bool valid) => Assert.Equal(valid, Error(Vc(), schema) == null);

    [Fact]
    public async Task WithoutALoader_FetchesByUrl_SafelyAndFollowsRefs()
    {
        // The default client refuses non-public addresses and files are never read.
        Assert.Contains("failed to validate schema",
            Record.Exception(() => CredentialSchemaValidator.Validate(Vc("""{"id":"http://127.0.0.1:9/s"}""")))!.Message);
        Assert.Contains("failed to validate schema",
            Record.Exception(() => CredentialSchemaValidator.Validate(Vc("""{"id":"file:///etc/passwd"}""")))!.Message);

        using var listener = new HttpListener();
        var port = Random.Shared.Next(20000, 60000);
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var served = Task.Run(async () =>
        {
            for (var i = 0; i < 2; i++)
            {
                var context = await listener.GetContextAsync();
                var body = Encoding.UTF8.GetBytes(context.Request.Url!.AbsolutePath == "/root"
                    ? $$"""{"properties":{"issuer":{"$ref":"http://127.0.0.1:{{port}}/string"} } }"""
                    : """{"type":"number"}""");
                context.Response.ContentType = "application/json";
                context.Response.OutputStream.Write(body);
                context.Response.Close();
            }
        });
        ContextFetcher.SetHttpClient(new HttpClient());
        try
        {
            var e = Record.Exception(() => CredentialSchemaValidator.Validate(Vc($$"""{"id":"http://127.0.0.1:{{port}}/root"}""")));
            Assert.Contains("credential validation failed", e!.Message);
        }
        finally
        {
            ContextFetcher.SetHttpClient(null);
        }
        await served;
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

        ContextFetcher.SetHttpClient(null);
        // The public default never connects to a loopback host.
        Assert.Contains("failed to validate schema", Record.Exception(() => Build(30))!.Message);
        Assert.Empty(asked);

        // The default client itself, allowed to reach the stub.
        ContextFetcher.SetHttpClient(ContextFetcher.CreatePublicOnlyClient(_ => true));
        try
        {
            var credential = Build(30);
            credential.AddProofByProvider(VcFixture.P256);
            credential.Verify(VcFixture.WithResolver, validate);
            Assert.Contains("credential validation failed", Record.Exception(() => Build(-1))!.Message);
            await served;
            Assert.Equal(["/schema", "/schema", "/schema"], asked);
        }
        finally
        {
            ContextFetcher.SetHttpClient(null);
        }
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
