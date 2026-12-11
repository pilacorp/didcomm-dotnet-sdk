using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Pila.CredentialSdk.DidComm.Credential.Common.Schema;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// go-schema-cases.json: credentials and schemas run through gojsonschema v1.2.0 as the Go SDK main (efc0bc9) uses
/// it (vc validateCredential); "result" is what it said: valid, invalid, or error (the schema itself is refused).
/// They cover pattern, patternProperties and format: regex (RE2, not .NET regex), $schema picking the draft, and
/// format date and date-time. SCHEMA_CASES points at a larger file of the same shape.
/// </summary>
public class SchemaGoDifferentialTests
{
    private sealed record Case(string name, string schema, string instance, string result);

    private static string Run(Case c)
    {
        var credential = JsonSerializer.Deserialize<Dictionary<string, object>>(c.instance)!;
        try
        {
            CredentialSchemaValidator.Validate(credential, _ => Encoding.UTF8.GetBytes(c.schema));
            return "valid";
        }
        catch (InvalidOperationException e)
        {
            return e.Message.StartsWith("credential validation failed") ? "invalid" : "error";
        }
    }

    [Fact]
    public void Verdicts_MatchGo()
    {
        var path = Environment.GetEnvironmentVariable("SCHEMA_CASES")
            ?? Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-schema-cases.json");
        var cases = JsonSerializer.Deserialize<List<Case>>(File.ReadAllText(path))!;
        Assert.True(cases.Count > 100);
        var wrong = cases.Select(c => (c, got: Run(c))).Where(x => x.got != x.c.result)
            .Select(x => $"{x.c.name}: Go {x.c.result}, .NET {x.got}").ToList();
        Assert.True(wrong.Count == 0, $"{wrong.Count} of {cases.Count} differ:\n" + string.Join("\n", wrong.Take(60)));
    }

    // The rows of the review, one each, with what Go main printed: a schema for the credentialSubject member "v".
    internal static string Verdict(string schemaForV, string valueJson, string? dollarSchema = null)
    {
        var root = new JsonObject
        {
            ["properties"] = new JsonObject
            {
                ["credentialSubject"] = new JsonObject { ["properties"] = new JsonObject { ["v"] = JsonNode.Parse(schemaForV) } },
            },
        };
        if (dollarSchema != null) root["$schema"] = dollarSchema;
        var instance = new JsonObject
        {
            ["@context"] = new JsonArray("https://www.w3.org/ns/credentials/v2"),
            ["type"] = new JsonArray("VerifiableCredential"),
            ["issuer"] = "did:example:i",
            ["credentialSchema"] = new JsonObject { ["id"] = "https://example.org/s" },
            ["credentialSubject"] = new JsonObject { ["v"] = JsonNode.Parse(valueJson) },
        };
        return Run(new Case("row", root.ToJsonString(), instance.ToJsonString(), ""));
    }

    [Theory]
    [InlineData(@"{""pattern"":""^[a-z]+$""}", @"""abc\n""", "invalid")] // $ is end of text in Go, not before a final newline
    [InlineData(@"{""pattern"":""^[a-z]+$""}", @"""abc""", "valid")]
    [InlineData(@"{""pattern"":""(?=a)a""}", @"""a""", "error")]
    [InlineData(@"{""pattern"":""(a)\\1""}", @"""aa""", "error")]
    [InlineData(@"{""pattern"":""a\\Z""}", @"""a""", "error")]
    [InlineData(@"{""patternProperties"":{""(?=a)a"":{""type"":""string""}}}", @"{""a"":""x""}", "error")]
    [InlineData(@"{""pattern"":""\\pL""}", @"""é""", "valid")]
    [InlineData(@"{""pattern"":""(?P<n>a)""}", @"""a""", "valid")]
    [InlineData(@"{""pattern"":""^[[:alpha:]]+$""}", @"""abc""", "valid")]
    [InlineData(@"{""format"":""regex""}", @"""\\pL""", "valid")]
    [InlineData(@"{""format"":""regex""}", @"""(?=a)""", "invalid")]
    [InlineData(@"{""format"":""date""}", @"""0000-01-01""", "valid")]
    [InlineData(@"{""format"":""date""}", @"""0000-02-29""", "valid")]
    [InlineData(@"{""format"":""date""}", @"""0001-02-29""", "invalid")]
    [InlineData(@"{""format"":""date-time""}", @"""0000-01-01""", "valid")]
    public void ReviewRows(string schemaForV, string valueJson, string expected) =>
        Assert.Equal(expected, Verdict(schemaForV, valueJson));

    // const and contains are from draft 6, if/then/else from draft 7; other or no $schema is all of them.
    [Theory]
    [InlineData("http://json-schema.org/draft-04/schema#", @"{""const"":""y""}", "valid")]
    [InlineData("http://json-schema.org/draft-06/schema#", @"{""const"":""y""}", "invalid")]
    [InlineData("http://json-schema.org/draft-07/schema#", @"{""const"":""y""}", "invalid")]
    [InlineData("http://json-schema.org/draft-04/schema#", @"{""pattern"":""^a""}", "invalid")]
    [InlineData("http://json-schema.org/draft-06/schema#", @"{""if"":{""const"":""x""},""then"":{""const"":""y""}}", "valid")]
    [InlineData("http://json-schema.org/draft-07/schema#", @"{""if"":{""const"":""x""},""then"":{""const"":""y""}}", "invalid")]
    [InlineData("http://example.org/other", @"{""if"":{""const"":""x""},""then"":{""const"":""y""}}", "invalid")]
    public void SchemaKeywordPicksTheDraft(string dollarSchema, string schemaForV, string expected) =>
        Assert.Equal(expected, Verdict(schemaForV, @"""x""", dollarSchema));
}
