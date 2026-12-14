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

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // exact numbers (see Rat): every number decided here, whether or not the library could
    public void Verdicts_MatchGo(bool exactNumbers)
    {
        CredentialSchemaValidator.ForceExactNumbers = exactNumbers;
        try
        {
            VerdictsMatchGo();
        }
        finally
        {
            CredentialSchemaValidator.ForceExactNumbers = false;
        }
    }

    private static void VerdictsMatchGo()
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
        return Run(new Case("row", root.ToJsonString(), Instance(valueJson, "https://example.org/s"), ""));
    }

    private static string Instance(string valueJson, string schemaId) => new JsonObject
    {
        ["@context"] = new JsonArray("https://www.w3.org/ns/credentials/v2"),
        ["type"] = new JsonArray("VerifiableCredential"),
        ["issuer"] = "did:example:i",
        ["credentialSchema"] = new JsonObject { ["id"] = schemaId },
        ["credentialSubject"] = new JsonObject { ["v"] = JsonNode.Parse(valueJson) },
    }.ToJsonString();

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

    // JSON in the rows below is written with ' for ", which no pattern here uses.
    private static string J(string singleQuoted) => singleQuoted.Replace('\'', '"');

    // $ref targets under $defs or any other key (not only definitions): Go parses a target when the $ref reaches it,
    // so it is read as Go reads it, and what no $ref reaches is not parsed at all. What Go main printed for each row.
    [Theory]
    [InlineData("{'$ref':'#/$defs/x'}", "{'$defs':{'x':{'pattern':'^[a-z]+$'}}}", "'abc\\n'", "invalid")]
    [InlineData("{'$ref':'#/$defs/x'}", "{'$defs':{'x':{'pattern':'^[a-z]+$'}}}", "'abc'", "valid")]
    [InlineData("{'$ref':'#/$defs/x'}", "{'$defs':{'x':{'pattern':'\\\\pL'}}}", "'é'", "valid")]
    [InlineData("{'$ref':'#/$defs/x'}", "{'$defs':{'x':{'pattern':'(?=a)a'}}}", "'a'", "error")]
    [InlineData("{'$ref':'#/$defs/x'}", "{'$defs':{'x':{'format':'date'}}}", "'0000-01-01'", "valid")]
    [InlineData("{'$ref':'#/foo/x'}", "{'foo':{'x':{'pattern':'^[a-z]+$'}}}", "'abc\\n'", "invalid")]
    [InlineData("{'$ref':'#/$defs/x'}", "{'$defs':{'x':{'pattern':'['}}}", "'a'", "error")]
    [InlineData("{'$ref':'#/$defs/x'}", "{'$defs':{'x':{'properties':{'k':{'$ref':'#/$defs/y'}}},'y':{'pattern':'^a$'}}}", "{'k':'a\\n'}", "invalid")]
    [InlineData("{'$ref':'#/properties/p'}", "{'properties':{'p':{'pattern':'^[a-z]+$'}}}", "'abc\\n'", "invalid")]
    [InlineData("{'$ref':'#/allOf/0'}", "{'allOf':[{'pattern':'^[a-z]+$'}]}", "'abc\\n'", "invalid")]
    [InlineData("{'type':'string'}", "{'$defs':{'x':{'pattern':'['}}}", "'a'", "valid")]
    [InlineData("{'type':'string'}", "{'$defs':{'x':{'pattern':'[','type':5}}}", "'a'", "valid")]
    [InlineData("{'type':'string'}", "{'foo':{'x':{'pattern':'['}}}", "'a'", "valid")]
    [InlineData("{'type':'string'}", "{'definitions':{'x':{'pattern':'['}}}", "'a'", "error")] // definitions is read eagerly
    public void RefTargetsUnderAnyKey_AreReadWhenReached(string schemaForV, string rootMembers, string valueJson, string expected)
    {
        var root = JsonNode.Parse(J(rootMembers))!.AsObject();
        root["properties"] ??= new JsonObject();
        root["properties"]!["credentialSubject"] = new JsonObject { ["properties"] = new JsonObject { ["v"] = JsonNode.Parse(J(schemaForV)) } };
        Assert.Equal(expected, Run(new Case("row", root.ToJsonString(), Instance(J(valueJson), "https://example.org/s"), "")));
    }

    private const string D4 = "'$schema':'http://json-schema.org/draft-04/schema#'";
    private const string D7 = "'$schema':'http://json-schema.org/draft-07/schema#'";
    private static string V(string inner) => "'properties':{'credentialSubject':{'properties':{'v':" + inner + "}}}";

    // Documents read by reference, with what Go (gojsonschema.NewReferenceLoader) printed for credentialSubject.v. const
    // is from draft 6: a draft-04 document does not know it. A document read through a $ref takes its own $schema, else
    // the draft of the schema holding the $ref (not the root's); the schema a pointer in the id names takes its own
    // $schema, else the hybrid of all drafts (not the document's).
    [Fact]
    public void ReferencedDocuments_TakeTheDraftOfTheSchemaHoldingTheRef()
    {
        const string const5 = "{'const':5}";
        var files = new Dictionary<string, string>
        {
            ["a.json"] = "{" + D7 + ",'$ref':'b.json'}",
            ["b.json"] = const5,
            ["root.json"] = "{" + D4 + "," + V("{'$ref':'a.json'}") + "}",
            ["root2.json"] = "{" + D4 + ",'definitions':{'x':{" + V(const5) + "}}}",
            ["root3.json"] = "{'definitions':{'x':{" + V(const5) + "}}}",
            ["root4.json"] = "{'definitions':{'x':{" + D4 + "," + V(const5) + "}}}",
            ["root5.json"] = "{" + D4 + ",'definitions':{'x':{" + D7 + "," + V(const5) + "}}}",
            ["root6.json"] = "{" + D4 + ",'definitions':{'x':{" + V("{'$ref':'b.json'}") + "}}}",
            ["root7.json"] = "{" + D4 + ",'definitions':{'x':{" + V("{'minimum':7,'exclusiveMinimum':true}") + "}}}",
            ["root8.json"] = "{" + D4 + ",'definitions':{'x':{" + V("{'$ref':'#/definitions/y'}") + "},'y':{'const':5}}}",
            ["root9.json"] = "{'definitions':{'x':{" + V("{'$ref':'#/definitions/y'}") + "},'y':{" + D4 + ",'const':5}}}",
            ["c.json"] = "{'definitions':{'y':{'const':5}}}",
            ["root11.json"] = "{" + D4 + "," + V("{'$ref':'c.json#/definitions/y'}") + "}",
            ["c2.json"] = "{" + D7 + ",'definitions':{'y':{'const':5}}}",
            ["root12.json"] = "{" + D4 + "," + V("{'$ref':'c2.json#/definitions/y'}") + "}",
            ["c3.json"] = "{'$schema':5,'const':5}", // Go ignores a $schema it cannot read in a document a $ref sent it to
            ["root13.json"] = "{" + D4 + "," + V("{'$ref':'c3.json'}") + "}",
            ["c5.json"] = "{'$defs':{'y':{'pattern':'^[a-z]+$'}}}",
            ["root15.json"] = "{" + V("{'$ref':'c5.json#/$defs/y'}") + "}",
        };
        var rows = new (string Id, string Value, string Go)[]
        {
            ("root.json", "7", "invalid"), ("root.json", "5", "valid"),
            ("root2.json#/definitions/x", "7", "invalid"), ("root3.json#/definitions/x", "7", "invalid"),
            ("root4.json#/definitions/x", "7", "valid"), ("root5.json#/definitions/x", "7", "invalid"),
            ("root6.json#/definitions/x", "7", "invalid"), ("root7.json#/definitions/x", "7", "invalid"),
            ("root8.json#/definitions/x", "7", "valid"), ("root9.json#/definitions/x", "7", "invalid"),
            ("root11.json", "7", "valid"), ("root12.json", "7", "invalid"), ("root13.json", "7", "valid"),
            ("root15.json", "'abc\\n'", "invalid"), ("root15.json", "'abc'", "valid"),
        };
        var dir = Directory.CreateTempSubdirectory("schema").FullName;
        try
        {
            foreach (var (name, text) in files) File.WriteAllText(Path.Combine(dir, name), J(text));
            var wrong = new List<string>();
            foreach (var (id, value, go) in rows)
            {
                var credential = JsonSerializer.Deserialize<Dictionary<string, object>>(Instance(J(value), "file://" + dir + "/" + id))!;
                var error = Record.Exception(() => CredentialSchemaValidator.Validate(credential));
                var got = error == null ? "valid" : error.Message.StartsWith("credential validation failed") ? "invalid" : "error";
                if (got != go) wrong.Add($"{id} v={value}: Go {go}, .NET {got}");
            }
            Assert.True(wrong.Count == 0, string.Join("\n", wrong));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
