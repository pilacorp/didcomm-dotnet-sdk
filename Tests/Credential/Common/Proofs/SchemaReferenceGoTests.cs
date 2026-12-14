using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Schema;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// Schemas run through gojsonschema v1.2.0 as the Go SDK main (efc0bc9) uses it. Each case writes its files into a
/// directory ({D}), validates every instance from the root (a reference, or a schema handed to a loader), and "expect"
/// is what Go said: valid, invalid, or error.
/// go-schema-ref-cases.json: schemas that reach other documents (files, ids, pointers). They pin that every reference is
/// read under the draft of the schema that holds it, that an id (id or $id) scopes a reference as Go's pool does, that a
/// document reached only through a pointer is read only at that pointer, and that a reference inside a loader's schema
/// reads a file.
/// go-schema-number-cases.json: numbers beyond System.Decimal (1e30, 5e-324, 1e400 in a schema, a 30-digit integer) in
/// the credential and in minimum, maximum, exclusive bounds, multipleOf, type, enum, const and uniqueItems, and the
/// integers that lengths and counts take.
/// </summary>
public class SchemaReferenceGoTests
{
    private sealed record Case(string name, Dictionary<string, string> files, string? root, string? schema, string[] instances, string[] expect);

    [Theory]
    [InlineData("go-schema-ref-cases.json", false)]
    [InlineData("go-schema-ref-cases.json", true)]
    [InlineData("go-schema-number-cases.json", false)]
    [InlineData("go-schema-number-cases.json", true)]
    public void Verdicts_MatchGo(string fixture, bool exactNumbers)
    {
        var cases = JsonSerializer.Deserialize<List<Case>>(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs", fixture)))!;
        Assert.True(cases.Count > 30);
        var wrong = new List<string>();
        CredentialSchemaValidator.ForceExactNumbers = exactNumbers; // the number path, even where the library would do
        try
        {
            foreach (var c in cases)
            {
                var dir = Directory.CreateTempSubdirectory("schemaref").FullName;
                try
                {
                    foreach (var (name, text) in c.files)
                    {
                        var path = Path.Combine(dir, name);
                        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                        File.WriteAllText(path, text.Replace("{D}", dir));
                    }
                    for (var i = 0; i < c.instances.Length; i++)
                    {
                        var got = Run(c, dir, c.instances[i]);
                        if (got != c.expect[i]) wrong.Add($"{c.name}[{i}]: Go {c.expect[i]}, .NET {got}");
                    }
                }
                finally
                {
                    Directory.Delete(dir, true);
                }
            }
        }
        finally
        {
            CredentialSchemaValidator.ForceExactNumbers = false;
        }
        Assert.True(wrong.Count == 0, $"{wrong.Count} differ:\n" + string.Join("\n", wrong.Take(40)));
    }

    private sealed record Fuzz(string[] numbers, FuzzCase[] cases);

    private sealed record FuzzCase(string schema, string expect);

    /// <summary>
    /// go-schema-number-fuzz.json: 500 schemas of two or three of minimum, maximum, exclusiveMinimum, exclusiveMaximum
    /// and multipleOf (limits from 5e-324 to 1e400), maybe a type, enum or const, each against 34 numbers (1e30, 1e-300,
    /// -0, 9007199254740993 ...) as the credential's "a"; "expect" is Go's verdict for each: v, i, or e for an error.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void NumberKeywords_MatchGo(bool exactNumbers)
    {
        var fuzz = JsonSerializer.Deserialize<Fuzz>(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-schema-number-fuzz.json")))!;
        var wrong = new List<string>();
        CredentialSchemaValidator.ForceExactNumbers = exactNumbers;
        try
        {
            foreach (var c in fuzz.cases)
            {
                var schema = Encoding.UTF8.GetBytes(c.schema);
                for (var i = 0; i < fuzz.numbers.Length; i++)
                {
                    var credential = JsonSerializer.Deserialize<Dictionary<string, object>>(
                        """{"@context":["c"],"type":["T"],"issuer":"i","credentialSubject":{"id":"s"},"credentialSchema":{"id":"x"},"a":""" + fuzz.numbers[i] + "}")!;
                    var error = Record.Exception(() => CredentialSchemaValidator.Validate(credential, _ => schema));
                    var got = error == null ? 'v' : error.Message.StartsWith("credential validation failed") ? 'i' : 'e';
                    if (got != c.expect[i]) wrong.Add($"{c.schema} with {fuzz.numbers[i]}: Go {c.expect[i]}, .NET {got}");
                }
            }
        }
        finally
        {
            CredentialSchemaValidator.ForceExactNumbers = false;
        }
        Assert.True(wrong.Count == 0, $"{wrong.Count} differ:\n" + string.Join("\n", wrong.Take(30)));
    }

    private static string Run(Case c, string dir, string instance)
    {
        var credential = JsonSerializer.Deserialize<Dictionary<string, object>>(instance)!;
        credential["credentialSchema"] = new Dictionary<string, object>
        {
            ["id"] = c.root != null ? c.root.Replace("{D}", dir) : "https://schema.example/1",
            ["type"] = "JsonSchema",
        };
        try
        {
            if (c.root != null) CredentialSchemaValidator.Validate(credential);
            else CredentialSchemaValidator.Validate(credential, _ => Encoding.UTF8.GetBytes(c.schema!.Replace("{D}", dir)));
            return "valid";
        }
        catch (InvalidOperationException e)
        {
            return e.Message.StartsWith("credential validation failed") ? "invalid" : "error";
        }
    }
}
