using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Schema;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// go-schema-ref-cases.json: schemas that reach other documents (files, ids, pointers) run through gojsonschema v1.2.0
/// as the Go SDK main (efc0bc9) uses it. Each case writes its files into a directory ({D}), validates every instance
/// from the root (a reference, or a schema handed to a loader), and "expect" is what Go said: valid, invalid, or error.
/// They pin that every reference is read under the draft of the schema that holds it, that an id (id or $id) scopes a
/// reference as Go's pool does, that a document reached only through a pointer is read only at that pointer, and that
/// a reference inside a loader's schema reads a file.
/// </summary>
public class SchemaReferenceGoTests
{
    private sealed record Case(string name, Dictionary<string, string> files, string? root, string? schema, string[] instances, string[] expect);

    [Fact]
    public void Verdicts_MatchGo()
    {
        var cases = JsonSerializer.Deserialize<List<Case>>(
            File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-schema-ref-cases.json")))!;
        Assert.True(cases.Count > 60);
        var wrong = new List<string>();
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
        Assert.True(wrong.Count == 0, $"{wrong.Count} differ:\n" + string.Join("\n", wrong.Take(40)));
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
