using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Processor;

/// <summary>
/// go-json-literals.json: a document with one @json term whose value is the case's, canonicalized by Go main's
/// processor.CanonicalizeDocument (what Hash() and the legacy proofs use): json-gold writes a literal "JSON
/// Canonicalization error ..." for what it cannot canonicalize (a string that is not JSON, an array, null) and goes
/// on. A null is a case that Go signed nothing for. The strict form refuses these instead.
/// </summary>
public class JsonLiteralGoTests
{
    private sealed record Case(string name, JsonElement value, string? legacy);

    private static Dictionary<string, object?> Document(JsonElement value) => new()
    {
        ["@context"] = new Dictionary<string, object?>
        {
            ["@vocab"] = "https://e.org/v#",
            ["x"] = new Dictionary<string, object?> { ["@id"] = "https://e.org/x", ["@type"] = "@json" },
        },
        ["@id"] = "urn:a:b",
        ["x"] = value,
    };

    [Fact]
    public void LenientCanonicalization_MatchesGo()
    {
        var cases = JsonSerializer.Deserialize<List<Case>>(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-json-literals.json")))!;
        Assert.True(cases.Count > 80);
        var wrong = new List<string>();
        foreach (var c in cases)
        {
            string? got = null;
            try
            {
                got = Encoding.UTF8.GetString(Canonicalizer.CanonicalizeDocument(Document(c.value)));
            }
            catch (InvalidOperationException)
            {
            }
            if (got != c.legacy) wrong.Add($"{c.name}: Go {c.legacy ?? "error"}, .NET {got ?? "error"}");
        }
        Assert.True(wrong.Count == 0, $"{wrong.Count} differ:\n" + string.Join("\n", wrong.Take(20)));
    }

    // Library mode signs nothing that Go would leave unsigned: a value json-gold cannot canonicalize is refused.
    [Theory]
    [InlineData("[1,2]")]
    [InlineData("null")]
    [InlineData("\"abc\"")]
    public void StrictCanonicalization_StillRefuses(string value)
    {
        var document = Document(JsonSerializer.Deserialize<JsonElement>(value));
        Assert.Throws<InvalidOperationException>(() => Canonicalizer.CanonicalizeWithoutProof(document));
    }
}
