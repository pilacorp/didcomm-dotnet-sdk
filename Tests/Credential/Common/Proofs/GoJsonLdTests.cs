using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

// go-jsonld.json: documents (hand-picked and randomly generated) with what go-credential-sdk v1.14.1
// processor.Canonicalize ("strict") and CanonicalizeDocument ("legacy") give for them, null for an error.
public class GoJsonLdTests
{
    private sealed record Case(string name, string doc, string? strict, string? legacy);

    [Fact]
    public void Canonicalization_MatchesGo()
    {
        var cases = JsonSerializer.Deserialize<List<Case>>(
            File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-jsonld.json")))!;
        Assert.True(cases.Count > 500);
        var wrong = new List<string>();
        foreach (var c in cases)
        {
            foreach (var (legacy, want) in new[] { (false, c.strict), (true, c.legacy) })
            {
                string? got = null;
                try
                {
                    var doc = JsonSerializer.Deserialize<Dictionary<string, object?>>(c.doc)!;
                    got = Encoding.UTF8.GetString(Canonicalizer.CanonicalizeWithoutProof(doc, legacy));
                }
                catch (Exception e) when (e is InvalidOperationException or ArgumentException or JsonException)
                {
                }
                if (got != want) wrong.Add($"{c.name} {(legacy ? "legacy" : "strict")}: want {want ?? "error"} got {got ?? "error"}");
            }
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong.Take(10)));
    }
}
