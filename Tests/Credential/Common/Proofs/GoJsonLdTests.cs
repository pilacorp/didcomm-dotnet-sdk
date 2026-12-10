using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

// go-jsonld.json: documents (hand-picked and randomly generated) with what go-credential-sdk v1.14.1
// processor.Canonicalize ("strict"), CanonicalizeDocument ("legacy") and, from Go main efc0bc9,
// CanonicalizeDocumentLossless ("lossless") give for them, null for an error.
public class GoJsonLdTests
{
    private sealed record Case(string name, string doc, string? strict, string? legacy, string? lossless);

    [Fact]
    public void Canonicalization_MatchesGo()
    {
        var cases = JsonSerializer.Deserialize<List<Case>>(
            File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-jsonld.json")))!;
        Assert.True(cases.Count > 500);
        var wrong = new List<string>();
        foreach (var c in cases)
        {
            foreach (var (mode, want) in new[] { ("strict", c.strict), ("legacy", c.legacy), ("lossless", c.lossless) })
            {
                string? got = null;
                try
                {
                    var doc = JsonSerializer.Deserialize<Dictionary<string, object?>>(c.doc)!;
                    doc.Remove("proof");
                    got = Encoding.UTF8.GetString(mode == "strict"
                        ? Canonicalizer.CanonicalizeWithoutProof(doc)
                        : Canonicalizer.CanonicalizeDocument(doc, lossless: mode == "lossless"));
                }
                catch (Exception e) when (e is InvalidOperationException or ArgumentException or JsonException)
                {
                }
                if (got != want) wrong.Add($"{c.name} {mode}: want {want ?? "error"} got {got ?? "error"}");
            }
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong.Take(10)));
    }
}
