using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

// go-base-cases.json: what Go main efc0bc9 (json-gold v0.7.0 on Go 1.26 net/url) gives for @base values and relative
// IRIs: ld.Resolve, ld.RemoveBase and ld.IsAbsoluteIri on 1300 inputs (null where Go panics), and 260 documents with a
// @base context through CanonicalizeDocument, CanonicalizeDocumentLossless and ExpandJSONLD + CompactJSONLD (null where
// Go fails). Any @base, not only scheme://authority in URL-safe ASCII, resolves as Go does, and compaction is relative
// to it.
public class GoBaseTests
{
    private static JsonElement Fixture() =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-base-cases.json"))).RootElement;

    [Fact]
    public void ResolveRemoveAndIsAbsolute_MatchGo()
    {
        var wrong = new List<string>();
        foreach (var c in Fixture().GetProperty("iri").EnumerateArray())
        {
            var op = c[0].GetString()!;
            var a = c[1].GetString()!;
            var b = op == "abs" ? "" : c[2].GetString()!;
            var want = c[c.GetArrayLength() - 1].GetString();
            string? got;
            try
            {
                got = op switch
                {
                    "resolve" => Iri.Resolve(a, b),
                    "remove" => Iri.RemoveBase(a, b),
                    _ => IriRules.IsAbsolute(a) ? "true" : "false",
                };
            }
            catch (Exception e) when (e is InvalidCastException or ArgumentOutOfRangeException)
            {
                got = null; // where Go panics
            }
            if (got != want) wrong.Add($"{op}({a}, {b}): Go {want ?? "panic"}, .NET {got ?? "error"}");
        }
        Assert.True(wrong.Count == 0, wrong.Count + " differ:\n" + string.Join("\n", wrong.Take(10)));
    }

    [Fact]
    public void Documents_MatchGo()
    {
        var wrong = new List<string>();
        var n = 0;
        foreach (var c in Fixture().GetProperty("docs").EnumerateArray())
        {
            var json = c.GetProperty("doc").GetRawText();
            string? Run(Func<string> f)
            {
                try { return f(); }
                catch (Exception e) when (e is InvalidOperationException or ArgumentException or JsonException) { return null; }
            }
            Dictionary<string, object?> Doc() => JsonSerializer.Deserialize<Dictionary<string, object?>>(json)!;
            var legacy = Run(() => Encoding.UTF8.GetString(Canonicalizer.CanonicalizeDocument(Doc(), lossless: false)));
            var lossless = Run(() => Encoding.UTF8.GetString(Canonicalizer.CanonicalizeDocument(Doc(), lossless: true)));
            var compact = Run(() =>
            {
                var d = (JObject)SdJsonLd.ParseJson(json);
                return SdJsonLd.CompactJsonLd(SdJsonLd.ExpandJsonLd(d), d["@context"]).ToString();
            });
            if (legacy != Want(c, "legacy")) wrong.Add($"legacy {json}");
            if (lossless != Want(c, "lossless")) wrong.Add($"lossless {json}");
            var wantCompact = c.GetProperty("compact");
            if (wantCompact.ValueKind == JsonValueKind.Null ? compact != null : compact == null || !JToken.DeepEquals(JToken.Parse(wantCompact.GetRawText()), JToken.Parse(compact)))
                wrong.Add($"compact {json}");
            n++;
        }
        Assert.True(n > 200);
        Assert.True(wrong.Count == 0, wrong.Count + " differ:\n" + string.Join("\n", wrong.Take(5)));
    }

    private static string? Want(JsonElement c, string name) => c.GetProperty(name).GetString();
}
