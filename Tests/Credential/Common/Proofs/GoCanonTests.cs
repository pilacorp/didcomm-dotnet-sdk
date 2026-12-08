using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Newtonsoft.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// go-canon.json: Go v1.14.1 processor.Canonicalize decisions and output, and CanonicalizeNQuadsWithIdMap over
/// the URDNA2015 inputs shipped with json-gold v0.7.0.
/// </summary>
public class GoCanonTests
{
    private static JArray Cases(string set)
    {
        using var reader = new JsonTextReader(File.OpenText(
            Path.Combine(AppContext.BaseDirectory, "Credential", "Common", "Proofs", "go-canon.json")))
        { DateParseHandling = DateParseHandling.None };
        return (JArray)JToken.ReadFrom(reader)[set]!;
    }

    private static List<string> Failures(string set, Func<JToken, string> run)
    {
        var failures = new List<string>();
        foreach (var c in Cases(set))
        {
            string? got = null, error = null;
            try { got = run(c); }
            catch (Exception e) { error = e.Message; }
            if (c["err"] != null != (error != null) || error == null && got != (string)c["out"]!)
            {
                failures.Add($"{c["name"]}: go={c["err"] ?? c["out"]} net={error ?? got}");
            }
        }
        return failures;
    }

    [Fact]
    public void Strict_MatchesGo() => AssertNone(Failures("strict",
        c => Encoding.UTF8.GetString(SdJsonLd.Canonicalize(c["doc"]!))));

    [Fact]
    public void Urdna2015Suite_MatchesGo() => AssertNone(Failures("urdna2015", c =>
    {
        var lines = ((string?)c["in"] ?? "").Split('\n').Select(l => l + "\n");
        return string.Concat(SdJsonLd.CanonicalizeNQuadsWithIdMap(lines).NQuads);
    }));

    // Differences left, all of them pathological IRIs: dotNetRDF's expansion refuses or @vocab-prefixes some that
    // json-gold keeps, and the strict path refuses the predicates json-gold silently leaves unsigned.
    private static readonly string[] ExpandedDifferently = ["urn:a:b c", "urn:uuid:X#a#b", "tag:a,2024:\t"];
    private static readonly string[] RefusedHere = ["https://e.org/%zz", "http://[::1", "http://a b.com/"];

    private static bool KnownDifference(string name)
    {
        var (position, iri) = (name.Split(' ')[0], name[(name.IndexOf(' ') + 1)..]);
        return position == "datatype" || ExpandedDifferently.Contains(iri) && position is "type" or "predicate"
            || position == "predicate" && RefusedHere.Contains(iri);
    }

    [Fact]
    public void IrisAndControlCharacters_MatchGo()
    {
        var failures = Failures("iri", c => Encoding.UTF8.GetString(SdJsonLd.Canonicalize(c["doc"]!)));
        AssertNone(failures.Where(f => !KnownDifference(f[..f.IndexOf(": go=", StringComparison.Ordinal)])).ToList());
    }

    // Whatever differs, a strict canonicalization never succeeds with the added value missing.
    [Fact]
    public void Strict_NeverDropsAValue()
    {
        foreach (var c in Cases("iri"))
        {
            byte[] result;
            try { result = SdJsonLd.Canonicalize(c["doc"]!); }
            catch (InvalidOperationException) { continue; }
            Assert.True(Encoding.UTF8.GetString(result).Count(ch => ch == '\n') >= 2, (string)c["name"]!);
        }
    }

    private static void AssertNone(List<string> failures)
    {
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }
}
