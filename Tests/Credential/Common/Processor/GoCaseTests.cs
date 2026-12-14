using System.Globalization;
using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Processor;

public class GoCaseTests
{
    // go-lower.json: every code point Go 1.26 strings.ToLower changes (Unicode 15), and to what, in hex. A code point
    // Go leaves alone is not checked: .NET follows the host's ICU, which may know letters newer than Go's tables.
    [Fact]
    public void Lower_IsGoStringsToLower_ForEveryCodePointGoChanges()
    {
        var changes = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-lower.json")))!;
        Assert.True(changes.Count > 1400);
        var wrong = new List<string>();
        foreach (var (from, to) in changes)
        {
            var want = char.ConvertFromUtf32(int.Parse(to, NumberStyles.HexNumber));
            var got = GoCase.Lower(char.ConvertFromUtf32(int.Parse(from, NumberStyles.HexNumber)));
            if (got != want) wrong.Add($"U+{from}: Go {want}, .NET {got}");
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong.Take(20)));
        Assert.Equal("i", GoCase.Lower("\u0130"));
        Assert.Equal("i", changes["130"] == "69" ? "i" : "?");
    }

    // Go: {"@language":"İ"} is the language tag "i": "x"@i. A tag .NET kept as İ was refused ("would be dropped").
    [Fact]
    public void LanguageTag_WithDottedCapitalI_IsLoweredToI()
    {
        const string json = """{"@context":{"@vocab":"https://ex.org/"},"@id":"urn:x","name":{"@value":"x","@language":"İ"}}""";
        var document = JsonSerializer.Deserialize<Dictionary<string, object?>>(json)!;
        Assert.Equal("<urn:x> <https://ex.org/name> \"x\"@i .\n", Encoding.UTF8.GetString(Canonicalizer.CanonicalizeDocument(document)));
        Assert.Equal("<urn:x> <https://ex.org/name> \"x\"@i .\n", Encoding.UTF8.GetString(Canonicalizer.CanonicalizeWithoutProof(document)));
    }
}
