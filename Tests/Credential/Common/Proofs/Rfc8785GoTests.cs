using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// go-jcs-cases.json: json-gold v0.7.0's jsoncanonicalizer.Transform (the canonicalizer Go main's @json literals go
/// through) on bytes of every shape: its output, or the text of its error. That text is signed when json-gold
/// writes it into a literal, so it has to be the same.
/// </summary>
public class Rfc8785GoTests
{
    private sealed record Case(string input, string? @out, string? err);

    [Fact]
    public void Transform_MatchesGo()
    {
        var cases = JsonSerializer.Deserialize<List<Case>>(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-jcs-cases.json")))!;
        Assert.True(cases.Count > 1000);
        var wrong = new List<string>();
        foreach (var c in cases)
        {
            var input = Convert.FromBase64String(c.input);
            string got;
            try
            {
                got = "ok " + Convert.ToBase64String(Rfc8785.Transform(input));
            }
            catch (InvalidOperationException e)
            {
                got = "err " + e.Message;
            }
            var want = c.@out != null ? "ok " + c.@out : "err " + c.err;
            if (got != want)
            {
                wrong.Add($"{JsonSerializer.Serialize(System.Text.Encoding.UTF8.GetString(input))}: Go {Show(want)}, .NET {Show(got)}");
            }
        }
        Assert.True(wrong.Count == 0, $"{wrong.Count} of {cases.Count} differ:\n" + string.Join("\n", wrong.Take(40)));
    }

    private static string Show(string s) => s.StartsWith("ok ") ? "ok " + System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(s[3..])) : s;

    // Go sorts keys on utf16.Encode([]rune(key)): each invalid byte is a U+FFFD of its own, so these two keys are equal.
    [Fact]
    public void KeyOrder_InvalidUtf8_EachByteIsItsOwnReplacementChar()
    {
        byte[] json =
        [
            (byte)'{', (byte)'"', 0xE2, 0x82, (byte)'"', (byte)':', (byte)'1', (byte)',',
            (byte)'"', 0xEF, 0xBF, 0xBD, 0xEF, 0xBF, 0xBD, (byte)'"', (byte)':', (byte)'2', (byte)'}',
        ];
        var e = Assert.Throws<InvalidOperationException>(() => Rfc8785.Transform(json));
        Assert.StartsWith("Duplicate key", e.Message);
    }
}
