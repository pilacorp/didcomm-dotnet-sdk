using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Schema;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// go-re2-cases.json: what Go 1.26 regexp.Compile and MatchString said for each pattern against each input ("ok" and
/// one 0/1 per input in "m"; not "ok" is a compile error). Go's regexps in a schema pattern, patternProperties or
/// format: regex are read by <see cref="Re2"/>, and this holds it to the same answers. RE2_CASES points at a larger
/// file of the same shape.
/// </summary>
public class Re2GoTests
{
    private sealed record Case(string p, bool ok, string? m);
    private sealed record Cases(string[] inputs, Case[] cases);

    private static (bool Ok, string Matches) Run(string pattern, string[] inputs)
    {
        try
        {
            var regex = Re2.Compile(pattern);
            return (true, string.Concat(inputs.Select(i => regex.IsMatch(i) ? '1' : '0')));
        }
        catch (ArgumentException)
        {
            return (false, "");
        }
    }

    [Fact]
    public void CompileAndMatch_AgreeWithGo()
    {
        var path = Environment.GetEnvironmentVariable("RE2_CASES")
            ?? Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-re2-cases.json");
        var file = JsonSerializer.Deserialize<Cases>(File.ReadAllText(path))!;
        Assert.True(file.cases.Length > 1000);
        var wrong = new List<string>();
        foreach (var c in file.cases)
        {
            var (ok, matches) = Run(c.p, file.inputs);
            if (ok != c.ok)
            {
                wrong.Add($"{JsonSerializer.Serialize(c.p)}: Go {(c.ok ? "compiles" : "refuses")}");
            }
            else if (ok && matches != c.m)
            {
                var at = Enumerable.Range(0, matches.Length).Where(i => matches[i] != c.m![i]).Select(i => JsonSerializer.Serialize(file.inputs[i]));
                wrong.Add($"{JsonSerializer.Serialize(c.p)}: differs on {string.Join(", ", at)}");
            }
        }
        Assert.True(wrong.Count == 0, $"{wrong.Count} of {file.cases.Length} differ:\n" + string.Join("\n", wrong.Take(30)));
    }

    // a{1000} is within Go's limit and beyond .NET's NonBacktracking one.
    [Fact]
    public void LargeCounts()
    {
        Assert.True(Re2.Compile("^a{1000}$").IsMatch(new string('a', 1000)));
        Assert.False(Re2.Compile("^a{1000}$").IsMatch(new string('a', 999)));
        Assert.True(Re2.Compile("^(?:ab){500}$").IsMatch(string.Concat(Enumerable.Repeat("ab", 500))));
    }
}
