using System.Diagnostics;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Schema;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// Review round 4 (comments 4869075082, 4869075092, 4869075099). go-re2-unicode-cases.json is what Go 1.26 regexp
/// (unicode.Version 15.0.0) said for category and case-folding patterns on code points added in Unicode 15.1 and 16
/// (which a newer .NET runtime knows and Go does not), and for \b and \B on non-ASCII subjects; the enum rows are what
/// gojsonschema v1.2.0 said.
/// </summary>
public class Re2UnicodeBoundaryTests
{
    private sealed record Case(string p, string @in, bool m);

    private static Case[] Cases() => JsonSerializer.Deserialize<Case[]>(
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-re2-unicode-cases.json")))!;

    [Fact]
    public void CategoriesFoldingAndWordBoundaries_AgreeWithGo()
    {
        var cases = Cases();
        Assert.True(cases.Length > 600);
        var wrong = cases.Where(c => Re2.Compile(c.p).IsMatch(c.@in) != c.m)
            .Select(c => $"{JsonSerializer.Serialize(c.p)} on {JsonSerializer.Serialize(c.@in)}: Go {c.m}").ToList();
        Assert.True(wrong.Count == 0, $"{wrong.Count} differ:\n" + string.Join("\n", wrong.Take(40)));
    }

    // The reviewer's probes: Go (Unicode 15.0.0) treats these as unassigned, whatever the runtime's tables say.
    [Theory]
    [InlineData(@"\p{L}", "\U00010D50")]
    [InlineData(@"\p{N}", "\U00010D40")]
    [InlineData(@"\p{M}", "ࢗ")]
    [InlineData(@"\p{L}", "\U0002EBF0")]
    public void CodePointsAfterUnicode15_AreUnassigned(string category, string unassigned)
    {
        Assert.False(Re2.Compile("^" + category + "$").IsMatch(unassigned));
        Assert.True(Re2.Compile(@"^\p{Cn}$").IsMatch(unassigned));
    }

    [Fact]
    public void CaseFoldingOfCodePointsAfterUnicode15_IsNone()
    {
        Assert.False(Re2.Compile("(?i)^\U00010D50$").IsMatch("\U00010D70"));
        Assert.True(Re2.Compile("(?i)^\U00010D50$").IsMatch("\U00010D50"));
    }

    // Go is linear here (1 to 35 microseconds up to n = 1000); .NET's backtracking engine took 2 s from n = 36 and then
    // failed with a timeout.
    [Theory]
    [InlineData(@"\b(a|aa)+$")]
    [InlineData(@"\b(a|aa)+\b$")]
    [InlineData(@"^\b(a|aa)+\b")]
    [InlineData(@"(?:\B(a|aa)+)+\z")]
    public void WordBoundaryOnNonAsciiSubject_StaysLinear(string pattern)
    {
        var regex = Re2.Compile(pattern);
        var clock = Stopwatch.StartNew();
        foreach (var n in new[] { 36, 1000, 20000 })
        {
            Assert.False(regex.IsMatch("é" + new string('a', n) + "é" + "é"));
        }
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(1.5), clock.Elapsed.ToString());
    }

    // The same through a schema: the verdict Go gives (the pattern does not match), at once, never a raw exception.
    [Fact]
    public void WordBoundaryPatternInASchema_AnswersInvalidWithoutTimingOut()
    {
        var clock = Stopwatch.StartNew();
        var value = JsonSerializer.Serialize("\u00e9" + new string('a', 5000) + "\u00e9");
        Assert.Equal("invalid", SchemaGoDifferentialTests.Verdict(@"{""pattern"":""\\b(a|aa)+$""}", value));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(1.5), clock.Elapsed.ToString());
    }

    [Theory]
    [InlineData(@"{""enum"":[1,1.0]}", "1")]
    [InlineData(@"{""enum"":[{""a"":1,""b"":2},{""b"":2,""a"":1}]}", @"{""a"":1}")]
    [InlineData(@"{""enum"":[1e2,100]}", "100")]
    [InlineData(@"{""enum"":[[1,{""a"":1.0}],[1.0,{""a"":1}]]}", "1")]
    [InlineData(@"{""enum"":[""a"",""a""]}", @"""a""")]
    [InlineData(@"{""enum"":[0.1000000000000000055511151231257827,0.1]}", "0.1")]
    [InlineData(@"{""enum"":[9007199254740993,9007199254740992]}", "1")]
    [InlineData(@"{""enum"":[1.5,1.5e0]}", "1")]
    [InlineData(@"{""enum"":[{""a"":1,""a"":2},{""a"":2}]}", "1")]
    [InlineData(@"{""enum"":[1e400]}", "1")]
    public void EnumEntriesGoCallsEqual_RefuseTheSchema(string schemaForV, string valueJson) =>
        Assert.Equal("error", SchemaGoDifferentialTests.Verdict(schemaForV, valueJson));

    [Theory]
    [InlineData(@"{""enum"":[1,2]}", "1", "valid")]
    [InlineData(@"{""enum"":[0,-0.0]}", "0", "valid")] // 0 and -0 print differently in Go
    [InlineData(@"{""enum"":[{""a"":1},{""a"":2}]}", @"{""a"":2}", "valid")]
    [InlineData(@"{""enum"":[1,2]}", "3", "invalid")]
    public void EnumEntriesGoCallsDifferent_AreKept(string schemaForV, string valueJson, string expected) =>
        Assert.Equal(expected, SchemaGoDifferentialTests.Verdict(schemaForV, valueJson));
}
