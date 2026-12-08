using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Jose.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Jose;

public class JsonTests
{
    [Theory] // JO-001
    [InlineData("")]
    [InlineData("00")]
    [InlineData("FFFE")]
    [InlineData("C3A9E282AC")]
    public void SegmentRoundTrip(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var s = JoseJson.EncodeSegment(bytes);
        Assert.DoesNotContain('=', s);
        Assert.Equal(bytes, JoseJson.DecodeSegment(s));
    }

    [Theory] // JO-002, JO-003, JO-004
    [InlineData("QR")]
    [InlineData("QQ\n")]
    [InlineData("Q\rQ")]
    [InlineData("QQ==")]
    [InlineData("a+b/")]
    public void SegmentRejects(string s) => Throws(JoseError.Malformed, () => JoseJson.DecodeSegment(s));

    [Fact] // JO-010, JO-012, JO-013, JO-014
    public void DecodeNumbersArraysDepth()
    {
        Assert.Equal(new JsonNumber("12345678901234567890123"), JoseJson.Decode(Utf8("12345678901234567890123")));
        Assert.Empty(Assert.IsType<List<object?>>(JoseJson.Decode(Utf8("[]"))));
        JoseJson.Decode(Utf8(new string('[', 64) + new string(']', 64)));
        Throws(JoseError.Malformed, () => JoseJson.Decode(Utf8(new string('[', 65) + new string(']', 65))));
        Throws(JoseError.Malformed, () => JoseJson.Decode(Utf8(new string('[', 1 << 20))));
    }

    [Theory] // JO-011
    [InlineData("[]")]
    [InlineData("\"a\"")]
    [InlineData("1")]
    [InlineData("")]
    public void ObjectRejectsNonObject(string json) => Throws(JoseError.Malformed, () => JoseJson.DecodeObject(Utf8(json)));

    [Fact] // JO-018, JO-019
    public void StringMemberBuildsNothingElse()
    {
        var huge = Utf8("{\"iss\":[" + string.Join(",", Enumerable.Repeat("{}", 1 << 17)) + "]}");
        var many = Utf8("{" + string.Join(",", Enumerable.Range(0, 1 << 17).Select(i => $"\"k{i}\":{{}}")) + ",\"iss\":\"v\"}");
        JoseJson.DecodeStringMember(Utf8("{\"iss\":\"warm\"}"), "iss");
        var before = GC.GetAllocatedBytesForCurrentThread();
        Throws(JoseError.Malformed, () => JoseJson.DecodeStringMember(huge, "iss"));
        Assert.Equal("v", JoseJson.DecodeStringMember(many, "iss"));
        // The UTF-8 check and a few objects only: nothing per member.
        Assert.True(GC.GetAllocatedBytesForCurrentThread() - before < 64 * 1024);
    }

    [Fact] // JO-017, JO-021: the 10000-level limit of encoding/json, not 64
    public void StringMemberDepth()
    {
        static byte[] Nested(int n) => Utf8("{\"x\":" + new string('[', n) + new string(']', n) + ",\"iss\":\"v\"}");
        Assert.Equal("v", JoseJson.DecodeStringMember(Nested(9999), "iss"));
        Throws(JoseError.Malformed, () => JoseJson.DecodeStringMember(Nested(10000), "iss"));
    }

    [Fact] // JO-023
    public void LoneSurrogateKeyComparesAsReplacementCharacter() =>
        Assert.Equal("v", JoseJson.DecodeStringMember(Utf8("{\"\\ud800\":\"v\"}"), "\uFFFD"));

    [Fact] // JO-024..JO-027, bytes produced by Go EncodeJSON
    public void EncodeMatchesGoBytes()
    {
        var value = new Dictionary<string, object?>
        {
            ["b"] = "<a&b> é \u2028\u2029 \0\u0001\b\f\n\r\t\u001f\u007f \"\\ \ud83d\ude00",
            ["a"] = new List<object?> { 1.0, -0.0, 0.1, 1e20, 1e21, 1e-6, 1e-7, 123456789.125, 0.1f, 5e-324, 1.7976931348623157e308, "hi"u8.ToArray() },
            ["é"] = 0,
            ["Z"] = new List<object?> { new Dictionary<string, object?> { ["\ud83d\ude00"] = 1, ["\ue000"] = 2, ["z"] = 3 } },
        };
        // Go's double -0.0 literal is +0 (a Go constant has no negative zero).
        ((List<object?>)value["a"]!)[1] = 0.0;
        var want = GoVectorTests.Load().GetProperty("vectors").GetProperty("encode").GetString();
        Assert.Equal(want, Text(value));
        Assert.Equal("-0", Text(-0.0));
        Assert.Equal("\"\\ufffd\"", Text("\ud800"));
    }

    [Fact] // JO-026
    public void EncodeRejectsUnencodable()
    {
        var cycle = new List<object?>();
        cycle.Add(cycle);
        foreach (var v in new object[] { double.NaN, double.PositiveInfinity, (Action)(() => { }), new object(), new JsonNumber("01"), cycle })
            Throws(JoseError.InvalidArgument, () => JoseJson.Encode(v));
    }

    [Fact] // JO-027
    public void EncodeRawJson()
    {
        using var ok = JsonDocument.Parse("{ \"b\" : \"x y\\\" <\" , \"a\" : 1 }");
        Assert.Equal("{\"b\":\"x y\\\" <\",\"a\":1}", Text(ok.RootElement));
        var bad = new byte[] { (byte)'"', 0xff, (byte)'"' };
        Throws(JoseError.InvalidArgument, () =>
        {
            using var doc = JsonDocument.Parse(bad);
            JoseJson.Encode(doc.RootElement);
        });
    }

    [Fact] // JO-162
    public void ErrorTextQuotesAndCuts()
    {
        var e = Throws(JoseError.Malformed, () => JoseJson.Decode(Utf8($"{{\"{new string('é', 40)}\":1,\"{new string('é', 40)}\":2}}")));
        Assert.Contains("\"" + new string('é', 16) + "\"...", e.Message);
        Assert.DoesNotContain(new string('é', 17), e.Message);
    }
}
