using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Pila.CredentialSdk.DidComm.Credential.Common.SdJwt;
using Xunit;
using Sd = Pila.CredentialSdk.DidComm.Credential.Common.SdJwt.SdJwt;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

public class SdJwtParityTests
{
    private static Dictionary<string, object?> Obj(string json) => Sd.NormalizeObject(JsonDocument.Parse(json).RootElement);

    private static string Json(object? o) => JsonSerializer.Serialize(o);

    private static string Disclosure(string json) => U.Base64UrlEncode(Encoding.UTF8.GetBytes(json));

    private static SdJwtResult Build(string payload, string[]? paths = null, params DecoyConfig[] decoys) =>
        Sd.BuildDisclosures(new BuildDisclosuresInput
        {
            Vc = Obj(payload),
            SelectivePaths = (paths ?? []).ToList(),
            Decoys = decoys.ToList()
        });

    internal static JsonElement Fixture(string name) =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Interop", "Fixtures", "go_common.json")))
            .RootElement.GetProperty(name);

    // Go built the digests and disclosures (sha-384, recursive paths, decoys); Go's Reconstruct gave "reconstructed".
    [Fact]
    public void Reconstruct_GoIssuedPayload_MatchesGo()
    {
        var disclosures = Fixture("disclosures").EnumerateArray().Select(e => e.GetString()!).ToList();
        var result = Sd.Reconstruct(Sd.NormalizeObject(Fixture("processed")), disclosures, validateAlg: true);
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(Fixture("reconstructed").GetRawText()), JsonNode.Parse(Json(result))),
            Json(result));
        Assert.Null(result["empty"]); // Go writes an empty array back as null
    }

    [Fact]
    public void Build_AcceptsJsonElementValues_AndDoesNotMutateInput()
    {
        var input = JsonSerializer.Deserialize<Dictionary<string, object?>>("{\"a\":{\"b\":1},\"t\":[\"x\"]}")!;
        var before = Json(input);
        var r = Sd.BuildDisclosures(new BuildDisclosuresInput { Vc = input, SelectivePaths = ["a.b", "t[0]"] });
        Assert.Equal(2, r.Disclosures.Count);
        Assert.Equal(before, Json(input));
    }

    [Fact]
    public void Build_DisclosureShapes()
    {
        var r = Build("{\"a\":{\"b\":{\"c\":1}},\"tags\":[\"x\",\"y\"],\"list\":[1],\"adr\":[{\"city\":\"h\"},{\"city\":\"s\"}]}",
            ["a.b.c", "tags[1]", "list", "adr[0].city"]);
        var d = Sd.DecodeDisclosures(r.Disclosures);
        Assert.Equal(["c", "", "list", "city"], d.Select(x => x.FieldName));
        Assert.Equal([false, true, false, false], d.Select(x => x.IsArrayElem));
        Assert.All(d, x => Assert.Equal(16, U.Base64UrlDecode(x.Salt).Length));
        Assert.Equal(4, d.Select(x => x.Salt).Distinct().Count());
        Assert.False(r.ProcessedVc.ContainsKey("list"));
        var tags = (List<object?>)r.ProcessedVc["tags"]!;
        Assert.Equal(2, tags.Count);
        Assert.Equal("...", Assert.Single(((Dictionary<string, object?>)tags[1]!).Keys));
        var adr = (List<object?>)r.ProcessedVc["adr"]!;
        Assert.True(((Dictionary<string, object?>)adr[0]!).ContainsKey("_sd"));
        Assert.False(((Dictionary<string, object?>)adr[1]!).ContainsKey("_sd"));

        var none = Build("{\"a\":1}");
        Assert.Equal("{\"a\":1}", Json(none.ProcessedVc));
        Assert.Empty(none.Disclosures);
    }

    [Fact]
    public void Build_ShuffleAndArrayDecoys()
    {
        var names = Enumerable.Range(0, 20).Select(i => "n" + i).ToList();
        var payload = "{" + string.Join(",", names.Select(n => $"\"{n}\":1")) + ",\"t\":[1],\"o\":{\"k\":2}}";
        var r = Sd.BuildDisclosures(new BuildDisclosuresInput
        {
            Vc = Obj(payload),
            SelectivePaths = [.. names, "o.k"],
            Shuffle = true,
            Decoys = [new DecoyConfig { Path = "t", Count = 2 }, new DecoyConfig { Path = "o", Count = 1 }]
        });
        var digests = r.Disclosures.Take(20)
            .Select(d => U.Base64UrlEncode(System.Security.Cryptography.SHA256.HashData(Encoding.ASCII.GetBytes(d)))).ToList();
        var sd = ((List<object?>)r.ProcessedVc["_sd"]!).Cast<string>().ToList();
        Assert.NotEqual(digests, sd);                       // 1 in 20! chance of a false alarm
        Assert.Equal(digests.Order(), sd.Order());
        Assert.Equal(3, ((List<object?>)r.ProcessedVc["t"]!).Count);
        Assert.Equal(2, ((List<object?>)((Dictionary<string, object?>)r.ProcessedVc["o"]!)["_sd"]!).Count);
    }

    [Fact]
    public void Reconstruct_WithheldDisclosures()
    {
        var r = Build("{\"s\":[\"a\",\"b\"]}", ["s[1]", "s"]);
        var inner = r.Disclosures[0];
        var outer = r.Disclosures[1];
        var withheldInner = (List<object?>)Sd.Reconstruct(r.ProcessedVc, [outer], true)["s"]!;
        Assert.Equal("...", Assert.Single(((Dictionary<string, object?>)withheldInner[1]!).Keys)); // placeholder kept
        Assert.Equal("{\"s\":[\"a\",\"b\"]}", Json(Sd.Reconstruct(r.ProcessedVc, [inner, outer], true)));
        Assert.Empty(Sd.Reconstruct(r.ProcessedVc, [], true));
    }

    [Theory]
    [InlineData("", "empty path")]
    [InlineData("   ", "empty path")]
    [InlineData("missing", "not found")]
    [InlineData("emails[", "invalid array segment")]
    [InlineData("emails[]", "empty index")]
    [InlineData("emails[*]", "wildcard")]
    [InlineData("emails[abc]", "invalid index")]
    [InlineData("emails[ 0 ]", "invalid index")]
    [InlineData("emails[0][0]", "invalid index")]
    [InlineData("emails[5]", "out of range")]
    [InlineData("emails[-1]", "out of range")]
    [InlineData("name[0]", "expects array")]
    [InlineData("name.first", "expects object")]
    public void Build_RejectsBadPaths(string path, string message)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => Build("{\"name\":\"n\",\"emails\":[\"a\"]}", [path]));
        Assert.Contains(message, ex.Message);
    }

    [Fact]
    public void Build_PathSpacingParentChildOrderAndAlgorithms()
    {
        Assert.Single(Build("{\"a\":{\"b\":1}}", [" a . . b "]).Disclosures);
        Assert.Contains("not found", Assert.Throws<InvalidOperationException>(() => Build("{\"a\":{\"b\":1}}", ["a", "a.b"])).Message);
        var r = Build("{\"a\":{\"b\":1}}", ["a.b", "a"]);
        Assert.Equal("{\"a\":{\"b\":1}}", Json(Sd.Reconstruct(r.ProcessedVc, r.Disclosures, true)));
        foreach (var alg in new[] { "sha-384", "sha-512" })
        {
            var x = Sd.BuildDisclosures(new BuildDisclosuresInput { Vc = Obj("{\"a\":1}"), SelectivePaths = ["a"], HashAlgorithm = alg });
            Assert.Equal(alg, x.ProcessedVc["_sd_alg"]);
            Assert.Equal(1.0, Sd.Reconstruct(x.ProcessedVc, x.Disclosures, true)["a"]);
        }
        Assert.Throws<InvalidOperationException>(() =>
            Sd.BuildDisclosures(new BuildDisclosuresInput { Vc = Obj("{}"), HashAlgorithm = "md5" }));
    }

    [Fact]
    public void Decoys()
    {
        const string payload = "{\"o\":{},\"n\":null,\"s\":\"x\",\"a\":[1,2]}";
        var r = Build(payload, null, new DecoyConfig { Path = "", Count = 2 }, new DecoyConfig { Path = "o", Count = 1 },
            new DecoyConfig { Path = "a[0]", Count = 1 }, new DecoyConfig { Path = "n", Count = 1 },
            new DecoyConfig { Path = "nope", Count = 1 }, new DecoyConfig { Path = "o", Count = 0 });
        Assert.Empty(r.Disclosures);
        Assert.Equal("sha-256", r.ProcessedVc["_sd_alg"]);
        Assert.Equal(3, ((List<object?>)r.ProcessedVc["_sd"]!).Count); // 2 at root + 1 through the null field
        Assert.Single((List<object?>)((Dictionary<string, object?>)r.ProcessedVc["o"]!)["_sd"]!);
        Assert.Equal(3, ((List<object?>)r.ProcessedVc["a"]!).Count);
        var ex = Assert.Throws<InvalidOperationException>(() => Build(payload, null, new DecoyConfig { Path = "s", Count = 1 }));
        Assert.Contains("not an object", ex.Message);
    }

    [Theory]
    [InlineData("", false)]
    [InlineData("aaa.bbb.ccc", false)]
    [InlineData("aaa.bbb.ccc~D1~D2~", true)]
    [InlineData("not-a-jwt~x~", false)]
    [InlineData("\"aaa.bbb.ccc~\"", true)]
    [InlineData("aaa.bbb.~", true)]
    [InlineData("aaa.bbb..~", false)]   // Go trims one trailing dot only
    public void IsSdJwt(string raw, bool want) => Assert.Equal(want, Sd.IsSdJwt(raw));

    [Fact]
    public void Parse_Variants()
    {
        var d = Disclosure("[\"s\",\"a\",1]");
        Assert.Single(Sd.Parse("a.b.c~" + d).Disclosures);                       // no trailing ~
        Assert.Empty(Sd.Parse("a.b.c~~~").Disclosures);
        Assert.Throws<InvalidOperationException>(() => Sd.Parse("a.b.c"));
        var ex = Assert.Throws<InvalidOperationException>(() => Sd.Parse("a.b.c~" + d + "~x.y.z"));
        Assert.Contains("key binding JWT", ex.Message);
        Assert.Equal("a.b.c~", Sd.BuildSdJwtPresentation("a.b.c", []));
        Assert.Equal("a.b.c~x~y~", Sd.BuildSdJwtPresentation("a.b.c", ["x", "", "y"]));
    }

    [Theory]
    [InlineData("[1]")]
    [InlineData("[1,2,3,4]")]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("[1,\"v\"]")]
    [InlineData("[\"s\",1,\"v\"]")]
    [InlineData("[\"s\",")]
    public void Disclosure_BadShapes(string json) =>
        Assert.Throws<InvalidOperationException>(() => Sd.DecodeDisclosures([Disclosure(json)]));

    [Fact]
    public void Disclosure_DuplicateMemberKeepsLast()
    {
        var decoded = Sd.DecodeDisclosures([Disclosure("[\"s\",\"a\",{\"k\":1,\"k\":2}]")]);
        Assert.Equal(2.0, ((Dictionary<string, object?>)decoded[0].Value!)["k"]);
    }

    [Fact]
    public void Reconstruct_Rejections()
    {
        var field = Disclosure("[\"s\",\"a\",1]");
        var r = Build("{\"a\":1}", ["a"]);
        void Rejects(string payload, string[] disclosures, string message) => Assert.Contains(message,
            Assert.Throws<InvalidOperationException>(() => Sd.Reconstruct(Obj(payload), disclosures, true)).Message);

        Rejects("{}", [field], "matches nothing");
        Rejects("{}", [field, field], "more than once");
        Rejects("{\"_sd\":\"x\"}", [], "_sd must be an array");
        Rejects("{\"_sd\":null}", [], "_sd must be an array");
        Rejects("{\"_sd\":[\"h\",\"h\"]}", [], "duplicate digest");
        Rejects("{\"a\":[{\"...\":\"h\"},{\"...\":\"h\"}]}", [], "duplicate digest");
        Rejects("{\"o\":{\"_sd\":[\"h\"]},\"a\":[{\"...\":\"h\"}]}", [], "referenced more than once");
        Rejects("{\"_sd_alg\":\"md5\"}", [], "unsupported _sd_alg");
        Assert.Empty(Sd.Reconstruct(Obj("{\"_sd_alg\":\"md5\"}"), [], validateAlg: false));
        Assert.Throws<InvalidOperationException>(() => Sd.Reconstruct(Obj("{}"), ["!!"], true));
        // non-strings in _sd and empty disclosure strings are skipped
        Assert.Empty(Sd.Reconstruct(Obj("{\"_sd\":[1,null,\"unknown\"]}"), [""], true));
        Assert.Equal(1.0, Sd.Reconstruct(r.ProcessedVc, r.Disclosures, true)["a"]);

        // each disclosure kind is refused in the other context, and a name may not already be present
        var elem = Disclosure("[\"s\",1]");
        string Digest(string d) => U.Base64UrlEncode(System.Security.Cryptography.SHA256.HashData(Encoding.ASCII.GetBytes(d)));
        Rejects("{\"_sd\":[\"" + Digest(elem) + "\"]}", [elem], "array element disclosure used in object context");
        Rejects("{\"t\":[{\"...\":\"" + Digest(field) + "\"}]}", [field], "object field disclosure used in array context");
        Rejects("{\"a\":0,\"_sd\":[\"" + Digest(field) + "\"]}", [field], "duplicate field");
    }
}
