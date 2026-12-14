using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;
using Xunit;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

public class GoJsonMapTests
{
    private static string Go(string section, string name) => GoGaps.Item(section).GetProperty(name).GetString()!;

    private static string Text(byte[] json) => Encoding.UTF8.GetString(json);

    [Fact]
    public void ToJson_WritesGosBytes() // DI-A01
    {
        var parsed = JsonSerializer.Deserialize<JsonMap>(Go("toJson", "input"))!;
        Assert.Equal(Go("toJson", "output"), Text(parsed.ToJSON()));

        // Values set in code keep their type, as Go's int64 or float32 in a map do.
        var typed = new JsonMap
        {
            ["i"] = 9007199254740993L, ["u"] = ulong.MaxValue, ["f"] = 1e21, ["g"] = 0.1f, ["n"] = 0.0,
            ["s"] = new[] { "<", "&" }, ["bytes"] = new byte[] { 1, 2, 255 }, ["nil"] = null!,
            ["m"] = new Dictionary<string, object> { ["b"] = 1, ["a"] = 2.5 },
        };
        Assert.Equal(Go("toJson", "typedOutput"), Text(typed.ToJSON()));
    }

    private sealed class Person
    {
        [JsonPropertyName("name")]
        public string Name { get; set; } = "";

        [JsonPropertyName("age"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public int Age { get; set; }

        [JsonPropertyName("tags"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public List<string>? Tags { get; set; }
    }

    private static string Util(string name) => Go("util", name);

    // Compares as Go writes a map: sorted keys, numbers read from JSON as float64.
    private static void Same(string name, Dictionary<string, object>? actual) =>
        Assert.Equal(Util(name), Text(new JsonMapCopy(actual!).ToJSON()));

    [Fact]
    public void CustomFieldHelpers_BehaveAsGo() // CM-A29
    {
        Dictionary<string, object> Custom() => new()
        {
            ["name"] = "ignored", ["z"] = "<custom>", ["a"] = 1, ["big"] = 9007199254740993L,
        };
        var person = new Person { Name = "An" };
        Assert.Equal(Util("marshaled"), Text(U.MarshalWithCustomFields(person, Custom())));
        Assert.Equal(Util("merged"), Text(new JsonMapCopy(U.MergeCustomFields(person, Custom())!).ToJSON()));
        Assert.Equal(Util("fromText"), Text(U.MarshalWithCustomFields("""{"n":9007199254740993,"name":"x"}""", Custom())));
        Assert.Equal(Util("nothing"), Text(U.MarshalWithCustomFields("null", null)));
        Assert.Throws<InvalidOperationException>(() => U.MergeCustomFields("null", Custom())); // Go panics

        var rest = new Dictionary<string, object> { ["preset"] = 1, ["extra"] = "overwritten" };
        var value = U.UnmarshalWithCustomFields<Person>(Encoding.UTF8.GetBytes(Util("data")), rest)!;
        Assert.Equal(Util("value"), JsonSerializer.Serialize(value));
        Assert.Equal(Util("rest"), Text(new JsonMapCopy(rest).ToJSON()));

        var obj = new Dictionary<string, object> { ["a"] = 1, ["b"] = "two" };
        U.AddCustomFields(obj, new Dictionary<string, object> { ["a"] = 9, ["c"] = null! });
        Assert.Equal(Util("added"), Text(new JsonMapCopy(obj).ToJSON()));
    }

    private sealed class JsonMapCopy : JsonMap
    {
        public JsonMapCopy(Dictionary<string, object> source)
        {
            foreach (var (key, value) in source) this[key] = value;
        }
    }

    [Fact]
    public void ObjectHelpers_BehaveAsGo() // CM-A29
    {
        Dictionary<string, object> In() => U.ToMap("""{"a":1,"b":2,"c":null}""")!;
        var (fields, rest) = U.SplitJsonObj(In(), "a", "c", "missing");
        Same("splitFields", fields);
        Same("splitRest", rest);
        Same("shallow", U.ShallowCopyObj(In()));
        Same("except", U.CopyExcept(In(), "a", "missing"));
        Same("select", U.Select(In(), "a", "c", "missing"));
        Same("toMap", U.ToMap(Encoding.UTF8.GetBytes("""{"k":1,"k":2,"big":9007199254740993}""")));
        Same("toMapStruct", U.ToMap(new Person { Name = "An", Age = 3 }));
        Assert.Null(U.ToMap("null"));
        Assert.Throws<JsonException>(() => U.ToMap("[1]"));

        var inner = new Dictionary<string, object> { ["d"] = 2 };
        var names = new[] { "x" };
        var source = new Dictionary<string, object>
        {
            ["a"] = 1, ["b"] = new Dictionary<string, object> { ["c"] = new List<object> { inner } }, ["e"] = null!,
        };
        var copy = U.DeepCopyMap(source);
        ((Dictionary<string, object>)((List<object>)((Dictionary<string, object>)copy["b"])["c"])[0])["d"] = 99;
        Assert.Equal(Util("deepSource"), Text(new JsonMapCopy(source).ToJSON()));
        Assert.Equal(Util("deepCopy"), Text(new JsonMapCopy(copy).ToJSON()));
        Assert.Same(names, U.DeepCopyMap(new Dictionary<string, object> { ["n"] = names })["n"]);
        Assert.IsType<int>(copy["a"]);
    }
}
