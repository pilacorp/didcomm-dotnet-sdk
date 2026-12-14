using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Util;

/// <summary>
/// The shape of a Go value, to read JSON as encoding/json reads it into that value: member names match in any case, a
/// repeated member is decoded into what the earlier one left (objects merge), null leaves a string or struct as it was
/// and clears a pointer, slice or map, an unpaired surrogate is U+FFFD.
/// </summary>
internal sealed class GoShape
{
    private enum Kind { String, Int, Time, Any, Map, Pointer, Struct, List }

    // ponytail: JSON other than a JSON-LD document (JsonLdMaxDepth) nests at most this deep (Go: 10000). What walks
    // it is not run on a stack sized for the depth, and a walk past some hundred levels fills a thread-pool stack,
    // which ends the process.
    public const int MaxDepth = 256;

    /// <summary>
    /// For serializing and reading documents: System.Text.Json stops at 64 levels by default. A few levels are left for
    /// what wraps a document.
    /// </summary>
    public static readonly JsonSerializerOptions Deep = new() { MaxDepth = MaxDepth + 8 };

    /// <summary>
    /// A JSON-LD document (a JSON credential or presentation) nests as deep as Go reads one. What walks such a document
    /// runs on a stack sized for it (<see cref="DeepStack"/>).
    /// </summary>
    public const int JsonLdMaxDepth = 10000;

    /// <summary><see cref="Deep"/> for a JSON-LD document: <see cref="JsonLdMaxDepth"/> levels and the same few for a wrapper.</summary>
    public static readonly JsonSerializerOptions DeepJsonLd = new() { MaxDepth = JsonLdMaxDepth + 8 };

    private readonly Kind _kind;
    private readonly GoShape? _of;
    private readonly (string Name, GoShape Shape)[] _fields;

    private GoShape(Kind kind, GoShape? of = null, (string, GoShape)[]? fields = null) =>
        (_kind, _of, _fields) = (kind, of, fields ?? []);

    public static readonly GoShape String = new(Kind.String);
    /// <summary>int: a JSON integer literal that fits 64 bits; "5.0", "1e2", a string or a bool is refused.</summary>
    public static readonly GoShape Int = new(Kind.Int);
    /// <summary>*time.Time: every occurrence must be an RFC 3339 time (else <see cref="FormatException"/>).</summary>
    public static readonly GoShape Time = new(Kind.Time);
    /// <summary>interface{}: replaced whole.</summary>
    public static readonly GoShape Any = new(Kind.Any);
    /// <summary>map[string]interface{}: repeated objects merge key by key.</summary>
    public static readonly GoShape Map = new(Kind.Map);
    public static GoShape Pointer(GoShape of) => new(Kind.Pointer, of);
    public static GoShape List(GoShape of) => new(Kind.List, of);
    public static GoShape Struct(params (string Name, GoShape Shape)[] fields) => new(Kind.Struct, fields: fields);

    /// <summary>The value under its declared member names; throws <see cref="JsonException"/> where Go fails.</summary>
    public JsonNode? Decode(string json)
    {
        using var document = Parse(json);
        return Into(null, document.RootElement);
    }

    /// <summary>The document, nested as deep as Go allows.</summary>
    public static JsonDocument Parse(string json, int maxDepth = 10000) =>
        JsonDocument.Parse(ReplaceLoneSurrogates(json), new JsonDocumentOptions { MaxDepth = maxDepth });

    /// <summary>
    /// Like <see cref="Parse(string, int)"/> for a document that is then walked recursively: at most
    /// <see cref="MaxDepth"/> levels; invalid UTF-8 reads as U+FFFD.
    /// </summary>
    public static JsonDocument ParseDocument(ReadOnlySpan<byte> utf8, int maxDepth = MaxDepth) =>
        Parse(Encoding.UTF8.GetString(utf8), maxDepth);

    /// <summary>
    /// encoding/json's member-name match for a field with an ASCII name: ASCII letters in any case, and also U+017F
    /// (long s) as s and U+212A (Kelvin sign) as k, which Go's simple case folding maps to ASCII. OrdinalIgnoreCase
    /// folds neither, and folds nothing else to ASCII that Go does not.
    /// </summary>
    public static bool EqualFold(string member, string field)
    {
        if (member.Length != field.Length) return false;
        for (var i = 0; i < member.Length; i++)
        {
            var c = member[i] switch { '\u017f' => 's', '\u212a' => 'k', var x => x };
            var f = field[i];
            if (c == f) continue;
            if (!(c < 128 && f < 128 && char.IsAsciiLetter(c) && char.IsAsciiLetter(f) && (c | 0x20) == (f | 0x20))) return false;
        }
        return true;
    }

    private JsonNode? Into(JsonNode? current, JsonElement e)
    {
        if (e.ValueKind == JsonValueKind.Null) return _kind is Kind.String or Kind.Int or Kind.Struct ? current : null;
        switch (_kind)
        {
            case Kind.Int:
                Expect(e, JsonValueKind.Number);
                return long.TryParse(e.GetRawText(), System.Globalization.NumberStyles.AllowLeadingSign,
                    System.Globalization.CultureInfo.InvariantCulture, out var n)
                    ? JsonValue.Create(n)
                    : throw new JsonException($"number {e.GetRawText()} does not fit an int");
            case Kind.String:
                Expect(e, JsonValueKind.String);
                return JsonValue.Create(e.GetString());
            case Kind.Time:
                Expect(e, JsonValueKind.String);
                var time = e.GetString()!;
                Rfc3339.Normalize(time);
                return JsonValue.Create(time);
            case Kind.Pointer:
                return _of!.Into(current, e);
            case Kind.Struct:
                Expect(e, JsonValueKind.Object);
                var obj = current as JsonObject ?? new JsonObject();
                foreach (var member in e.EnumerateObject())
                {
                    var (name, shape) = Array.Find(_fields, f => EqualFold(member.Name, f.Name));
                    if (name == null) continue;
                    var before = obj[name];
                    obj.Remove(name);
                    var after = shape.Into(before, member.Value);
                    if (after != null || member.Value.ValueKind != JsonValueKind.Null) obj[name] = after;
                }
                return obj;
            case Kind.List:
                Expect(e, JsonValueKind.Array);
                var old = current as JsonArray;
                var list = new JsonArray();
                var i = 0;
                foreach (var item in e.EnumerateArray())
                {
                    var before = i < old?.Count ? old[i]?.DeepClone() : null;
                    list.Add(_of!.Into(before, item) ?? _of.Zero());
                    i++;
                }
                return list;
            case Kind.Map:
                Expect(e, JsonValueKind.Object);
                var map = current as JsonObject ?? new JsonObject();
                foreach (var member in e.EnumerateObject()) map[member.Name] = Free(member.Value);
                return map;
            default:
                return Free(e);
        }
    }

    // Past MaxDepth a free value is kept as written (repeated members and all), so nothing recurses over it.
    private static JsonNode? Free(JsonElement e)
    {
        var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(e.GetRawText()), new JsonReaderOptions { MaxDepth = 10000 });
        var deepest = 0;
        while (reader.Read())
        {
            deepest = Math.Max(deepest, reader.CurrentDepth);
            if (reader.TokenType == JsonTokenType.Number && !(reader.TryGetDouble(out var d) && double.IsFinite(d)))
                throw new JsonException("number is out of range for a float64");
        }
        if (deepest < MaxDepth) return LastWins(e);
        return e.ValueKind == JsonValueKind.Array ? JsonArray.Create(e.Clone()) : JsonObject.Create(e.Clone());
    }

    private JsonNode? Zero() => _kind switch
    {
        Kind.String => JsonValue.Create(""),
        Kind.Int => JsonValue.Create(0L),
        Kind.Struct => new JsonObject(),
        _ => null,
    };

    private static void Expect(JsonElement e, JsonValueKind kind)
    {
        if (e.ValueKind != kind) throw new JsonException($"cannot unmarshal {e.ValueKind} into a Go value for {kind}");
    }

    /// <summary>A free value: of repeated members the last wins.</summary>
    public static JsonNode? LastWins(JsonElement e, int depth = 0)
    {
        if (depth > MaxDepth) throw new JsonException($"nesting deeper than {MaxDepth}");
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                var obj = new JsonObject();
                foreach (var member in e.EnumerateObject()) obj[member.Name] = LastWins(member.Value, depth + 1);
                return obj;
            case JsonValueKind.Array:
                var list = new JsonArray();
                foreach (var item in e.EnumerateArray()) list.Add(LastWins(item, depth + 1));
                return list;
            case JsonValueKind.Null:
                return null;
            default:
                return JsonValue.Create(e.Clone());
        }
    }

    // Go's encoding/json decodes an unpaired \uD800-\uDFFF escape as U+FFFD; System.Text.Json throws on it.
    public static string ReplaceLoneSurrogates(string json)
    {
        if (!json.Contains("\\u", StringComparison.Ordinal)) return json;
        var sb = new StringBuilder(json.Length);
        var inString = false;
        for (var i = 0; i < json.Length; i++)
        {
            var c = json[i];
            if (c == '"') inString = !inString;
            if (!inString || c != '\\' || i + 1 >= json.Length)
            {
                sb.Append(c);
                continue;
            }
            if (json[i + 1] != 'u' || !TryHex4(json, i + 2, out var u) || !char.IsSurrogate(u))
            {
                sb.Append(c).Append(json[i + 1]); // copies the escaped char, so an escaped quote stays in the string
                i++;
                continue;
            }
            if (char.IsHighSurrogate(u) && i + 11 < json.Length && json[i + 6] == '\\' && json[i + 7] == 'u'
                && TryHex4(json, i + 8, out var low) && char.IsLowSurrogate(low))
            {
                sb.Append(json, i, 12);
                i += 11;
                continue;
            }
            sb.Append("\\ufffd");
            i += 5;
        }
        return sb.ToString();
    }

    private static bool TryHex4(string s, int at, out char c)
    {
        c = '\0';
        if (at + 4 > s.Length
            || !ushort.TryParse(s.AsSpan(at, 4), System.Globalization.NumberStyles.AllowHexSpecifier, null, out var v))
            return false;
        c = (char)v;
        return true;
    }
}
