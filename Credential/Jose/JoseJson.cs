using System.Collections;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Jose;

/// <summary>A JSON number kept as its original text (Go json.Number), so no digit is lost.</summary>
public sealed record JsonNumber(string Value)
{
    public override string ToString() => Value;
}

/// <summary>
/// Strict base64url and JSON of Go's jose package. Decoded JSON is Dictionary&lt;string, object?&gt;,
/// List&lt;object?&gt;, string, <see cref="JsonNumber"/>, bool or null.
/// </summary>
public static class JoseJson
{
    /// <summary>Deepest nesting of objects plus arrays <see cref="Decode"/> accepts.</summary>
    public const int MaxDepth = 64;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly Regex NumberSyntax = new(@"\A-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?\z", RegexOptions.CultureInvariant);

    /// <summary>base64url without padding.</summary>
    public static string EncodeSegment(byte[] bytes) => U.Base64UrlEncode(bytes);

    /// <summary>Strict unpadded base64url: one accepted spelling per byte string.</summary>
    public static byte[] DecodeSegment(string segment)
    {
        try
        {
            return U.Base64UrlDecode(segment);
        }
        catch (FormatException e)
        {
            throw Malformed("base64url: " + e.Message);
        }
    }

    // ---- reading --------------------------------------------------------------

    /// <summary>
    /// Exactly one JSON value: valid UTF-8, no duplicate key at any depth (compared after unescaping),
    /// at most <see cref="MaxDepth"/> levels, nothing but whitespace after it.
    /// </summary>
    public static object? Decode(byte[] data)
    {
        CheckUtf8(data);
        try
        {
            var reader = new Utf8JsonReader(data, new JsonReaderOptions { MaxDepth = MaxDepth });
            reader.Read();
            var value = ReadValue(ref reader);
            reader.Read(); // throws on anything but whitespace after the value
            return value;
        }
        catch (JsonException e)
        {
            throw Malformed("JSON: " + e.GetType().Name);
        }
    }

    /// <summary><see cref="Decode"/> for a value that must be an object.</summary>
    public static Dictionary<string, object?> DecodeObject(byte[] data) =>
        Decode(data) as Dictionary<string, object?> ?? throw Malformed("JSON value is not an object");

    /// <summary>
    /// Reads one top-level string member, building no other value; null when absent. Duplicates in
    /// other members and <see cref="MaxDepth"/> are not checked here (Go's limit of 10000 applies).
    /// </summary>
    public static string? DecodeStringMember(byte[] data, string name)
    {
        CheckUtf8(data);
        try
        {
            var reader = new Utf8JsonReader(data, new JsonReaderOptions { MaxDepth = 10000 });
            reader.Read();
            if (reader.TokenType != JsonTokenType.StartObject) throw Malformed("JSON value is not an object");
            var wanted = Encoding.UTF8.GetBytes(name);
            var found = false;
            var isString = false;
            string? value = null;
            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                // An escape is at most 6 bytes for 1 of the name, so a longer key cannot match.
                var match = !reader.ValueIsEscaped
                    ? reader.ValueSpan.SequenceEqual(wanted)
                    : reader.ValueSpan.Length <= 6L * wanted.Length && ReadString(ref reader) == name;
                reader.Read();
                if (match)
                {
                    if (found) throw Malformed("JSON: duplicate key " + JoseException.Quote(name));
                    found = true;
                    isString = reader.TokenType == JsonTokenType.String;
                    if (isString) value = ReadString(ref reader);
                }
                reader.Skip();
            }
            reader.Read(); // trailing data
            if (found && !isString) throw Malformed($"JSON: member {JoseException.Quote(name)} is not a string");
            return value;
        }
        catch (JsonException e)
        {
            throw Malformed("JSON: " + e.GetType().Name);
        }
    }

    private static void CheckUtf8(byte[] data)
    {
        try
        {
            StrictUtf8.GetCharCount(data);
        }
        catch (DecoderFallbackException)
        {
            throw Malformed("JSON is not valid UTF-8");
        }
    }

    private static object? ReadValue(ref Utf8JsonReader reader)
    {
        switch (reader.TokenType)
        {
            case JsonTokenType.StartObject:
                var obj = new Dictionary<string, object?>();
                while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
                {
                    var key = ReadString(ref reader);
                    reader.Read();
                    if (!obj.TryAdd(key, ReadValue(ref reader))) throw Malformed("JSON: duplicate key " + JoseException.Quote(key));
                }
                return obj;
            case JsonTokenType.StartArray:
                var array = new List<object?>();
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) array.Add(ReadValue(ref reader));
                return array;
            case JsonTokenType.String:
                return ReadString(ref reader);
            case JsonTokenType.Number:
                return new JsonNumber(Encoding.ASCII.GetString(reader.ValueSpan));
            case JsonTokenType.True:
                return true;
            case JsonTokenType.False:
                return false;
            default:
                return null;
        }
    }

    // Utf8JsonReader.GetString throws on an unpaired escaped surrogate; Go reads it as U+FFFD.
    private static string ReadString(ref Utf8JsonReader reader)
    {
        var raw = Encoding.UTF8.GetString(reader.ValueSpan);
        if (!reader.ValueIsEscaped) return raw;
        var b = new StringBuilder(raw.Length);
        for (var i = 0; i < raw.Length; i++)
        {
            if (raw[i] != '\\')
            {
                b.Append(raw[i]);
                continue;
            }
            var c = raw[++i]; // the reader has checked every escape
            if (c != 'u')
            {
                b.Append(c switch { 'b' => '\b', 'f' => '\f', 'n' => '\n', 'r' => '\r', 't' => '\t', _ => c });
                continue;
            }
            var unit = (char)ushort.Parse(raw.AsSpan(i + 1, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            i += 4;
            b.Append(unit);
        }
        // Pairs up the surrogates just appended; a lone one becomes U+FFFD.
        for (var i = 0; i < b.Length; i++)
        {
            if (char.IsHighSurrogate(b[i]) && i + 1 < b.Length && char.IsLowSurrogate(b[i + 1])) i++;
            else if (char.IsSurrogate(b[i])) b[i] = '\uFFFD';
        }
        return b.ToString();
    }

    // ---- writing --------------------------------------------------------------

    /// <summary>
    /// Go jose.EncodeJSON: compact, keys sorted by code point, no HTML escaping, UTF-8 kept,
    /// U+2028 and U+2029 escaped, an unpaired surrogate written as \uFFFD. A JsonElement or JsonNode
    /// keeps its own text, only compacted (Go json.RawMessage).
    /// </summary>
    public static byte[] Encode(object? value)
    {
        var b = new StringBuilder();
        Write(b, value, 0);
        return Encoding.UTF8.GetBytes(b.ToString());
    }

    private static void Write(StringBuilder b, object? value, int depth)
    {
        // Stops a cycle before it overflows the stack, which would end the process.
        if (depth > 100_000 || !RuntimeHelpers.TryEnsureSufficientExecutionStack()) throw Invalid("value nests too deep or holds a cycle");
        switch (value)
        {
            case null:
                b.Append("null");
                break;
            case bool flag:
                b.Append(flag ? "true" : "false");
                break;
            case string s:
                WriteString(b, s);
                break;
            case JsonNumber n:
                if (!NumberSyntax.IsMatch(n.Value)) throw Invalid("not a JSON number: " + JoseException.Quote(n.Value));
                b.Append(n.Value);
                break;
            case sbyte or byte or short or ushort or int or uint or long or ulong or decimal or System.Numerics.BigInteger:
                b.Append(((IFormattable)value).ToString(null, CultureInfo.InvariantCulture));
                break;
            case float f:
                WriteDouble(b, double.Parse(f.ToString("R", CultureInfo.InvariantCulture), CultureInfo.InvariantCulture));
                break;
            case double d:
                WriteDouble(b, d);
                break;
            case JsonElement element:
                WriteRaw(b, element);
                break;
            // A node is walked, not ToJsonString'ed: that escapes non-ASCII and replaces bytes that are not UTF-8.
            case JsonObject node:
                WriteNode(b, node, depth);
                break;
            case JsonValue node when node.TryGetValue<JsonElement>(out var parsed):
                WriteRaw(b, parsed);
                break;
            case JsonValue node when node.TryGetValue<string>(out var text):
                WriteString(b, text);
                break;
            case JsonValue node:
                using (var doc = JsonDocument.Parse(node.ToJsonString())) WriteRaw(b, doc.RootElement);
                break;
            case byte[] bytes:
                WriteString(b, Convert.ToBase64String(bytes));
                break;
            case IDictionary map:
                var keys = new List<string>(map.Count);
                foreach (var k in map.Keys) keys.Add(k as string ?? throw Invalid("object key is not a string"));
                keys.Sort(CompareUtf8);
                b.Append('{');
                for (var i = 0; i < keys.Count; i++)
                {
                    if (i > 0) b.Append(',');
                    WriteString(b, keys[i]);
                    b.Append(':');
                    Write(b, map[keys[i]], depth + 1);
                }
                b.Append('}');
                break;
            case IEnumerable list:
                b.Append('[');
                var first = true;
                foreach (var item in list)
                {
                    if (!first) b.Append(',');
                    first = false;
                    Write(b, item, depth + 1);
                }
                b.Append(']');
                break;
            default:
                throw Invalid("unencodable type " + value.GetType().Name);
        }
    }

    // In the node's own order, as Go keeps a json.RawMessage.
    private static void WriteNode(StringBuilder b, JsonObject node, int depth)
    {
        b.Append('{');
        try
        {
            var first = true;
            foreach (var (name, child) in node)
            {
                if (!first) b.Append(',');
                first = false;
                WriteString(b, name);
                b.Append(':');
                Write(b, child, depth + 1);
            }
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException)
        {
            throw Invalid("a JSON object holds a name twice or one that is not UTF-8");
        }
        b.Append('}');
    }

    private static void WriteDouble(StringBuilder b, double d)
    {
        if (!double.IsFinite(d)) throw Invalid("NaN and Infinity are not JSON");
        b.Append(d == 0 && double.IsNegative(d) ? "-0" : Rfc8785.NumberToJson(d));
    }

    private static void WriteRaw(StringBuilder b, JsonElement element)
    {
        string raw;
        try
        {
            raw = element.GetRawText();
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException)
        {
            throw Invalid("raw JSON is empty or not UTF-8");
        }
        if (raw.Contains('\uFFFD')) CheckRawUtf8(element);
        var inString = false;
        for (var i = 0; i < raw.Length; i++)
        {
            var c = raw[i];
            if (inString)
            {
                b.Append(c);
                if (c == '\\') b.Append(raw[++i]);
                else if (c == '"') inString = false;
            }
            else if (c is not (' ' or '\t' or '\r' or '\n'))
            {
                b.Append(c);
                inString = c == '"';
            }
        }
    }

    // GetRawText replaces invalid bytes with U+FFFD; decoding the strings throws on them instead.
    private static void CheckRawUtf8(JsonElement element)
    {
        try
        {
            // Only a string that shows U+FFFD can be at fault; GetString also throws on an escaped lone surrogate.
            if (element.ValueKind == JsonValueKind.String)
            {
                if (element.GetRawText().Contains('\uFFFD')) element.GetString();
            }
            else if (element.ValueKind == JsonValueKind.Array)
                foreach (var item in element.EnumerateArray()) CheckRawUtf8(item);
            else if (element.ValueKind == JsonValueKind.Object)
                foreach (var p in element.EnumerateObject())
                {
                    _ = p.Name;
                    CheckRawUtf8(p.Value);
                }
        }
        catch (InvalidOperationException)
        {
            throw Invalid("raw JSON is not UTF-8");
        }
    }

    private static void WriteString(StringBuilder b, string s)
    {
        b.Append('"');
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            switch (c)
            {
                case '"': b.Append("\\\""); break;
                case '\\': b.Append("\\\\"); break;
                case '\b': b.Append("\\b"); break;
                case '\f': b.Append("\\f"); break;
                case '\n': b.Append("\\n"); break;
                case '\r': b.Append("\\r"); break;
                case '\t': b.Append("\\t"); break;
                default:
                    if (c < 0x20 || c is '\u2028' or '\u2029') b.Append("\\u").Append(((int)c).ToString("x4"));
                    else if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) b.Append(c).Append(s[++i]);
                    else if (char.IsSurrogate(c)) b.Append("\\ufffd");
                    else b.Append(c);
                    break;
            }
        }
        b.Append('"');
    }

    /// <summary>Go string order (UTF-8 bytes, which is code point order); ordinal UTF-16 order differs.</summary>
    internal static int CompareUtf8(string a, string b) => Encoding.UTF8.GetBytes(a).AsSpan().SequenceCompareTo(Encoding.UTF8.GetBytes(b));

    private static JoseException Malformed(string message) => new(JoseError.Malformed, message);

    private static JoseException Invalid(string message) => new(JoseError.InvalidArgument, message);
}
