using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Vc;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Util;

/// <summary>
/// Utility functions for JSON and credential operations.
/// </summary>
public static class Util
{
    /// <summary>
    /// Serializes types to JSON-LD compatible format.
    /// </summary>
    public static object SerializeTypes(List<string> types)
    {
        if (types.Count == 0)
        {
            return null!;
        }
        if (types.Count == 1)
        {
            return types[0];
        }
        return MapSlice(types, t => (object)t);
    }

    /// <summary>
    /// Transforms a slice of type T to a slice of type U using a mapping function.
    /// </summary>
    public static List<U> MapSlice<T, U>(List<T> slice, Func<T, U> mapFn)
    {
        var result = new List<U>(slice.Count);
        foreach (var v in slice)
        {
            result.Add(mapFn(v));
        }
        return result;
    }

    /// <summary>
    /// Validates and converts a slice of JSON-LD context entries.
    /// </summary>
    public static List<object> SerializeContexts(List<object> contexts)
    {
        var validated = new List<object>(contexts.Count);
        for (int i = 0; i < contexts.Count; i++)
        {
            var ctx = contexts[i];
            if (ctx == null)
            {
                throw new ArgumentException($"Failed to validate context: context entry at index {i} is nil");
            }

            switch (ctx)
            {
                case string str:
                    if (string.IsNullOrEmpty(str))
                    {
                        throw new ArgumentException($"Failed to validate context: context string at index {i} is empty");
                    }
                    validated.Add(str);
                    break;
                case Dictionary<string, object> ctxMap:
                    if (ctxMap.ContainsKey("@context"))
                    {
                        throw new ArgumentException($"Failed to validate context: context object at index {i} must not contain nested @context");
                    }
                    foreach (var kvp in ctxMap)
                    {
                        if (string.IsNullOrEmpty(kvp.Key))
                        {
                            throw new ArgumentException($"Failed to validate context: context object at index {i} has empty key");
                        }
                        if (kvp.Value is string strValue && string.IsNullOrEmpty(strValue))
                        {
                            throw new ArgumentException($"Failed to validate context: context object at index {i} has empty string value for key \"{kvp.Key}\"");
                        }
                    }
                    validated.Add(ctxMap);
                    break;
                default:
                    throw new ArgumentException($"Failed to validate context: invalid context entry at index {i}: must be string or map, got {ctx.GetType()}");
            }
        }
        return validated;
    }

    /// <summary>
    /// Splits JSON object into provided fields and rest.
    /// </summary>
    public static (Dictionary<string, object> fields, Dictionary<string, object> rest) SplitJsonObj(
        Dictionary<string, object>? json, params string[] fields)
    {
        var fieldsMap = new Dictionary<string, object>();
        var rest = new Dictionary<string, object>();

        foreach (var kvp in json ?? []) // a null map reads as empty, like Go's nil map
        {
            if (fields.Contains(kvp.Key))
            {
                fieldsMap[kvp.Key] = kvp.Value;
            }
            else
            {
                rest[kvp.Key] = kvp.Value;
            }
        }

        return (fieldsMap, rest);
    }

    /// <summary>
    /// Creates a shallow copy of a JSON object.
    /// </summary>
    public static Dictionary<string, object> ShallowCopyObj(Dictionary<string, object>? json)
    {
        var result = new Dictionary<string, object>();
        foreach (var kvp in json ?? [])
        {
            result[kvp.Key] = kvp.Value;
        }
        return result;
    }

    /// <summary>
    /// Copies all fields except fields with given names.
    /// </summary>
    public static Dictionary<string, object> CopyExcept(Dictionary<string, object>? json, params string[] fields)
    {
        var newJson = ShallowCopyObj(json);
        foreach (var field in fields)
        {
            newJson.Remove(field);
        }
        return newJson;
    }

    /// <summary>
    /// Selects the fields with given names; a missing one comes out as null.
    /// </summary>
    public static Dictionary<string, object> Select(Dictionary<string, object>? json, params string[] fields)
    {
        var newJson = new Dictionary<string, object>();
        foreach (var field in fields)
        {
            newJson[field] = json?.GetValueOrDefault(field)!;
        }
        return newJson;
    }

    /// <summary>
    /// Converts object, string or bytes to JSON object represented by map; null for a JSON null (Go's nil map).
    /// </summary>
    public static Dictionary<string, object>? ToMap(object v)
    {
        return DeepStack.For(v, () =>
        {
            var json = v switch
            {
                byte[] bytes => bytes,
                string str => System.Text.Encoding.UTF8.GetBytes(str),
                _ => JsonSerializer.SerializeToUtf8Bytes(v, GoShape.DeepJsonLd),
            };
            return JsonSerializer.Deserialize<Dictionary<string, object>>(json, GoShape.DeepJsonLd);
        });
    }

    /// <summary>The map of <paramref name="v"/> plus every custom field whose name it does not already have.</summary>
    public static Dictionary<string, object>? MergeCustomFields(object? v, Dictionary<string, object>? customFields)
    {
        var map = ToMap(v!);
        if (customFields is { Count: > 0 })
        {
            AddCustomFields(
                map ?? throw new InvalidOperationException("cannot add custom fields to a JSON null"), customFields);
        }
        return map;
    }

    /// <summary>Adds to <paramref name="obj"/> every custom field whose name it does not already have.</summary>
    public static void AddCustomFields(Dictionary<string, object> obj, Dictionary<string, object>? customFields)
    {
        foreach (var (key, value) in customFields ?? [])
        {
            obj.TryAdd(key, value);
        }
    }

    /// <summary>Go encoding/json bytes of <see cref="MergeCustomFields"/>.</summary>
    public static byte[] MarshalWithCustomFields(object? v, Dictionary<string, object>? customFields) =>
        GoMarshal(MergeCustomFields(v, customFields));

    private static readonly JsonSerializerOptions AnyCase = new() { PropertyNameCaseInsensitive = true, MaxDepth = GoShape.Deep.MaxDepth };

    /// <summary>
    /// Reads <paramref name="data"/> as <typeparamref name="T"/> (names match in any case, as Go) and puts into
    /// <paramref name="customFields"/> every member that serializing the result does not write.
    /// </summary>
    public static T? UnmarshalWithCustomFields<T>(byte[] data, Dictionary<string, object> customFields)
    {
        var value = JsonSerializer.Deserialize<T>(data, AnyCase);
        var known = ToMap(JsonSerializer.SerializeToElement(value, GoShape.Deep));
        foreach (var (key, field) in ToMap(data) ?? [])
        {
            if (known?.ContainsKey(key) != true)
            {
                customFields[key] = field;
            }
        }
        return value;
    }

    /// <summary>
    /// Copies the map and every nested object map and object list; other values keep their type and are shared.
    /// </summary>
    public static Dictionary<string, object> DeepCopyMap(Dictionary<string, object> source) =>
        DeepStack.For(source, () => CopyMap(source));

    private static Dictionary<string, object> CopyMap(Dictionary<string, object> source) =>
        source.ToDictionary(kv => kv.Key, kv => DeepCopyValue(kv.Value));

    private static object DeepCopyValue(object value) => value switch
    {
        Dictionary<string, object> map => CopyMap(map),
        List<object> list => list.Select(DeepCopyValue).ToList(),
        object[] array when array.GetType() == typeof(object[]) => array.Select(DeepCopyValue).ToArray(),
        _ => value,
    };

    /// <summary>
    /// Go encoding/json bytes of a map: compact, keys sorted, &lt; &gt; &amp; U+2028 U+2029 escaped. A number read
    /// from JSON (a <see cref="JsonElement"/>) is written as the float64 Go decodes it to; a .NET number keeps its type.
    /// </summary>
    internal static byte[] GoMarshal(object? value) => CredentialHelper.GoJson(Plain(value));

    private static object? Plain(object? value) => DeepStack.For(value, () => PlainCore(value));

    private static object? PlainCore(object? value) => value switch
    {
        JsonElement e => e.ValueKind switch
        {
            JsonValueKind.Object => e.EnumerateObject().GroupBy(p => p.Name)
                .ToDictionary(g => g.Key, g => PlainCore(g.Last().Value)),
            JsonValueKind.Array => e.EnumerateArray().Select(x => PlainCore(x)).ToList(),
            JsonValueKind.String => e.GetString(),
            JsonValueKind.Number => e.GetDouble(),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null,
        },
        null or string or byte[] or bool or sbyte or byte or short or ushort or int or uint or long or ulong
            or float or double or decimal => value,
        System.Collections.IDictionary map => map.Keys.Cast<string>().ToDictionary(k => k, k => PlainCore(map[k])),
        System.Collections.IList list => list.Cast<object?>().Select(PlainCore).ToList(),
        _ => PlainCore(JsonSerializer.SerializeToElement(value, GoShape.DeepJsonLd)),
    };

    /// <summary>
    /// Encodes bytes to base64url string.
    /// </summary>
    public static string Base64UrlEncode(byte[] input)
    {
        var base64 = Convert.ToBase64String(input);
        return base64.Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    /// <summary>
    /// Go base64.RawURLEncoding, as v1.14.1 reads credential JWTs, SD-JWT disclosures, JWK members, status lists and
    /// JWE parts: unpadded base64url; line breaks are skipped and unused trailing bits ignored, so one byte string has
    /// several spellings. Throws <see cref="FormatException"/>.
    /// </summary>
    public static byte[] RawUrlDecode(string input)
    {
        input = input.Replace("\r", "").Replace("\n", "");
        if (input.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) || input.Length % 4 == 1)
        {
            throw new FormatException("illegal base64url data");
        }
        return Convert.FromBase64String(input.Replace('-', '+').Replace('_', '/').PadRight((input.Length + 3) / 4 * 4, '='));
    }

    /// <summary>
    /// Decodes unpadded base64url strictly, like Go jose.DecodeSegment
    /// (base64.RawURLEncoding.Strict() plus no line breaks): only [A-Za-z0-9-_],
    /// no '=', no whitespace, and the unused trailing bits must be zero, so each
    /// byte string has exactly one accepted spelling. Throws <see cref="FormatException"/>.
    /// </summary>
    public static byte[] Base64UrlDecode(string input)
    {
        foreach (var c in input)
        {
            if (c is not ((>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_'))
            {
                throw new FormatException($"invalid base64url character '{c}'");
            }
        }
        var base64 = input.Replace('-', '+').Replace('_', '/');
        switch (base64.Length % 4)
        {
            case 1: throw new FormatException("invalid base64url length");
            case 2: base64 += "=="; break;
            case 3: base64 += "="; break;
        }
        var bytes = Convert.FromBase64String(base64);
        if (Base64UrlEncode(bytes) != input)
        {
            throw new FormatException("non-canonical base64url: trailing bits are not zero");
        }
        return bytes;
    }

    /// <summary>
    /// Removes the "0x" prefix from a hex string if present, but preserves leading zeros in the actual key.
    /// </summary>
    public static string RemoveHexPrefix(string hex)
    {
        if (string.IsNullOrEmpty(hex))
        {
            return hex;
        }

        // Only remove "0x" prefix, not leading zeros
        if (hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return hex.Substring(2);
        }

        return hex;
    }
}

