using System.Globalization;
using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Pila.CredentialSdk.DidComm.Credential.Common.Schema;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using SdJwtLib = Pila.CredentialSdk.DidComm.Credential.Common.SdJwt.SdJwt;

namespace Pila.CredentialSdk.DidComm.Credential.Vc;

/// <summary>Data model rules the credential and presentation packages share (Go internal/vcdm).</summary>
internal static class Vcdm
{
    public const string ContextV2 = "https://www.w3.org/ns/credentials/v2";

    /// <summary>True when a type property (a string or an array of strings) names <paramref name="want"/>.</summary>
    public static bool HasType(object? value, string want) => value switch
    {
        string s => s == want,
        IEnumerable<object?> list => list.Any(e => e as string == want),
        _ => false,
    };

    /// <summary>The first @context entry; a bare string is its own first entry, anything else gives "".</summary>
    public static string FirstContext(object? value) => value switch
    {
        string s => s,
        IEnumerable<object?> list => list.FirstOrDefault() as string ?? "",
        _ => "",
    };

    /// <summary>validFrom/validUntil at the current time, widened by leeway. A present non-string is refused.</summary>
    public static void CheckValidityPeriod(IReadOnlyDictionary<string, object> document, string what, TimeSpan leeway)
    {
        var now = DateTimeOffset.UtcNow;
        if (Time(document, "validFrom") is { } from && from - now > leeway)
        {
            throw new InvalidOperationException($"{what} is not valid yet");
        }
        if (Time(document, "validUntil") is { } until && now - until > leeway)
        {
            throw new InvalidOperationException($"{what} is expired");
        }
    }

    private static DateTimeOffset? Time(IReadOnlyDictionary<string, object> document, string name)
    {
        if (!document.TryGetValue(name, out var value)) return null;
        var text = value switch
        {
            string s => s,
            JsonElement { ValueKind: JsonValueKind.String } e => e.GetString()!,
            _ => throw new InvalidOperationException($"failed to parse {name}: field \"{name}\" must be a string"),
        };
        if (text.Length == 0) return null;
        return Rfc3339.TryParse(text, out var t)
            ? t
            : throw new InvalidOperationException($"failed to parse {name}: \"{text}\" is not an RFC 3339 time");
    }
}

/// <summary>
/// Helper functions for credential serialization and checks.
/// </summary>
internal static class CredentialHelper
{
    // ---- JSON model ----------------------------------------------------------

    /// <summary>
    /// Any value as Dictionary / List / string / long / double / bool / null. Integers stay exact, as the ones a
    /// Go caller puts in the contents do (parsed documents hold float64 there and here).
    /// </summary>
    public static object? Model(object? value) =>
        DeepStack.For(value, () => FromElement(JsonSerializer.SerializeToElement(value, GoShape.DeepJsonLd)));

    private static object? FromElement(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Object => e.EnumerateObject().GroupBy(p => p.Name)
            .ToDictionary(g => g.Key, g => FromElement(g.Last().Value)),
        JsonValueKind.Array => e.EnumerateArray().Select(FromElement).ToList(),
        JsonValueKind.String => e.GetString(),
        // A "-0" keeps its sign (Go float64) and an integer above 2^63 stays exact, as a Go uint64 does.
        JsonValueKind.Number => e.TryGetInt64(out var l) ? (l == 0 && e.GetRawText()[0] == '-' ? -0.0 : (object)l)
            : e.TryGetUInt64(out var u) ? (object)u : e.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null,
    };

    public static CredentialData ToData(IEnumerable<KeyValuePair<string, object?>> map)
    {
        var data = new CredentialData();
        foreach (var (key, value) in map) data[key] = value!;
        return data;
    }

    /// <summary>The members of a JSON object, or null when the bytes are not one.</summary>
    public static Dictionary<string, object?>? TryParseObject(byte[] json, int maxDepth = GoShape.MaxDepth)
    {
        try
        {
            using var doc = GoShape.ParseDocument(json, maxDepth);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                ? DeepStack.Run(maxDepth > GoShape.MaxDepth ? DeepStack.JsonLevels(json) : 0, () => SdJwtLib.NormalizeObject(doc.RootElement))
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Go encoding/json bytes: compact, keys sorted, &lt; &gt; &amp; escaped. The value is a <see cref="Model"/>.</summary>
    public static byte[] GoJson(object? value) => DeepStack.For(value, () =>
        Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(JoseJson.Encode(value))
            .Replace("<", "\\u003c").Replace(">", "\\u003e").Replace("&", "\\u0026")));

    /// <summary>A dot path walked through objects only; any miss or array on the way gives null.</summary>
    public static object? ExtractField(IReadOnlyDictionary<string, object> document, string path)
    {
        var parts = path.Split('.');
        if (!document.TryGetValue(parts[0], out var current)) return null;
        current = (Model(current))!;
        foreach (var part in parts.Skip(1))
        {
            if (current is not Dictionary<string, object?> map || !map.TryGetValue(part, out current!)) return null;
        }
        return current;
    }

    public static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)).ToLowerInvariant();

    // ---- contents ------------------------------------------------------------

    private static readonly string[] RequiredProperties = ["@context", "type", "issuer", "credentialSubject"];

    /// <summary>
    /// Serializes CredentialContents into a CredentialData.
    /// </summary>
    public static CredentialData SerializeCredentialContents(CredentialContents vcc, List<object>? context = null)
    {
        ArgumentNullException.ThrowIfNull(vcc);
        context ??= vcc.Context;

        // Validate that at least one essential field is present
        if (context.Count == 0 && string.IsNullOrEmpty(vcc.Id) && string.IsNullOrEmpty(vcc.Issuer))
        {
            throw new ArgumentException("credential contents must have at least one of: context, ID, or issuer");
        }

        var vcJson = new Dictionary<string, object?>();
        if (context.Count > 0) vcJson["@context"] = SerializeContexts(context);
        if (!string.IsNullOrEmpty(vcc.Id)) vcJson["id"] = vcc.Id;
        if (vcc.Types.Count > 0) vcJson["type"] = Util.SerializeTypes(vcc.Types);
        if (vcc.Subject.Count > 0) vcJson["credentialSubject"] = OneOrMany(vcc.Subject, SerializeSubject);
        if (!string.IsNullOrEmpty(vcc.Issuer)) vcJson["issuer"] = vcc.Issuer;
        if (vcc.Schemas.Count > 0)
        {
            vcJson["credentialSchema"] = OneOrMany(vcc.Schemas,
                s => new Dictionary<string, object?> { ["id"] = s.Id, ["type"] = s.Type });
        }
        if (vcc.CredentialStatus.Count > 0)
        {
            RequireTypes(vcc.CredentialStatus.Select(s => s.Type), "credentialStatus");
            vcJson["credentialStatus"] = OneOrMany(vcc.CredentialStatus, SerializeStatus);
        }
        if (vcc.TermsOfUse.Count > 0)
        {
            RequireTypes(vcc.TermsOfUse.Select(t => t.Type), "termsOfUse");
            vcJson["termsOfUse"] = vcc.TermsOfUse.Select(t =>
            {
                var term = new Dictionary<string, object?> { ["type"] = t.Type };
                if (!string.IsNullOrEmpty(t.Id)) term["id"] = t.Id;
                return term;
            }).ToList();
        }
        if (Bound(vcc.ValidFromAt, vcc.ValidFrom) is { } validFrom) vcJson["validFrom"] = FormatTime(validFrom);
        if (Bound(vcc.ValidUntilAt, vcc.ValidUntil) is { } validUntil) vcJson["validUntil"] = FormatTime(validUntil);

        var data = ToData((Dictionary<string, object?>)Model(vcJson)!);
        // As Go at build time: a subject that was given counts even when it serializes to {} (parsing refuses it).
        RequireCredentialProperties(data, subjectGiven: vcc.Subject.Count > 0);
        return data;
    }

    /// <summary>The instant a contents time names: Local keeps its offset, any other kind is read as UTC.</summary>
    public static DateTimeOffset Instant(DateTime t) =>
        t.Kind == DateTimeKind.Local ? new DateTimeOffset(t) : new DateTimeOffset(t.Ticks, TimeSpan.Zero);

    /// <summary>
    /// The bound a contents carries: <paramref name="at"/> with its own offset when set, else <paramref name="time"/>;
    /// null where Go's IsZero holds (the default DateTime, or 0001-01-01T00:00:00Z).
    /// </summary>
    public static DateTimeOffset? Bound(DateTimeOffset? at, DateTime time) =>
        at is { } offset ? offset.UtcTicks == 0 ? null : offset : time != default ? Instant(time) : null;

    /// <summary>RFC 3339 without a fraction (Go time.RFC3339).</summary>
    public static string FormatTime(DateTime t) => FormatTime(Instant(t));

    /// <summary>RFC 3339 without a fraction, in the offset the time carries (Go time.RFC3339).</summary>
    public static string FormatTime(DateTimeOffset instant) =>
        Rfc3339.Format(instant.AddTicks(-(instant.Ticks % TimeSpan.TicksPerSecond)));

    public static List<object> SerializeContexts(List<object> contexts)
    {
        try
        {
            return Util.SerializeContexts(contexts.Select(c => Model(c)!).ToList());
        }
        catch (ArgumentException e)
        {
            throw new ArgumentException($"invalid @context: {e.Message}");
        }
    }

    private static void RequireTypes(IEnumerable<string> types, string member)
    {
        var i = 0;
        foreach (var type in types)
        {
            if (string.IsNullOrEmpty(type)) throw new ArgumentException($"{member}[{i}].type is required");
            i++;
        }
    }

    private static object OneOrMany<T>(List<T> items, Func<T, Dictionary<string, object?>> serialize) =>
        items.Count == 1 ? serialize(items[0]) : items.Select(serialize).ToList();

    private static Dictionary<string, object?> SerializeSubject(Subject subject)
    {
        var result = new Dictionary<string, object?>();
        foreach (var (key, value) in subject.CustomFields) result[key] = value;
        if (!string.IsNullOrEmpty(subject.Id)) result["id"] = subject.Id;
        return result;
    }

    private static Dictionary<string, object?> SerializeStatus(Status status)
    {
        var result = new Dictionary<string, object?> { ["type"] = status.Type };
        if (!string.IsNullOrEmpty(status.Id)) result["id"] = status.Id;
        if (!string.IsNullOrEmpty(status.StatusPurpose)) result["statusPurpose"] = status.StatusPurpose;
        if (!string.IsNullOrEmpty(status.StatusListIndex)) result["statusListIndex"] = status.StatusListIndex;
        if (!string.IsNullOrEmpty(status.StatusListCredential))
        {
            result["statusListCredential"] = status.StatusListCredential;
        }
        return result;
    }

    /// <summary>@context, type, issuer and credentialSubject present and non-empty; values are not judged.</summary>
    public static void RequireCredentialProperties(IReadOnlyDictionary<string, object> credential, bool subjectGiven = false)
    {
        foreach (var name in RequiredProperties)
        {
            if (subjectGiven && name == "credentialSubject") continue;
            var empty = !credential.TryGetValue(name, out var value) || value switch
            {
                null => true,
                string s => s.Length == 0,
                System.Collections.ICollection c => c.Count == 0,
                _ => false,
            };
            if (empty) throw new ArgumentException($"credential is missing {name}");
        }
    }

    // ---- checks --------------------------------------------------------------

    /// <summary>
    /// Go executeOptions: schema, revocation and proof (Go runs these concurrently), then the validity window.
    /// </summary>
    public static void RunChecks(CredentialData document, CredentialOptions options, Action verifyProof,
        Action? checkTimeClaims = null)
    {
        if (options.IsValidateSchema) CredentialSchemaValidator.Validate(document, options.SchemaLoader, options.SchemaRefsPublicOnly);
        if (options.IsCheckRevocation) CheckRevocation(document, options);
        if (options.IsVerifyProof) verifyProof();
        if (options.IsCheckExpiration)
        {
            Vcdm.CheckValidityPeriod(document, "credential", options.Leeway);
            checkTimeClaims?.Invoke();
        }
    }

    private static void CheckRevocation(CredentialData credential, CredentialOptions options)
    {
        if (!credential.TryGetValue("credentialStatus", out var raw) || raw == null) return;
        if (Model(raw) is not Dictionary<string, object?> status)
        {
            throw new InvalidOperationException("credentialStatus must be an object");
        }
        if (status.Count == 0) return;

        var url = Required(status, "statusListCredential");
        var index = Required(status, "statusListIndex");
        if (!int.TryParse(index, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var position))
        {
            throw new InvalidOperationException($"invalid credentialStatus.statusListIndex: \"{index}\"");
        }

        bool revoked;
        try
        {
            revoked = (options.StatusListClient ?? new StatusListClient()).FetchAndCheckRevocation(url, position);
        }
        catch (Exception e)
        {
            throw new InvalidOperationException($"failed to check revocation: {e.Message}", e);
        }
        if (revoked) throw new InvalidOperationException("credential is revoked");

        static string Required(Dictionary<string, object?> status, string name) =>
            status.GetValueOrDefault(name) is string { Length: > 0 } value
                ? value
                : throw new InvalidOperationException($"credentialStatus.{name} must be a non-empty string");
    }

    // ---- canonicalization support (used by Canonicalizer and DID v1) ----------

    /// <summary>
    /// Standardizes a dictionary into JSON-LD compatible format.
    /// Recursively processes all nested values.
    /// </summary>
    public static Dictionary<string, object?> StandardizeToJsonLd(Dictionary<string, object?> input,
        bool legacyStringScalars = false)
    {
        if (input == null)
            throw new ArgumentNullException(nameof(input));

        return DeepStack.For(input, () =>
        {
            var result = new Dictionary<string, object?>(input.Count);
            foreach (var kvp in input)
            {
                result[kvp.Key] = ConvertCore(kvp.Value, legacyStringScalars);
            }
            return result;
        });
    }

    /// <summary>
    /// Recursively converts values so they are JSON-LD friendly.
    /// Fully preserves numbers, booleans, and strings.
    /// Arrays and dictionaries are recursively processed.
    /// Any JsonElement is expanded to CLR types before recursion.
    /// If an exception occurs, the original value is returned unchanged.
    /// </summary>
    public static object? ConvertToJsonLdCompatible(object? value, bool legacyStringScalars = false) =>
        DeepStack.For(value, () => ConvertCore(value, legacyStringScalars));

    private static object? ConvertCore(object? value, bool legacyStringScalars)
    {
        if (value is JsonElement je)
        {
            value = FromJsonElement(je);
        }

        switch (value)
        {
            case string:
                return value;

            // IDictionary<string, object>
            case Dictionary<string, object?> dict:
                {
                    var result = new Dictionary<string, object?>(dict.Count);
                    foreach (var kv in dict)
                        result[kv.Key] = ConvertCore(kv.Value, legacyStringScalars);
                    return result;
                }

            // Generic array / List<object>
            case List<object?> list:
                {
                    var result = new List<object?>(list.Count);
                    foreach (var item in list)
                        result.Add(ConvertCore(item, legacyStringScalars));
                    return result;
                }

            case null:
                return null;

            // Preserve JSON scalars as their native CLR types so the JSON-LD
            // processor keeps their datatype (a number canonicalizes to
            // "n"^^xsd:integer / xsd:double, a bool to xsd:boolean). Stringifying
            // them produced plain string literals and broke byte-level
            // canonicalization parity with the Go/TS SDKs for numeric claims.
            //
            // legacyStringScalars reproduces that older, string-typed behaviour.
            // It is used ONLY to verify legacy hex proofs (SDK <= v1.7.0), whose
            // signatures were made over the string-typed canonical form — the
            // same split Go keeps between processor.Canonicalize (modern) and
            // processor.CanonicalizeDocument (legacy hex). Like Go's
            // convertToJSONLDCompatible these are explicit value objects, so a
            // term's @type coercion does not apply to them.
            case bool b:
                return legacyStringScalars ? LegacyValue(b ? "true" : "false", "boolean") : value;

            case sbyte:
            case byte:
            case short:
            case ushort:
            case int:
            case uint:
            case long:
            case ulong:
            case float:
            case double:
            case decimal:
                // Go reads every JSON number into float64 and writes it with %v.
                return legacyStringScalars ? LegacyValue(GoFormatFloat(SdJsonLd.ToFloat64(value)), "string") : value;

            default:
                // Non-JSON CLR values (List<string>, string[], JToken, DateTime, ...) canonicalize as their JSON.
                if (value is JToken checkedToken) SdJsonLd.RequireJsonStrings(checkedToken, nameof(value));
                var element = value is JToken token
                    ? JsonSerializer.Deserialize<JsonElement>(token.ToString(Newtonsoft.Json.Formatting.None), GoShape.DeepJsonLd)
                    : JsonSerializer.SerializeToElement(value, GoShape.DeepJsonLd);
                return ConvertCore(element, legacyStringScalars);
        }
    }

    private static Dictionary<string, object?> LegacyValue(string lexical, string xsdType) =>
        new() { ["@value"] = lexical, ["@type"] = "http://www.w3.org/2001/XMLSchema#" + xsdType };

    /// <summary>
    /// Go fmt %v of a float64 (strconv 'g', shortest digits): exponent form when the decimal exponent is
    /// below -4 or at least 6, with a sign and two or more exponent digits ("1.7e+09", "1e-05", "0.5").
    /// </summary>
    internal static string GoFormatFloat(double v)
    {
        var r = v.ToString("R", CultureInfo.InvariantCulture); // shortest round-trip digits
        var negative = r[0] == '-';
        if (negative) r = r[1..];
        var e = r.IndexOf('E');
        var mantissa = e < 0 ? r : r[..e];
        var dot = mantissa.IndexOf('.');
        var digits = mantissa.Replace(".", "");
        // Position of the decimal point within digits.
        var dp = (dot < 0 ? mantissa.Length : dot) + (e < 0 ? 0 : int.Parse(r[(e + 1)..], CultureInfo.InvariantCulture));
        var trimmed = digits.TrimStart('0');
        dp -= digits.Length - trimmed.Length;
        digits = trimmed.TrimEnd('0');

        string s;
        var exp = dp - 1;
        if (digits.Length == 0) s = "0";
        else if (exp < -4 || exp >= 6)
            s = digits[..1] + (digits.Length > 1 ? "." + digits[1..] : "") + (exp < 0 ? "e-" : "e+") + Math.Abs(exp).ToString("00", CultureInfo.InvariantCulture);
        else if (dp <= 0) s = "0." + new string('0', -dp) + digits;
        else if (dp >= digits.Length) s = digits + new string('0', dp - digits.Length);
        else s = digits[..dp] + "." + digits[dp..];
        return negative ? "-" + s : s;
    }

    private static object? FromJsonElement(JsonElement je)
    {
        switch (je.ValueKind)
        {
            case JsonValueKind.Object:
            {
                var dict = new Dictionary<string, object?>();
                foreach (var prop in je.EnumerateObject())
                {
                    dict[prop.Name] = FromJsonElement(prop.Value);
                }
                return dict;
            }

            case JsonValueKind.Array:
            {
                var list = new List<object?>();
                foreach (var item in je.EnumerateArray())
                {
                    list.Add(FromJsonElement(item));
                }
                return list;
            }

            case JsonValueKind.String:
                return je.GetString();

            case JsonValueKind.Number:
                // "-0" keeps its sign, as Go's float64 does.
                if (je.TryGetInt64(out var l))
                    return l == 0 && je.GetRawText()[0] == '-' ? -0.0 : l;
                // Go's decoder refuses a number that does not fit a float64.
                if (je.TryGetDouble(out var d) && double.IsFinite(d))
                    return d;
                throw new InvalidOperationException($"number {je.GetRawText()} is out of range");

            case JsonValueKind.True:
            case JsonValueKind.False:
                return je.GetBoolean();

            case JsonValueKind.Null:
            case JsonValueKind.Undefined:
            default:
                return null;
        }
    }
}
