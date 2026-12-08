using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Json.Schema;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Schema;

/// <summary>
/// Validates a credential against its credentialSchema entries (Go vc validateCredential, which uses
/// gojsonschema: draft 4 to 7 keywords, formats asserted). The schema "type" is not checked.
/// </summary>
public static class CredentialSchemaValidator
{
    private static readonly string[] Required = ["credentialSchema", "@context", "type", "issuer", "credentialSubject"];

    /// <summary>
    /// Throws unless every schema accepts the whole credential. <paramref name="loadSchema"/> supplies the schema
    /// bytes for an id; without it the id is fetched over http(s) with the @context loader's limits (public
    /// addresses only, 1 MiB, 10 s). Unlike Go, local files are never read.
    /// </summary>
    public static void Validate(IReadOnlyDictionary<string, object> credential, Func<string, byte[]>? loadSchema = null)
    {
        ArgumentNullException.ThrowIfNull(credential);
        var instance = JsonSerializer.SerializeToElement(credential);
        foreach (var name in Required)
        {
            if (!instance.TryGetProperty(name, out var value) || IsEmpty(value))
            {
                throw new InvalidOperationException($"{name} is required");
            }
        }

        var schemas = instance.GetProperty("credentialSchema");
        foreach (var entry in schemas.ValueKind == JsonValueKind.Array ? schemas.EnumerateArray().ToArray() : [schemas])
        {
            if (entry.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidOperationException("failed to unmarshal schema: credentialSchema entry is not an object");
            }
            if (!entry.TryGetProperty("id", out var idElement) || idElement.ValueKind == JsonValueKind.Null)
            {
                throw new InvalidOperationException("credentialSchema.id is required");
            }
            if (idElement.ValueKind != JsonValueKind.String || idElement.GetString() is not { Length: > 0 } id)
            {
                throw new InvalidOperationException("credentialSchema.id must be a non-empty string");
            }
            Validate(instance, id, loadSchema);
        }
    }

    private static void Validate(JsonElement instance, string id, Func<string, byte[]>? loadSchema)
    {
        EvaluationResults results;
        try
        {
            JsonSchema schema;
            if (loadSchema != null)
            {
                var bytes = loadSchema(id);
                if (bytes == null || bytes.Length == 0)
                {
                    throw new InvalidOperationException("failed to load schema via custom loader: schema is empty");
                }
                schema = Parse(Encoding.UTF8.GetString(bytes));
            }
            else
            {
                schema = Fetch(new Uri(id, UriKind.Absolute));
            }
            var options = new EvaluationOptions
            {
                EvaluateAs = SpecVersion.Draft7,
                RequireFormatValidation = true,
                OutputFormat = OutputFormat.List,
            };
            options.SchemaRegistry.Fetch = uri => Fetch(uri);
            results = schema.Evaluate(JsonSerializer.SerializeToNode(instance), options);
        }
        // FormatException and OverflowException: a number beyond decimal, which the library reads numbers into.
        catch (Exception e) when (e is JsonException or UriFormatException or JsonSchemaException or ArgumentException
                                      or FormatException or OverflowException or Newtonsoft.Json.JsonException)
        {
            throw new InvalidOperationException($"failed to validate schema: {e.Message}", e);
        }
        if (!results.IsValid)
        {
            var errors = results.Details.Where(d => d.Errors != null)
                .SelectMany(d => d.Errors!.Select(error => $"{d.InstanceLocation}: {error.Value}"));
            throw new InvalidOperationException("credential validation failed: " + string.Join("; ", errors));
        }
    }

    private static JsonSchema Fetch(Uri uri)
    {
        try
        {
            return Parse(ContextFetcher.FetchJson(uri).ToString(Newtonsoft.Json.Formatting.None));
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to validate schema: {e.Message}", e);
        }
    }

    private static JsonSchema Parse(string text)
    {
        var node = JsonNode.Parse(text);
        // gojsonschema picks no dialect from $schema; every schema is read the draft 4-7 way.
        (node as JsonObject)?.Remove("$schema");
        AsGoReadsIt(node);
        return JsonSchema.FromText(node?.ToJsonString() ?? "null");
    }

    // Draft 4 writes exclusiveMinimum/Maximum as a boolean beside minimum/maximum; later drafts as the bound.
    // Also refuses the schemas gojsonschema refuses and the library takes, and swaps in gojsonschema's formats.
    private static void AsGoReadsIt(JsonNode? node)
    {
        if (node is JsonArray array)
        {
            foreach (var item in array) AsGoReadsIt(item);
        }
        if (node is not JsonObject o) return;
        foreach (var (flag, bound) in new[] { ("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum") })
        {
            if (o[flag] is JsonValue v && v.TryGetValue<bool>(out var exclusive))
            {
                if (!o.ContainsKey(bound)) throw new InvalidOperationException($"failed to validate schema: {flag} cannot be used without {bound}");
                o.Remove(flag);
                if (exclusive && o[bound] is { } limit)
                {
                    o.Remove(bound);
                    o[flag] = limit.DeepClone();
                }
            }
        }
        if (o["multipleOf"] is JsonValue m && m.TryGetValue<double>(out var factor) && factor <= 0)
        {
            throw new InvalidOperationException("failed to validate schema: multipleOf must be strictly greater than 0");
        }
        if (o["type"] is JsonArray types && types.Select(t => t?.ToJsonString()).Distinct().Count() != types.Count)
        {
            throw new InvalidOperationException("failed to validate schema: type is duplicated");
        }
        if (o["format"] is JsonValue f && f.TryGetValue<string>(out var format))
        {
            if (GoFormats.ContainsKey(format)) o["format"] = FormatPrefix + format;
            else o.Remove("format"); // gojsonschema passes a format it does not know
        }
        foreach (var (name, child) in o.ToList())
        {
            if (name is not ("enum" or "const" or "default" or "examples")) AsGoReadsIt(child);
        }
    }

    // Registered under a prefix: the library's format registry is global to the process.
    private const string FormatPrefix = "pila-go:";

    private static readonly Dictionary<string, Func<string, bool>> GoFormats = new()
    {
        ["date"] = s => IsDate(s),
        ["time"] = s => IsTime(s),
        ["date-time"] = s => IsTime(s) || IsDate(s) || Rfc3339.TryParse(s, out _),
        ["hostname"] = s => s.Length < 256 && Match(s, @"^([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])(\.([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]{0,61}[a-zA-Z0-9]))*\z"),
        ["email"] = IsEmail,
        ["idn-email"] = IsEmail,
        ["ipv4"] = s => s.Contains('.') && IsIp(s),
        ["ipv6"] = s => s.Contains(':') && IsIp(s),
        ["uri"] = IsUri,
        ["iri"] = IsUri,
        ["uri-reference"] = IsUriReference,
        ["iri-reference"] = IsUriReference,
        ["uri-template"] = s => IsUriReference(s) && Match(s.Split('?', '#')[0], @"^([^{]*(\{[^}]*\})?)*\z"),
        ["uuid"] = s => Match(s, @"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\z"),
        ["regex"] = IsRegex,
        ["json-pointer"] = s => Match(s, @"^(?:/(?:[^~/]|~0|~1)*)*\z"),
        ["relative-json-pointer"] = s => Match(s, @"^(?:0|[1-9][0-9]*)(?:#|(?:/(?:[^~/]|~0|~1)*)*)\z"),
    };

    // gojsonschema checks a format on strings and numbers only, and a number never matches one it knows.
    static CredentialSchemaValidator()
    {
        foreach (var (name, check) in GoFormats)
        {
            Formats.Register(new PredicateFormat(FormatPrefix + name, node => node?.GetValueKind() switch
            {
                JsonValueKind.String => check(node.GetValue<string>()),
                JsonValueKind.Number => false,
                _ => true,
            }));
        }
    }

    // NonBacktracking: Go's RE2 is linear, and the value is the credential's.
    private static bool Match(string s, string pattern) =>
        Regex.IsMatch(s, pattern, RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static bool IsDate(string s) =>
        DateTime.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _);

    // Go layouts "15:04:05" and "15:04:05Z07:00": the hour may be one digit, a fraction may follow the seconds.
    private static bool IsTime(string s) =>
        Match(s, @"^([01]?[0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.,][0-9]+)?(Z|[+-]([01][0-9]|2[0-4]):([0-5][0-9]|60))?\z");

    // ponytail: the common RFC 5322 forms net/mail takes (addr, <addr>, name <addr>); comments are refused.
    private const string Atom = @"[^\x00-\x20\x7f()<>\[\]:;@\\,.""]+";
    private const string Quoted = @"""([^""\\\r\n]|\\.)*""";
    private const string Address = "(" + Atom + @"(\." + Atom + ")*|" + Quoted + ")@(" + Atom + @"(\." + Atom + @")*|\[[^\[\]\\]*\])";

    private static bool IsEmail(string s) =>
        Match(s, @"^[ \t]*(" + Address + @"|((" + Atom + "|" + Quoted + @"|\.)[ \t]*)*<" + Address + @">)[ \t]*\z");

    // net.ParseIP: no zone, no brackets, no leading zeros or short forms in dotted IPv4.
    private static bool IsIp(string s)
    {
        const string dotted = @"((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
        if (!s.Contains(':')) return Match(s, "^" + dotted + @"\z");
        if (!Match(s, @"^[0-9a-fA-F:.]+\z") || !IPAddress.TryParse(s, out var ip) || ip.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }
        return !s.Contains('.') || Match(s, ":" + dotted + @"\z");
    }

    private static bool IsUri(string s) =>
        !s.Contains('\\') && !s.StartsWith("_:", StringComparison.Ordinal) && IriRules.IsAbsolute(s);

    // Go url.Parse with or without a scheme.
    private static bool IsUriReference(string s)
    {
        if (s.Contains('\\')) return false;
        if (Match(s, @"^[A-Za-z][A-Za-z0-9+.\-]*:")) return IriRules.IsAbsolute(s);
        // Read as a path, so that its escapes are checked.
        return !s.Split('/', '?', '#')[0].Contains(':') && IriRules.IsAbsolute((s.StartsWith('/') ? "x:" : "x:/") + s);
    }

    private static bool IsRegex(string s)
    {
        try
        {
            _ = new Regex(s, RegexOptions.NonBacktracking);
            return true;
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    private static bool IsEmpty(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.Null => true,
        JsonValueKind.String => v.GetString()!.Length == 0,
        JsonValueKind.Array => v.GetArrayLength() == 0,
        JsonValueKind.Object => !v.EnumerateObject().Any(),
        _ => false,
    };
}
