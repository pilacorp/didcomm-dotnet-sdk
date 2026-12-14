using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Json.Schema;
using Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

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
    /// bytes for an id. Without it the id is loaded by reference as Go does (gojsonschema): an http or https URL on
    /// any host, private ones included, or <c>file://</c> with an absolute path, and so is every <c>$ref</c>. The
    /// credential therefore chooses what is read: for untrusted credentials pass a loader
    /// (<c>CredentialOpts.WithSchemaLoader</c>) that serves only the schemas you trust. A <c>$ref</c> in a loader's
    /// schema reaches public http(s) addresses only, never a file.
    /// </summary>
    public static void Validate(IReadOnlyDictionary<string, object> credential, Func<string, byte[]>? loadSchema = null)
    {
        ArgumentNullException.ThrowIfNull(credential);
        var instance = JsonSerializer.SerializeToElement(credential, GoShape.Deep);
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
        var run = new Run(instance);
        // Once a file has been read, no message repeats anything of a schema.
        var readFile = false;
        try
        {
            var options = new EvaluationOptions
            {
                EvaluateAs = SpecVersion.Draft7,
                RequireFormatValidation = true,
                OutputFormat = OutputFormat.List,
            };
            JsonSchema schema;
            if (loadSchema != null)
            {
                var bytes = loadSchema(id);
                if (bytes == null || bytes.Length == 0)
                {
                    throw new InvalidOperationException("failed to load schema via custom loader: schema is empty");
                }
                schema = Parse(Encoding.UTF8.GetString(bytes), run, null, root: true);
                options.SchemaRegistry.Fetch = uri => FetchPublic(uri, run);
            }
            else
            {
                schema = ByReference(id, options, run, ref readFile);
                options.SchemaRegistry.Fetch = uri => Parse(ReadReference(uri.AbsoluteUri, ref readFile), run, uri, root: false);
            }
            results = schema.Evaluate(JsonSerializer.SerializeToNode(instance, GoShape.Deep), options);
        }
        catch (Exception) when (readFile)
        {
            throw new InvalidOperationException("failed to validate schema: a schema read from a file could not be used");
        }
        // FormatException and ArithmeticException: a number beyond decimal, which the library reads numbers into.
        catch (Exception e) when (e is JsonException or UriFormatException or JsonSchemaException or ArgumentException
                                      or FormatException or ArithmeticException or Newtonsoft.Json.JsonException
                                      or RegexMatchTimeoutException)
        {
            throw new InvalidOperationException($"failed to validate schema: {e.Message}", e);
        }
        if (!results.IsValid)
        {
            if (readFile) throw new InvalidOperationException("credential validation failed");
            var errors = results.Details.Where(d => d.Errors != null)
                .SelectMany(d => d.Errors!.Select(error => $"{d.InstanceLocation}: {error.Value}"));
            throw new InvalidOperationException("credential validation failed: " + string.Join("; ", errors));
        }
    }

    // The whole document, or what the JSON pointer in its fragment names (any other fragment is ignored).
    private static JsonSchema ByReference(string reference, EvaluationOptions options, Run run, ref bool readFile)
    {
        var text = ReadReference(reference, ref readFile);
        var cut = reference.IndexOf('#');
        Uri.TryCreate(cut < 0 ? reference : reference[..cut], UriKind.Absolute, out var baseUri);
        var pointer = baseUri != null && cut >= 0 && Uri.UnescapeDataString(reference[(cut + 1)..]) is var p && p.StartsWith('/') ? p : null;
        var schema = Parse(text, run, baseUri, root: true, pointer);
        if (baseUri == null) return schema;
        schema.BaseUri = baseUri; // a relative $ref is read from beside the schema
        if (pointer == null) return schema;
        options.SchemaRegistry.Register(schema);
        return JsonSchema.FromText(new JsonObject { ["$ref"] = schema.BaseUri.AbsoluteUri + reference[cut..] }.ToJsonString());
    }

    /// <summary>
    /// Largest schema read by reference. Go (gojsonschema) has no limit and no timeout, so neither has the default.
    /// A schema that comes from a <c>WithSchemaLoader</c> loader is the loader's to bound.
    /// </summary>
    public static int MaxSchemaBytes { get; set; } = int.MaxValue;

    // gojsonschema NewReferenceLoader: a URL with scheme and host (only http(s) can be fetched), or file:// with an
    // absolute path. Go has no size limit and no timeout.
    private static string ReadReference(string reference, ref bool readFile)
    {
        var parts = Url.Parse(reference) ?? throw Unloadable("the id is not a URL");
        var text = reference.Split('#')[0];
        var rest = text[(text.IndexOf(':') + 1)..];
        var file = parts.Scheme == "file";
        if (file ? !rest.StartsWith("//", StringComparison.Ordinal) || !parts.Path.StartsWith('/') : parts.Host == "")
        {
            throw Unloadable("the reference must be canonical: an http(s) URL, or file:// with an absolute path");
        }
        try
        {
            if (file)
            {
                readFile = true;
                using var stream = File.OpenRead(FilePath(rest[2..]));
                return Encoding.UTF8.GetString(StatusListClient.ReadBounded(stream, MaxSchemaBytes, "schema"));
            }
            if (parts.Scheme is not ("http" or "https")) throw Unloadable($"unsupported protocol scheme '{parts.Scheme}'");
            using var response = GoHttp.GetAsync(GoHttp.NoTimeoutClient, new Uri(text), default).GetAwaiter().GetResult();
            if (response.StatusCode != HttpStatusCode.OK) throw Unloadable($"response status is {(int)response.StatusCode}");
            using var body = response.Content.ReadAsStream();
            return Encoding.UTF8.GetString(StatusListClient.ReadBounded(body, MaxSchemaBytes, "schema"));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or HttpRequestException
                                      or OperationCanceledException or ArgumentException or UriFormatException)
        {
            throw Unloadable(e.Message);
        }
    }

    private static InvalidOperationException Unloadable(string why) => new($"failed to validate schema: {why}");

    // Go url.QueryUnescape of the URL text after file://, so "+" is a space unless it was written %2B.
    private static string FilePath(string written) =>
        written.All(c => char.IsAsciiLetterOrDigit(c) || "-_.~$&+,/:;=@!'()*[]%?".Contains(c))
            ? Uri.UnescapeDataString(written.Replace('+', ' '))
            : Uri.UnescapeDataString(written).Replace('+', ' ');

    private static JsonSchema FetchPublic(Uri uri, Run run)
    {
        try
        {
            return Parse(ContextFetcher.FetchJson(uri).ToString(Newtonsoft.Json.Formatting.None), run, uri, root: false);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to validate schema: {e.Message}", e);
        }
    }

    // What a validation run knows: the instance's strings, which Go's regexps are run against up front (see Rewrite),
    // the draft of the root schema (for a document no $ref was seen to reach), and what Follow and Parse share.
    private sealed class Run
    {
        public readonly HashSet<string> Strings = []; // string values and member names: what a pattern can see
        public readonly HashSet<string> Names = [];   // member names: what a patternProperties key can see
        public Draft RootDraft = Draft.Hybrid;
        // The document being parsed: where it was read from, its JSON, and the draft its own $schema names.
        public Uri? Base;
        public JsonNode? Doc;
        public Draft? DocDraft;
        // Every schema read so far, so that one reached twice (by position and by $ref) is rewritten once.
        public readonly HashSet<JsonNode> Seen = new(ReferenceEqualityComparer.Instance);
        // $defs maps met, for what no $ref reached (see Parse), and the $refs to other documents: where, and from which draft.
        public readonly List<(JsonObject Defs, Draft Draft)> Defs = [];
        public readonly Dictionary<string, List<(string Pointer, Draft Draft)>> Referenced = [];

        public Run(JsonElement instance) => Collect(instance);

        private void Collect(JsonElement e)
        {
            switch (e.ValueKind)
            {
                case JsonValueKind.String:
                    Strings.Add(e.GetString()!);
                    break;
                case JsonValueKind.Array:
                    foreach (var item in e.EnumerateArray()) Collect(item);
                    break;
                case JsonValueKind.Object:
                    foreach (var member in e.EnumerateObject())
                    {
                        Names.Add(member.Name);
                        Strings.Add(member.Name);
                        Collect(member.Value);
                    }
                    break;
            }
        }
    }

    // gojsonschema reads $schema (AutoDetect): draft 4, 6 and 7 differ in keywords and in how exclusiveMinimum is
    // written; any other value, or none, is its hybrid of all three.
    private enum Draft { Hybrid, Draft4, Draft6, Draft7 }

    // The compiled schema is the whole document, or what the pointer of its id names (that one's $schema, else Hybrid,
    // is its draft). A document read through a $ref has the draft of its own $schema, else of the schema holding the
    // $ref: the first one seen; ponytail: Go gives each referrer its own, and does not resolve $id scopes here.
    private static JsonSchema Parse(string text, Run run, Uri? from, bool root, string? pointer = null)
    {
        // Go json.Decoder: the first value is read and what follows it is ignored; a repeated member takes the last.
        var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(text), new JsonReaderOptions { MaxDepth = GoShape.MaxDepth });
        using var document = JsonDocument.ParseValue(ref reader);
        var node = GoShape.LastWins(document.RootElement);
        var start = pointer == null ? node : Pointer(node, pointer);
        var key = from?.GetLeftPart(UriPartial.Query);
        var referrers = key != null && run.Referenced.TryGetValue(key, out var found) ? found : null;
        var own = DraftOf(node, strict: root && pointer == null);
        var draft = own ?? (root ? Draft.Hybrid : referrers?[0].Draft ?? run.RootDraft);
        var startDraft = pointer == null ? draft : DraftOf(start, strict: true) ?? Draft.Hybrid;
        if (root) run.RootDraft = startDraft;
        (run.Base, run.Doc, run.DocDraft) = (from, node, own);
        // The library reads $schema as a dialect to fetch; Go has used it for the draft only.
        (node as JsonObject)?.Remove("$schema");
        // What a $ref named, then the compiled schema, then the rest: each under its own draft, once.
        foreach (var (at, referrerDraft) in referrers ?? [])
        {
            AsGoReadsIt(Pointer(node, at), own ?? referrerDraft, run);
        }
        AsGoReadsIt(start, startDraft, run);
        AsGoReadsIt(node, draft, run);
        // The library compiles every $defs entry, Go only those a $ref reaches: the rest is read if Go could read it,
        // and otherwise made a schema nothing passes (it is not evaluated unless a $ref the walk missed reaches it).
        for (var i = 0; i < run.Defs.Count; i++)
        {
            var (defs, defsDraft) = run.Defs[i];
            foreach (var (name, entry) in defs.ToList())
            {
                if (entry != null && run.Seen.Contains(entry)) continue;
                try
                {
                    if (entry is not JsonObject) throw new InvalidOperationException();
                    AsGoReadsIt(entry, defsDraft, run);
                }
                catch (InvalidOperationException)
                {
                    defs[name] = new JsonObject { ["not"] = new JsonObject() };
                }
            }
        }
        run.Defs.Clear();
        return JsonSchema.FromText(node?.ToJsonString() ?? "null");
    }

    // Go ignores a $schema it cannot read in a document it was sent to by a $ref; for the compiled schema it is an error.
    private static Draft? DraftOf(JsonNode? node, bool strict)
    {
        if (node is not JsonObject o || !o.TryGetPropertyValue("$schema", out var value))
        {
            return null;
        }
        if (value is not JsonValue v || !v.TryGetValue<string>(out var url))
        {
            return strict ? throw new InvalidOperationException("failed to validate schema: $schema must be of type string") : null;
        }
        if (!IsUriReference(url) && !url.Contains('\\'))
        {
            return strict ? throw new InvalidOperationException("failed to validate schema: $schema is not a URL") : null;
        }
        // Go compares url.String(): the scheme in lower case, and no "#" after an empty fragment.
        var canonical = url.EndsWith('#') ? url[..^1] : url;
        if (Url.Parse(canonical) is { Scheme.Length: > 0 } parts)
        {
            canonical = parts.Scheme + canonical[parts.Scheme.Length..];
        }
        return canonical switch
        {
            "http://json-schema.org/draft-04/schema" => Draft.Draft4,
            "http://json-schema.org/draft-06/schema" => Draft.Draft6,
            "http://json-schema.org/draft-07/schema" => Draft.Draft7,
            _ => null,
        };
    }

    // A JSON pointer ("/a/0/b", ~1 and ~0 escaped) into a document; null when it names nothing.
    private static JsonNode? Pointer(JsonNode? node, string pointer)
    {
        foreach (var raw in pointer.Split('/').Skip(1))
        {
            var token = raw.Replace("~1", "/").Replace("~0", "~");
            node = node switch
            {
                JsonObject o => o[token],
                JsonArray a when int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var i) && i < a.Count => a[i],
                _ => null,
            };
        }
        return node;
    }

    // gojsonschema parses what a $ref names when it parses the schema holding the $ref, whatever key it sits under. A
    // target in this document is read now; one in another is noted for Parse of that document, which the library
    // fetches later, together with the draft of the schema holding the $ref.
    private static void Follow(string reference, Draft draft, Run run)
    {
        var cut = reference.IndexOf('#');
        var pointer = cut < 0 ? "" : Uri.UnescapeDataString(reference[(cut + 1)..]);
        if (!pointer.StartsWith('/')) pointer = "";
        var location = cut < 0 ? reference : reference[..cut];
        Uri? target = null;
        if (location.Length > 0 && !(run.Base == null ? Uri.TryCreate(location, UriKind.Absolute, out target) : Uri.TryCreate(run.Base, location, out target)))
        {
            return;
        }
        var key = target?.GetLeftPart(UriPartial.Query);
        if (key == null || key == run.Base?.GetLeftPart(UriPartial.Query))
        {
            if (pointer.Length > 0) AsGoReadsIt(Pointer(run.Doc, pointer), run.DocDraft ?? draft, run);
        }
        else
        {
            if (!run.Referenced.TryGetValue(key, out var list)) run.Referenced[key] = list = [];
            list.Add((pointer, draft));
        }
    }

    // Annotations and later drafts' keywords: gojsonschema never looks at them, the library refuses a value of the
    // wrong type (examples: 5).
    private static readonly string[] GoIgnores =
    [
        "examples", "$comment", "readOnly", "writeOnly", "deprecated", "contentEncoding", "contentMediaType", "contentSchema",
        "$anchor", "$vocabulary", "$recursiveAnchor", "$recursiveRef", "$dynamicAnchor", "$dynamicRef", "dependentRequired",
        "dependentSchemas", "minContains", "maxContains", "unevaluatedProperties", "unevaluatedItems", "prefixItems",
    ];

    // Keywords whose value is one schema, a list of schemas, or a map of schemas (dependencies: or a list of names).
    private static readonly string[] SchemaKeywords =
        ["additionalItems", "additionalProperties", "contains", "propertyNames", "not", "if", "then", "else"];
    private static readonly string[] SchemaListKeywords = ["allOf", "anyOf", "oneOf"];
    private static readonly string[] SchemaMapKeywords = ["properties", "patternProperties", "definitions", "dependencies"];

    // Draft 4 exclusiveMinimum/Maximum is a boolean beside minimum/maximum; later drafts have the bound itself.
    // Also: drops what the schema's draft does not know (gojsonschema takes it for an unknown keyword), refuses the
    // schemas gojsonschema refuses and the library takes, swaps in gojsonschema's formats, and has Go's regexps
    // decide patterns (see Rewrite). Only places where Go reads a schema are visited.
    private static void AsGoReadsIt(JsonNode? node, Draft draft, Run run)
    {
        if (node == null || !run.Seen.Add(node) || node is not JsonObject o) return;
        o.Remove("$schema"); // only a document's own counts (see Parse)
        foreach (var name in GoIgnores) o.Remove(name);
        if (o["$defs"] is not (null or JsonObject)) o.Remove("$defs");
        if (o["$defs"] is JsonObject defs) run.Defs.Add((defs, draft));
        if (o["$ref"] is JsonValue reference && reference.TryGetValue<string>(out var target)) Follow(target, draft, run);
        if (draft is Draft.Draft4)
        {
            foreach (var name in new[] { "const", "contains", "propertyNames", "if", "then", "else", "$id" }) o.Remove(name);
        }
        else if (draft is Draft.Draft6)
        {
            foreach (var name in new[] { "if", "then", "else" }) o.Remove(name);
        }
        foreach (var (flag, bound) in new[] { ("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum") })
        {
            if (o[flag] is not { } written) continue;
            var boolean = written is JsonValue b && b.TryGetValue<bool>(out _);
            if ((draft is Draft.Draft4 && !boolean) || (draft is Draft.Draft6 or Draft.Draft7 && boolean))
            {
                throw new InvalidOperationException($"failed to validate schema: invalid type for {flag}");
            }
            if (boolean)
            {
                var exclusive = written.GetValue<bool>();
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
        foreach (var name in new[] { "type", "enum", "required" })
        {
            if (o[name] is JsonArray items && items.Select(Canonical).Distinct().Count() != items.Count)
            {
                throw new InvalidOperationException($"failed to validate schema: {name} is duplicated");
            }
        }
        // gojsonschema puts no constraint on an empty list here; the library refuses it or matches nothing.
        foreach (var name in new[] { "allOf", "anyOf", "oneOf", "enum", "type" })
        {
            if (o[name] is JsonArray { Count: 0 }) o.Remove(name);
        }
        if (o["format"] is JsonValue f && f.TryGetValue<string>(out var format))
        {
            if (GoFormats.ContainsKey(format)) o["format"] = FormatPrefix + format;
            else o.Remove("format"); // gojsonschema passes a format it does not know
        }

        foreach (var name in SchemaKeywords) Child(o[name], draft, run, boolAllowed: name is "additionalProperties" or "additionalItems");
        foreach (var name in SchemaListKeywords) Children(o[name], draft, run);
        if (o["items"] is JsonArray list) Children(list, draft, run); else Child(o["items"], draft, run, boolAllowed: false);
        foreach (var name in SchemaMapKeywords)
        {
            if (o[name] is not JsonObject map) continue;
            foreach (var (_, child) in map.ToList()) Child(child, draft, run, boolAllowed: false); // dependencies: names are skipped
        }
        Rewrite(o, run);
    }

    // gojsonschema's marshalWithoutNumber: an entry as Go prints it after decoding into float64 and maps, so 1 and 1.0
    // are one entry (0 and -0 are not) and so are objects whose members differ in order only.
    private static string Canonical(JsonNode? node)
    {
        switch (node)
        {
            case JsonObject o:
                return "{" + string.Join(",", o.OrderBy(m => m.Key, StringComparer.Ordinal)
                    .Select(m => JsonValue.Create(m.Key)!.ToJsonString() + ":" + Canonical(m.Value))) + "}";
            case JsonArray a:
                return "[" + string.Join(",", a.Select(Canonical)) + "]";
            case JsonValue v when v.GetValueKind() == JsonValueKind.Number:
                var text = v.ToJsonString();
                var number = double.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture);
                return double.IsInfinity(number)
                    ? throw new InvalidOperationException($"failed to validate schema: json: cannot unmarshal number {text} into Go value of type float64")
                    : BitConverter.DoubleToInt64Bits(number).ToString(CultureInfo.InvariantCulture);
            default:
                return node?.ToJsonString() ?? "null";
        }
    }

    private static void Children(JsonNode? list, Draft draft, Run run)
    {
        if (list is not JsonArray array) return;
        foreach (var item in array) Child(item, draft, run, boolAllowed: false);
    }

    private static void Child(JsonNode? child, Draft draft, Run run, bool boolAllowed)
    {
        if (child is JsonValue && draft is Draft.Draft4 && !boolAllowed && child.GetValueKind() is JsonValueKind.True or JsonValueKind.False)
        {
            throw new InvalidOperationException("failed to validate schema: a schema must be an object");
        }
        AsGoReadsIt(child, draft, run);
    }

    // The library compiles pattern and patternProperties as .NET regexes, which are not Go's: "^[a-z]+$" takes
    // "abc\n", \pL and (?P<n>x) are errors, lookaheads are not. Go's regexp decides instead, up front: a pattern
    // becomes an alternation of exactly the instance strings it matches, a patternProperties key the same over the
    // instance's member names. The instance is all that either can be run against.
    private static void Rewrite(JsonObject o, Run run)
    {
        if (o["pattern"] is JsonValue pv && pv.TryGetValue<string>(out var pattern))
        {
            var regex = CompileRegex(pattern);
            o["pattern"] = Standing(run.Strings, regex);
        }
        if (o["patternProperties"] is JsonObject properties)
        {
            var rewritten = new JsonObject();
            foreach (var (key, schema) in properties.ToList())
            {
                var regex = CompileRegex(key);
                properties.Remove(key);
                // "(?#n)" keeps two patterns that match the same names apart.
                rewritten.Add(Standing(run.Names, regex) + $"(?#{rewritten.Count})", schema);
            }
            o["patternProperties"] = rewritten;
        }
    }

    private static Re2.Compiled CompileRegex(string pattern)
    {
        try
        {
            return Re2.Compile(pattern);
        }
        catch (ArgumentException e)
        {
            throw new InvalidOperationException($"failed to validate schema: invalid regex: {e.Message}");
        }
    }

    // A .NET regex (the library compiles it with RegexOptions.ECMAScript) that takes exactly the strings of the
    // universe that Go's regexp takes: all, none, or the shorter of the matches and the misses written out.
    private static string Standing(HashSet<string> universe, Re2.Compiled regex)
    {
        var matches = universe.Where(regex.IsMatch).ToList();
        if (matches.Count == universe.Count) return "";
        if (matches.Count == 0) return "(?!)";
        return matches.Count <= universe.Count - matches.Count
            ? @"^(?:" + Alternatives(matches) + @")\z"
            : @"^(?!(?:" + Alternatives(universe.Except(matches)) + @")\z)";
    }

    private static string Alternatives(IEnumerable<string> strings) => string.Join('|', strings.Select(text =>
        string.Concat(text.Select(c => char.IsAsciiLetterOrDigit(c) || c == '_' ? c.ToString() : $"\\u{(int)c:X4}"))));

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

    // Go "2006-01-02": four digit year (0000 is one), two digit month and day, the day in the month.
    private static bool IsDate(string s)
    {
        if (s.Length != 10 || s[4] != '-' || s[7] != '-' || !s.Where((_, i) => i is not (4 or 7)).All(char.IsAsciiDigit))
        {
            return false;
        }
        int year = int.Parse(s[..4], CultureInfo.InvariantCulture), month = int.Parse(s[5..7], CultureInfo.InvariantCulture);
        var day = int.Parse(s[8..], CultureInfo.InvariantCulture);
        var leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        return month is >= 1 and <= 12 && day >= 1 && day <= (month == 2 ? (leap ? 29 : 28) : month is 4 or 6 or 9 or 11 ? 30 : 31);
    }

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
            _ = Re2.Compile(s);
            return true;
        }
        catch (ArgumentException)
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
