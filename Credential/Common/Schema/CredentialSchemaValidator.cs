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
    /// (<c>CredentialOpts.WithSchemaLoader</c>) that serves only the schemas you trust, and pass
    /// <c>publicRefsOnly</c> to the overload below: a <c>$ref</c> in the loader's schema is otherwise read as Go reads
    /// it (any host, or a file).
    /// </summary>
    public static void Validate(IReadOnlyDictionary<string, object> credential, Func<string, byte[]>? loadSchema = null) =>
        Validate(credential, loadSchema, publicRefsOnly: false);

    /// <summary>
    /// As the overload above. With <paramref name="publicRefsOnly"/> a <c>$ref</c> inside a schema that came from
    /// <paramref name="loadSchema"/> reaches public http(s) addresses only, never a file or a private host. It does not
    /// change how a schema read by its id is handled.
    /// </summary>
    public static void Validate(IReadOnlyDictionary<string, object> credential, Func<string, byte[]>? loadSchema, bool publicRefsOnly)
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
            Validate(instance, id, loadSchema, publicRefsOnly);
        }
    }

    // The schema library reads a number into System.Decimal; gojsonschema holds it exactly. Most numbers read the same
    // (see Rat.ReadsExactlyAsDecimal). When one does not, anywhere in the credential or in a schema, the run starts again
    // with exact numbers: see Run.Allow.
    [ThreadStatic]
    internal static bool ForceExactNumbers;

    private sealed class ExactNumbersNeeded : Exception;

    private static void Validate(JsonElement instance, string id, Func<string, byte[]>? loadSchema, bool publicRefsOnly)
    {
        try
        {
            Validate(instance, id, loadSchema, publicRefsOnly, ForceExactNumbers);
        }
        catch (ExactNumbersNeeded)
        {
            Validate(instance, id, loadSchema, publicRefsOnly, exact: true);
        }
    }

    private static void Validate(JsonElement instance, string id, Func<string, byte[]>? loadSchema, bool publicRefsOnly, bool exact)
    {
        EvaluationResults results;
        var run = new Run(instance, loadSchema != null && publicRefsOnly, exact);
        try
        {
            var options = new EvaluationOptions
            {
                EvaluateAs = SpecVersion.Draft7,
                RequireFormatValidation = true,
                OutputFormat = OutputFormat.List,
            };
            // Every $ref was answered while the schema was read (a copy of what it names), so the library fetches nothing.
            options.SchemaRegistry.Fetch = _ => throw new InvalidOperationException("failed to validate schema: unresolved reference");
            JsonNode? root;
            if (loadSchema != null)
            {
                var bytes = loadSchema(id);
                if (bytes == null || bytes.Length == 0)
                {
                    throw new InvalidOperationException("failed to load schema via custom loader: schema is empty");
                }
                root = ParseJson(Encoding.UTF8.GetString(bytes), run);
                run.ParseReferences(root, GoUrl.Empty, pooled: true);
            }
            else
            {
                root = run.GetDocument(Reference(id)).Doc;
            }
            // Go compiles the document, or what the pointer of its id names, under that one's own $schema, else Hybrid.
            var draft = SchemaUrl(root) ?? Draft.Hybrid;
            root = root?.DeepClone();
            AsGoReadsIt(root, draft, run);
            if (root is JsonObject rootObject && run.Library.Count > 0 && (rootObject["definitions"] ?? (rootObject["definitions"] = new JsonObject())) is JsonObject definitions)
            {
                foreach (var (name, copy) in run.Library) definitions[name] = copy;
            }
            var schema = JsonSchema.FromText(root?.ToJsonString() ?? "null");
            results = schema.Evaluate(run.Surrogate(JsonSerializer.SerializeToNode(instance, GoShape.Deep)), options);
        }
        catch (ExactNumbersNeeded)
        {
            throw;
        }
        catch (Exception) when (run.ReadFile)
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
            if (run.ReadFile) throw new InvalidOperationException("credential validation failed");
            var errors = results.Details.Where(d => d.Errors != null)
                .SelectMany(d => d.Errors!.Select(error => $"{d.InstanceLocation}: {error.Value}"));
            throw new InvalidOperationException("credential validation failed: " + string.Join("; ", errors));
        }
    }

    // gojsonreference NewJsonReference of a credentialSchema id.
    private static GoUrl Reference(string reference)
    {
        try
        {
            return GoUrl.Parse(reference);
        }
        catch (FormatException)
        {
            throw Unloadable("the id is not a URL");
        }
    }

    private static JsonNode? ParseJson(string text, Run run)
    {
        // Go json.Decoder: the first value is read and what follows it is ignored; a repeated member takes the last.
        var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(text), new JsonReaderOptions { MaxDepth = GoShape.MaxDepth });
        using var document = JsonDocument.ParseValue(ref reader);
        run.Observe(document.RootElement);
        return GoShape.LastWins(document.RootElement);
    }


    /// <summary>
    /// Largest schema read by reference. Go (gojsonschema) has no limit and no timeout, so neither has the default.
    /// A schema that comes from a <c>WithSchemaLoader</c> loader is the loader's to bound.
    /// </summary>
    public static int MaxSchemaBytes { get; set; } = int.MaxValue;

    // gojsonschema NewReferenceLoader: a URL with scheme and host (only http(s) can be fetched), or file:// with an
    // absolute path. Go has no size limit and no timeout.
    private static string ReadReference(string reference, Run run)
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
                run.ReadFile = true;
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

    // Strict loaders only: a $ref in a schema the loader supplied reaches public http(s) addresses, never a file or a
    // private host (Go reads whatever the reference names).
    private static string FetchPublic(string reference)
    {
        try
        {
            return ContextFetcher.FetchJson(new Uri(reference.Split('#')[0])).ToString(Newtonsoft.Json.Formatting.None);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to validate schema: {e.Message}", e);
        }
    }

    // What a validation run knows: the instance's strings, which Go's regexps are run against up front (see Rewrite), and
    // gojsonschema's pool of documents with the schema of every $ref read so far.
    private sealed class Run
    {
        public readonly HashSet<string> Strings = []; // string values and member names: what a pattern can see
        public readonly HashSet<string> Names = [];   // member names: what a patternProperties key can see
        public bool ReadFile;                          // something was read from a file: no message may repeat it

        // schemaPool: a document by the reference it is known by (its location, or an id inside a document), with the
        // draft of the $schema of the document that holds it.
        private readonly Dictionary<string, (JsonNode? Doc, Draft? Draft)> _pool = [];
        // referencePool: every reference printed as Go prints it that has been read, with the name of its copy.
        private readonly Dictionary<string, string> _copies = [];
        // The copies, each read under the draft Go gives the reference that reached it; the compiled schema keeps them.
        public readonly Dictionary<string, JsonNode?> Library = [];
        private readonly bool _publicRefsOnly;

        // Exact numbers: the library never sees a number of the credential or of a schema. Each distinct number of the
        // credential (as a float64, which is how Go compares an enum, const or unique entry) is replaced by an id, and
        // what a schema asks of a number is answered here, exactly, for every number the credential holds (Allow).
        public readonly bool Exact;
        private readonly List<(int Id, Rat Value)> _classes = [];
        private readonly Dictionary<long, int> _ids = [];

        public Run(JsonElement instance, bool publicRefsOnly, bool exact)
        {
            _publicRefsOnly = publicRefsOnly;
            Exact = exact;
            Collect(instance);
        }

        // A number of a document that the library would read differently from gojsonschema starts the run again, exact.
        public void Observe(JsonElement e)
        {
            if (Exact) return;
            switch (e.ValueKind)
            {
                case JsonValueKind.Number:
                    if (!Rat.ReadsExactlyAsDecimal(e.GetRawText())) throw new ExactNumbersNeeded();
                    break;
                case JsonValueKind.Array:
                    foreach (var item in e.EnumerateArray()) Observe(item);
                    break;
                case JsonValueKind.Object:
                    foreach (var member in e.EnumerateObject()) Observe(member.Value);
                    break;
            }
        }

        // The id of a number as Go compares it (marshalWithoutNumber: a float64). A number no credential holds gets an
        // id of its own below zero, which nothing in the credential has.
        public int IdOf(string number)
        {
            var value = double.Parse(number, NumberStyles.Float, CultureInfo.InvariantCulture);
            if (double.IsInfinity(value))
            {
                throw new InvalidOperationException($"failed to validate schema: json: cannot unmarshal number {number} into Go value of type float64");
            }
            var bits = BitConverter.DoubleToInt64Bits(value);
            if (_ids.TryGetValue(bits, out var id)) return id;
            _ids[bits] = id = -1 - _ids.Count(pair => pair.Value < 0);
            return id;
        }

        // The credential, with every number its id.
        public JsonNode? Surrogate(JsonNode? node) => Exact ? MapNumbers(node, IdOf) : node;

        // What a number keyword (minimum, multipleOf, type integer ...) decides, as the schema the library gets instead:
        // a number must be one of the ids of the credential's numbers that pass; anything else is not its business.
        public JsonNode Allow(Func<Rat, bool> passes)
        {
            var notNumber = new JsonObject { ["not"] = new JsonObject { ["type"] = "number" } };
            var ids = _classes.Where(c => passes(c.Value)).Select(c => (JsonNode?)JsonValue.Create(c.Id)).ToArray();
            return ids.Length == 0
                ? notNumber
                : new JsonObject { ["anyOf"] = new JsonArray(notNumber, new JsonObject { ["enum"] = new JsonArray(ids) }) };
        }

        private void Classify(string number)
        {
            var bits = BitConverter.DoubleToInt64Bits(double.Parse(number, NumberStyles.Float, CultureInfo.InvariantCulture));
            if (_ids.ContainsKey(bits) || !Rat.TryParse(number, out var value)) return;
            _ids[bits] = _classes.Count + 1;
            _classes.Add((_classes.Count + 1, value));
        }

        private void Collect(JsonElement e)
        {
            switch (e.ValueKind)
            {
                case JsonValueKind.String:
                    Strings.Add(e.GetString()!);
                    break;
                case JsonValueKind.Number:
                    Observe(e);
                    if (Exact) Classify(e.GetRawText());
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

        // The name of the copy of what a $ref names. The first reference to be read decides the draft, as Go's
        // referencePool does: the same reference printed the same way is one schema, a different one is another.
        public string CopyOf(string written, Draft draft)
        {
            GoUrl reference;
            try
            {
                reference = GoUrl.Parse(written);
            }
            catch (FormatException e)
            {
                throw new InvalidOperationException($"failed to validate schema: {e.Message}");
            }
            var key = reference.ToString();
            if (_copies.TryGetValue(key, out var name)) return name;
            name = "pila-go-" + _copies.Count;
            _copies[key] = name;
            var (document, own) = GetDocument(reference);
            // A document without a $schema of its own is read under the draft of the schema that holds the $ref.
            var under = own ?? draft;
            var isBoolean = document is JsonValue b && b.GetValueKind() is JsonValueKind.True or JsonValueKind.False;
            if (document is not JsonObject && !isBoolean)
            {
                throw new InvalidOperationException("failed to validate schema: a schema must be an object");
            }
            if (isBoolean && under == Draft.Draft4) throw new InvalidOperationException("failed to validate schema: a schema must be an object");
            var copy = document!.DeepClone();
            AsGoReadsIt(copy, under, this);
            Library[name] = copy;
            return name;
        }

        // schemaPool.parseReferences: records the ids a document holds and makes every $ref in it absolute. A document
        // is read only after this, so a $ref (and the id its scope gives) means the same wherever it is reached from.
        public void ParseReferences(JsonNode? document, GoUrl reference, bool pooled)
        {
            var key = reference.ToString();
            if (pooled && _pool.ContainsKey(key)) throw new InvalidOperationException("failed to validate schema: reference already exists");
            var draft = SchemaUrl(document);
            var error = Absolutize(document, reference, draft);
            if (pooled) _pool[key] = (document, draft);
            if (error != null) throw new InvalidOperationException("failed to validate schema: " + error);
        }

        // schemaPool.parseReferencesRecursive: an error ends the walk of that schema only, and is the caller's to drop.
        private string? Absolutize(JsonNode? node, GoUrl reference, Draft? draft)
        {
            switch (node)
            {
                case JsonArray array:
                    foreach (var item in array.ToList()) Absolutize(item, reference, draft);
                    return null;
                case JsonObject map:
                    var scope = reference;
                    var idKey = map.ContainsKey("id") ? "id" : "$id";
                    if (map[idKey] is JsonValue idValue && idValue.TryGetValue<string>(out var id))
                    {
                        try
                        {
                            var inherited = reference.Inherits(GoUrl.Parse(id));
                            var name = inherited.ToString();
                            if (_pool.ContainsKey(name)) return $"reference already exists: \"{name}\"";
                            _pool[name] = (map, draft);
                            scope = inherited;
                        }
                        catch (FormatException)
                        {
                        }
                    }
                    if (map["$ref"] is JsonValue refValue && refValue.TryGetValue<string>(out var written))
                    {
                        try
                        {
                            map["$ref"] = scope.Inherits(GoUrl.Parse(written)).ToString();
                        }
                        catch (FormatException)
                        {
                        }
                    }
                    foreach (var (name, value) in map.ToList())
                    {
                        // const and enum are read literally; the members of these maps are not schemas but hold some
                        if (name is "const" or "enum") continue;
                        if (name is "properties" or "dependencies" or "patternProperties")
                        {
                            if (value is JsonObject members) foreach (var (_, member) in members.ToList()) Absolutize(member, scope, draft);
                        }
                        else
                        {
                            Absolutize(value, scope, draft);
                        }
                    }
                    return null;
                default:
                    return null;
            }
        }

        // schemaPool.GetDocument: what a reference names, with the draft of the $schema of the document it is in.
        public (JsonNode? Doc, Draft? Draft) GetDocument(GoUrl reference)
        {
            var key = reference.ToString();
            if (_pool.TryGetValue(key, out var known)) return known;
            var location = reference.WithoutFragment();
            if (_pool.TryGetValue(location.ToString(), out var pooled))
            {
                var found = (At(pooled.Doc, reference.Pointer), pooled.Draft);
                _pool[key] = found;
                return found;
            }
            if (!reference.IsCanonical) throw Unloadable("the reference must be canonical: an http(s) URL, or file:// with an absolute path");
            var document = ParseJson(_publicRefsOnly ? FetchPublic(key) : ReadReference(key, this), this);
            try
            {
                ParseReferences(document, location, pooled: true);
            }
            catch (InvalidOperationException)
            {
                // Go does not look at the outcome: a document it cannot pool is still read, its references left as written.
            }
            Draft? draft;
            try
            {
                draft = SchemaUrl(document);
            }
            catch (InvalidOperationException)
            {
                draft = null;
            }
            return (At(document, reference.Pointer), draft);
        }
    }

    // gojsonschema reads $schema (AutoDetect): draft 4, 6 and 7 differ in keywords and in how exclusiveMinimum is
    // written; any other value, or none, is its hybrid of all three.
    private enum Draft { Hybrid, Draft4, Draft6, Draft7 }

    // gojsonschema parseSchemaURL: the draft a document's $schema names, null for none or one it does not know.
    private static Draft? SchemaUrl(JsonNode? document)
    {
        if (document is JsonValue boolean && boolean.GetValueKind() is JsonValueKind.True or JsonValueKind.False) return null;
        if (document is not JsonObject o) throw new InvalidOperationException("failed to validate schema: schema is invalid");
        if (!o.TryGetPropertyValue("$schema", out var value)) return null;
        if (value is not JsonValue v || !v.TryGetValue<string>(out var url))
        {
            throw new InvalidOperationException("failed to validate schema: $schema must be of type string");
        }
        string canonical;
        try
        {
            canonical = GoUrl.Parse(url).ToString(); // Go compares url.String(): the scheme in lower case, and no "#" after an empty fragment
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("failed to validate schema: $schema is not a URL");
        }
        return canonical switch
        {
            "http://json-schema.org/draft-04/schema" => Draft.Draft4,
            "http://json-schema.org/draft-06/schema" => Draft.Draft6,
            "http://json-schema.org/draft-07/schema" => Draft.Draft7,
            _ => null,
        };
    }

    // gojsonpointer Get: the token of an array is read as strconv.Atoi does, "~1" and then "~0" are undone in a key.
    private static JsonNode? At(JsonNode? node, string? pointer)
    {
        if (string.IsNullOrEmpty(pointer)) return node;
        foreach (var token in pointer[1..].Split('/'))
        {
            switch (node)
            {
                case JsonObject o:
                    if (!o.TryGetPropertyValue(token.Replace("~1", "/").Replace("~0", "~"), out node))
                    {
                        throw new InvalidOperationException("failed to validate schema: the pointer names no member");
                    }
                    break;
                case JsonArray a:
                    if (!long.TryParse(token, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var index) || index < 0 || index >= a.Count)
                    {
                        throw new InvalidOperationException("failed to validate schema: the pointer names no item");
                    }
                    node = a[(int)index];
                    break;
                default:
                    throw new InvalidOperationException("failed to validate schema: the pointer goes through a value that has no members");
            }
        }
        return node;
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
        if (node is not JsonObject o) return;
        o.Remove("$schema"); // only a document's own counts (see SchemaUrl)
        foreach (var name in GoIgnores) o.Remove(name);
        o.Remove("$defs"); // Go reads what a $ref names, nothing else under it; the library would compile all of it
        // Go reads the id its draft has, for its type and as the scope of the $refs. They are absolute already
        // (ParseReferences) and the library is left nothing to resolve, so no id stays in the schema.
        var idKey = draft == Draft.Draft4 || (draft == Draft.Hybrid && o.ContainsKey("id")) ? "id" : "$id";
        if (o.ContainsKey(idKey))
        {
            if (o[idKey] is not JsonValue idValue || !idValue.TryGetValue<string>(out var idText))
            {
                throw new InvalidOperationException($"failed to validate schema: Invalid type. Expected: string, given: {idKey}");
            }
            try
            {
                _ = GoUrl.Parse(idText);
            }
            catch (FormatException e)
            {
                throw new InvalidOperationException($"failed to validate schema: {e.Message}");
            }
        }
        o.Remove("id");
        o.Remove("$id");
        // Go reads what the $ref names when it reads this schema; the copy is what the library gets to resolve.
        if (o["$ref"] is JsonValue reference && reference.TryGetValue<string>(out var target))
        {
            o["$ref"] = "#/definitions/" + run.CopyOf(target, draft);
        }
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
        if (o["multipleOf"] is JsonValue m && m.GetValueKind() == JsonValueKind.Number)
        {
            if (!Rat.TryParse(m.ToJsonString(), out var factor)) throw new InvalidOperationException("failed to validate schema: multipleOf must be of a number");
            if (factor.Numerator.Sign <= 0) throw new InvalidOperationException("failed to validate schema: multipleOf must be strictly greater than 0");
        }
        // Go takes a length or a count only as an integer written in digits (json.Number.Int64): not 1e2, not 5.0.
        foreach (var name in new[] { "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties" })
        {
            if (!o.ContainsKey(name)) continue;
            if (o[name] is not JsonValue count || count.GetValueKind() != JsonValueKind.Number
                || !long.TryParse(count.ToJsonString(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var length))
            {
                throw new InvalidOperationException($"failed to validate schema: {name} must be of an integer");
            }
            if (length < 0) throw new InvalidOperationException($"failed to validate schema: {name} must be greater than or equal to 0");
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
        if (run.Exact) ExactNumbers(o, run);
    }

    // Exact numbers (see Run.Exact): what the number keywords of this schema decide is answered for the numbers of the
    // credential, and the numbers an enum or const holds become the ids those numbers have there.
    private static void ExactNumbers(JsonObject o, Run run)
    {
        var also = new List<JsonNode>();
        foreach (var name in new[] { "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf" })
        {
            // a limit that is not a number is the library's to refuse
            if (o[name] is not JsonValue limit || limit.GetValueKind() != JsonValueKind.Number) continue;
            o.Remove(name);
            if (!Rat.TryParse(limit.ToJsonString(), out var bound))
            {
                // Go ignores an exclusive bound it cannot read and refuses the others
                if (name.StartsWith("exclusive", StringComparison.Ordinal)) continue;
                throw new InvalidOperationException($"failed to validate schema: {name} must be of a number");
            }
            also.Add(run.Allow(name switch
            {
                "minimum" => x => x.CompareTo(bound) >= 0,
                "maximum" => x => x.CompareTo(bound) <= 0,
                "exclusiveMinimum" => x => x.CompareTo(bound) > 0,
                "exclusiveMaximum" => x => x.CompareTo(bound) < 0,
                _ => x => x.IsMultipleOf(bound),
            }));
        }
        // integer: the ids are all integers, so the library is asked for a number and the integers are told apart here
        if (o["type"] is JsonValue single && single.TryGetValue<string>(out var type) && type == "integer")
        {
            o["type"] = "number";
            also.Add(run.Allow(x => x.IsInteger));
        }
        else if (o["type"] is JsonArray types && types.All(t => t is JsonValue v && v.GetValueKind() == JsonValueKind.String) && types.Any(t => t!.GetValue<string>() == "integer"))
        {
            var names = types.Select(t => t!.GetValue<string>()).ToList();
            if (!names.Contains("number"))
            {
                also.Add(run.Allow(x => x.IsInteger));
                names[names.IndexOf("integer")] = "number";
            }
            names.Remove("integer");
            o["type"] = new JsonArray(names.Select(n => (JsonNode?)JsonValue.Create(n)).ToArray());
        }
        foreach (var name in new[] { "enum", "const" })
        {
            if (o[name] is not { } entries) continue;
            var mapped = MapNumbers(entries, run.IdOf);
            if (!ReferenceEquals(mapped, entries)) o[name] = mapped;
        }
        if (also.Count > 0 && (o["allOf"] ?? (o["allOf"] = new JsonArray())) is JsonArray all)
        {
            foreach (var extra in also) all.Add(extra);
        }
    }

    // The node with each number replaced by what id makes of its text (a container is changed in place).
    private static JsonNode? MapNumbers(JsonNode? node, Func<string, int> id)
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var (name, value) in o.ToList())
                {
                    var mapped = MapNumbers(value, id);
                    if (!ReferenceEquals(mapped, value)) o[name] = mapped;
                }
                return o;
            case JsonArray a:
                for (var i = 0; i < a.Count; i++)
                {
                    var value = a[i];
                    var mapped = MapNumbers(value, id);
                    if (!ReferenceEquals(mapped, value)) a[i] = mapped;
                }
                return a;
            case JsonValue v when v.GetValueKind() == JsonValueKind.Number:
                return JsonValue.Create(id(v.ToJsonString()));
            default:
                return node;
        }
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
        ["email"] = NetMail.IsAddress,
        ["idn-email"] = NetMail.IsAddress,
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

    // net.ParseIP: no zone, no brackets, no leading zeros or short forms in dotted IPv4.
    internal static bool IsIp(string s)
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
