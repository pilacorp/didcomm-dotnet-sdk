using System.Globalization;
using System.IO;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;

namespace Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;

/// <summary>
/// JSON-LD processing for the ecdsa-sd-2023 selective-disclosure cryptosuite and strict canonicalization. Mirrors
/// the Go credential/common/processor canonicalize_idmap.go primitives: expand, compact, toRDF N-Quads, and
/// canonicalize with a blank-node id map. The JSON-LD engine is Processor/, ported from Go's json-gold.
///
/// The id map returned here uses bare blank-node labels on both sides,
/// e.g. "b0" =&gt; "c14n0".
/// </summary>
public static class SdJsonLd
{
    /// <summary>
    /// Expands a compact JSON-LD document (SafeMode: fails on undefined terms) and, like Go ExpandJSONLD,
    /// refuses a @type or @id that RDF conversion would drop.
    /// </summary>
    public static JArray ExpandJsonLd(JToken doc)
    {
        RequireJsonStrings(doc, nameof(doc));
        return ContextBudget.Guard("expand", () => Expand(doc, rejectDropped: true), doc);
    }

    /// <summary>
    /// Refuses a token Newtonsoft built from a JSON string (a date, a GUID, a URI, a time span, base64): by then the text
    /// it was read from is gone. A date comes back rewritten for the host's time zone, or without its trailing zeros, so
    /// the document would be signed or checked as something other than what was issued. Read the JSON with
    /// <see cref="ParseJson"/>, or set <c>DateParseHandling.None</c>, or build the token from the string.
    /// </summary>
    internal static void RequireJsonStrings(JToken? token, string name)
    {
        if (token == null) return;
        // Descendants() nests an iterator for each level; a document 10000 levels deep would end the process.
        var pending = new Stack<JToken>();
        pending.Push(token);
        while (pending.TryPop(out var t))
        {
            if (t is JContainer c)
            {
                foreach (var child in c.Children()) pending.Push(child);
                continue;
            }
            if (t is JValue { Type: JTokenType.Date or JTokenType.Bytes or JTokenType.Guid or JTokenType.Uri or JTokenType.TimeSpan } v)
            {
                throw new ArgumentException(
                    $"{name} holds a {v.Type} value at {v.Path}: Newtonsoft already rewrote the JSON string it was read from. " +
                    "Read the document with SdJsonLd.ParseJson (DateParseHandling.None) or put a string there.", name);
            }
        }
    }

    private static JArray Expand(JToken doc, bool rejectDropped)
    {
        // SafeMode: a property that would be dropped fails, as with Go's sdOptions.
        var expanded = JsonLdExpander.Expand(doc, ContextBudget.NewContext(doc, safeMode: true));
        if (rejectDropped)
        {
            // SafeMode catches dropped properties; these catch dropped types and node identifiers.
            if (FirstRelative(expanded, "@type") is { } t)
                throw new InvalidOperationException($"json-ld: type \"{t}\" is not defined by @context and would be dropped, leaving it unsigned");
            if (FirstRelative(expanded, "@id") is { } id)
                throw new InvalidOperationException($"json-ld: id \"{id}\" is not an absolute IRI and would be dropped, leaving the node unsigned");
        }
        return expanded;
    }

    // Go relativeKeywordValues: a keyword value that is neither a keyword, a blank node nor an absolute IRI.
    private static string? FirstRelative(JToken t, string keyword)
    {
        switch (t)
        {
            case JObject o:
                foreach (var p in o.Properties())
                {
                    if (p.Name != keyword)
                    {
                        if (FirstRelative(p.Value, keyword) is { } found) return found;
                        continue;
                    }
                    foreach (var v in (IEnumerable<JToken>?)(p.Value as JArray) ?? new[] { p.Value })
                    {
                        var s = v.Type == JTokenType.String ? (string)v! : null;
                        if (s != null && !JsonLdContext.IsKeyword(s) && !IriRules.IsAbsolute(s)) return s;
                    }
                }
                break;
            case JArray arr:
                foreach (var e in arr)
                {
                    if (FirstRelative(e, keyword) is { } found) return found;
                }
                break;
        }
        return null;
    }

    /// <summary>A JSON number as Go's encoding/json reads it into float64 (nearest double, via its decimal text).</summary>
    internal static double ToFloat64(object number) => number is double d
        ? d
        : double.Parse(Convert.ToString(number, CultureInfo.InvariantCulture)!, NumberStyles.Float, CultureInfo.InvariantCulture);

    /// <summary>Parses JSON keeping date-like strings as strings (Newtonsoft's default turns them into dates).</summary>
    public static JToken ParseJson(string json)
    {
        using var reader = new JsonTextReader(new StringReader(json))
            { DateParseHandling = DateParseHandling.None, MaxDepth = Util.GoShape.DeepJsonLd.MaxDepth };
        return JToken.ReadFrom(reader);
    }

    /// <summary>Compacts an expanded JSON-LD document against <paramref name="context"/>.</summary>
    public static JObject CompactJsonLd(JToken expanded, JToken? context)
    {
        RequireJsonStrings(expanded, nameof(expanded));
        RequireJsonStrings(context, nameof(context));
        return ContextBudget.Guard("compact", () =>
        {
            var initial = ContextBudget.NewContext(null, safeMode: true);
            return initial.CompactDocument(JsonLdExpander.Expand(expanded, initial), context);
        }, expanded);
    }

    /// <summary>
    /// Converts a JSON-LD document to N-Quads (each ending in "\n"), in toRDF
    /// order (not canonicalized). Accepts compact or expanded input. Lenient, as Go ToRDFNQuads.
    /// </summary>
    public static List<string> ToRdfNQuads(JToken doc) => ToRdfNQuads(doc, strict: false);

    internal static List<string> ToRdfNQuads(JToken doc, bool strict)
    {
        RequireJsonStrings(doc, nameof(doc));
        return ContextBudget.Guard("to rdf",
            () => ToQuads(doc, strict, rejectDropped: false).Select(Processor.NQuads.Serialize).ToList(), doc);
    }

    /// <summary>Go ToNQuads: sorted lines without URDNA2015 relabeling (canonical only with no blank nodes).</summary>
    public static List<string> ToNQuads(JToken doc) => SortNQuads(ToRdfNQuads(doc));

    /// <summary>A sorted copy of the lines.</summary>
    public static List<string> SortNQuads(IEnumerable<string> nquads) => nquads.Order(StringComparer.Ordinal).ToList();

    /// <summary>
    /// Canonicalizes a JSON-LD document with RDFC-1.0 and returns the canonical
    /// N-Quads plus a bare-label id map (input label =&gt; canonical label).
    /// </summary>
    public static (List<string> NQuads, Dictionary<string, string> IdMap) CanonicalizeWithIdMap(JToken doc)
    {
        RequireJsonStrings(doc, nameof(doc));
        return ContextBudget.Guard("canonicalize", () => Normalize(ToQuads(doc, strict: true, rejectDropped: true)), doc);
    }

    /// <summary>
    /// Canonicalizes an N-Quads dataset (the label-replacement step of SD).
    /// </summary>
    public static (List<string> NQuads, Dictionary<string, string> IdMap) CanonicalizeNQuadsWithIdMap(IEnumerable<string> nquads)
    {
        return ContextBudget.Guard("canonicalize", () => Normalize(Processor.NQuads.Parse(string.Concat(nquads))));
    }

    /// <summary>
    /// Returns the document's canonical N-Quads as a single byte string. Fails
    /// on an empty dataset so a signature never commits to nothing. Used for the
    /// proof-configuration hash (hashProofConfig).
    /// </summary>
    public static byte[] Canonicalize(JToken doc)
    {
        var (nquads, _) = CanonicalizeWithIdMap(doc);
        var joined = string.Concat(nquads);
        if (joined.Length == 0)
        {
            throw new InvalidOperationException(
                "ecdsasd: canonicalization produced no N-Quads; the document has no @context or no JSON-LD terms");
        }
        return System.Text.Encoding.UTF8.GetBytes(joined);
    }

    // Go toRDFDataset (rejectDropped) / ToRDFNQuads: expand once and convert the expanded form. The text round
    // trip keeps the old input handling (dates stay strings).
    private static List<Quad> ToQuads(JToken doc, bool strict, bool rejectDropped) =>
        JsonLdToRdf.Convert(Expand(ParseJson(doc.ToString()), rejectDropped), strict);

    private static (List<string>, Dictionary<string, string>) Normalize(IReadOnlyList<Quad> quads)
    {
        var (lines, issued) = BlankNodeWork.Normalize(quads);
        var idMap = issued.ToDictionary(kv => StripBnodePrefix(kv.Key), kv => StripBnodePrefix(kv.Value));
        return (lines, idMap);
    }

    private static string StripBnodePrefix(string s) => s.StartsWith("_:", StringComparison.Ordinal) ? s.Substring(2) : s;
}
