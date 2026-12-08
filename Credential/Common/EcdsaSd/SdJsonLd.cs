using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using VDS.RDF.JsonLd;
using VDS.RDF.JsonLd.Syntax;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;

namespace Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;

/// <summary>
/// JSON-LD processing for the ecdsa-sd-2023 selective-disclosure cryptosuite,
/// expanding and compacting with dotNetRDF and doing RDF itself (Processor/Rdf.cs). Mirrors the Go
/// credential/common/processor canonicalize_idmap.go primitives: expand,
/// compact, toRDF N-Quads, and canonicalize with a blank-node id map.
///
/// The id map returned here uses bare blank-node labels on both sides,
/// e.g. "b0" =&gt; "c14n0".
/// </summary>
public static class SdJsonLd
{
    // Options() builds a fresh per-operation ContextBudget (remote @context bounds, term bounds,
    // bundled W3C contexts offline). SafeMode makes dotNetRDF record a dropped term as a warning; Expand
    // turns that into a failure (lossless), matching the Go sdOptions SafeMode=true.
    private static JsonLdProcessorOptions Options(JToken? inlineDoc) =>
        ContextBudget.NewOptions(inlineDoc, safeMode: true);

    /// <summary>
    /// Expands a compact JSON-LD document (SafeMode: fails on undefined terms) and, like Go ExpandJSONLD,
    /// refuses a @type or @id that RDF conversion would drop.
    /// </summary>
    public static JArray ExpandJsonLd(JToken doc) => ContextBudget.Guard("expand", () => Expand(doc, rejectDropped: true));

    private static JArray Expand(JToken doc, bool rejectDropped)
    {
        var warnings = new List<JsonLdProcessorWarning>();
        var expanded = JsonLdProcessor.Expand(doc, Options(doc), warnings);
        // dotNetRDF's SafeMode only records a data drop as a warning; json-gold's (Go sdOptions) fails on it.
        if (warnings.Count > 0)
            throw new InvalidOperationException($"invalid property: {warnings[0].Message}");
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
    private static readonly Regex AbsoluteIri = new("^(_:|[A-Za-z][A-Za-z0-9+.-]*:)");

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
                        if (s != null && !s.StartsWith('@') && !AbsoluteIri.IsMatch(s)) return s;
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
    internal static JToken ParseJson(string json)
    {
        using var reader = new JsonTextReader(new StringReader(json)) { DateParseHandling = DateParseHandling.None };
        return JToken.ReadFrom(reader);
    }

    /// <summary>Compacts an expanded JSON-LD document against <paramref name="context"/>.</summary>
    public static JObject CompactJsonLd(JToken expanded, JToken? context) =>
        ContextBudget.Guard("compact", () => JsonLdProcessor.Compact(expanded, context, Options(null)));

    /// <summary>
    /// Converts a JSON-LD document to N-Quads (each ending in "\n"), in toRDF
    /// order (not canonicalized). Accepts compact or expanded input. Lenient, as Go ToRDFNQuads.
    /// </summary>
    public static List<string> ToRdfNQuads(JToken doc) => ToRdfNQuads(doc, strict: false);

    internal static List<string> ToRdfNQuads(JToken doc, bool strict) => ContextBudget.Guard("to rdf",
        () => ToQuads(doc, strict, rejectDropped: false).Select(Processor.NQuads.Serialize).ToList());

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
        return ContextBudget.Guard("canonicalize", () => Normalize(ToQuads(doc, strict: true, rejectDropped: true)));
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

    private static string StripBnodePrefix(string s) => s.StartsWith("_:") ? s.Substring(2) : s;
}
