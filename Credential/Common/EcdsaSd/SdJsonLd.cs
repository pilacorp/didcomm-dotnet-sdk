using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using VDS.RDF;
using VDS.RDF.JsonLd;
using VDS.RDF.JsonLd.Syntax;
using VDS.RDF.Parsing;
using VDS.RDF.Writing;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;

namespace Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;

/// <summary>
/// JSON-LD processing for the ecdsa-sd-2023 selective-disclosure cryptosuite,
/// built on dotNetRDF (RDFC-1.0 / URDNA2015). Mirrors the Go
/// credential/common/processor canonicalize_idmap.go primitives: expand,
/// compact, toRDF N-Quads, and canonicalize with a blank-node id map.
///
/// The id map returned here uses bare blank-node labels on both sides,
/// e.g. "b0" =&gt; "c14n0" (dotNetRDF's RdfCanonicalizer reports input labels
/// without the "_:" prefix as keys and canonical labels with it as values; we
/// strip the prefix from the value).
/// </summary>
public static class SdJsonLd
{
    // Options() builds a fresh per-operation ContextBudget (remote @context bounds, term bounds,
    // bundled W3C contexts offline). SafeMode makes dotNetRDF record a dropped term as a warning; Expand
    // turns that into a failure (lossless), matching the Go sdOptions SafeMode=true.
    private static JsonLdProcessorOptions Options(JToken? inlineDoc) =>
        ContextBudget.NewOptions(inlineDoc, safeMode: true, nativeTypes: true);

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

    private const string Xsd = "http://www.w3.org/2001/XMLSchema#";

    /// <summary>
    /// json-gold's literal rules for native JSON values (node.go objectToRDF), applied to an expanded document
    /// because dotNetRDF writes them differently (0.5 as "5.0E-001", 1e20 as an integer, big integers fail).
    /// Every number goes through float64: integer iff it survives an int64 round trip, else "%1.15E" trimmed.
    /// </summary>
    internal static void NormalizeLiterals(JToken t)
    {
        if (t is JArray arr)
        {
            foreach (var e in arr) NormalizeLiterals(e);
            return;
        }
        if (t is not JObject o) return;
        var type = o["@type"]?.Type == JTokenType.String ? (string?)o["@type"] : null;
        if (o["@value"] is JValue v && type != "@json")
        {
            if (v.Type == JTokenType.Boolean)
            {
                o["@value"] = (bool)v ? "true" : "false";
                o["@type"] = type ?? Xsd + "boolean";
            }
            else if (v.Type is JTokenType.Integer or JTokenType.Float)
            {
                var d = ToFloat64(v.Value!);
                var isInteger = d >= -9223372036854775808d && d < 9223372036854775808d && Math.Floor(d) == d;
                o["@value"] = isInteger && type != Xsd + "double" ? ((long)d).ToString(CultureInfo.InvariantCulture) : CanonicalDouble(d);
                o["@type"] = type ?? Xsd + (isInteger ? "integer" : "double");
            }
            return;
        }
        foreach (var p in o.Properties()) NormalizeLiterals(p.Value);
    }

    /// <summary>A JSON number as Go's encoding/json reads it into float64 (nearest double, via its decimal text).</summary>
    internal static double ToFloat64(object number) => number is double d
        ? d
        : double.Parse(Convert.ToString(number, CultureInfo.InvariantCulture)!, NumberStyles.Float, CultureInfo.InvariantCulture);

    private static readonly Regex CanonicalDoubleRe = new(@"(\d)0*E\+?(-)?0*(\d)");

    // json-gold GetCanonicalDouble: %1.15E with the mantissa's trailing zeros, "+" and exponent padding removed.
    private static string CanonicalDouble(double d) =>
        CanonicalDoubleRe.Replace(d.ToString("E15", CultureInfo.InvariantCulture), "$1E$2$3");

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
    /// order (not canonicalized). Accepts compact or expanded input.
    /// </summary>
    public static List<string> ToRdfNQuads(JToken doc)
    {
        var store = ContextBudget.Guard("to rdf", () => ParseToStore(doc));
        var sw = new System.IO.StringWriter();
        new NQuadsWriter(NQuadsSyntax.Rdf11).Save(store, sw);
        // dotNetRDF's N-Quads writer emits the redundant explicit datatype on
        // simple string literals ("x"^^xsd:string); RDFC-1.0 canonical output and
        // the JSON-LD reference serializers write the RDF 1.1 plain form ("x").
        // Drop it so selection N-Quads match the canonicalized full-document ones.
        var text = sw.ToString().Replace("^^<http://www.w3.org/2001/XMLSchema#string>", "");
        return SplitNQuadsKeepNl(text);
    }

    /// <summary>
    /// Canonicalizes a JSON-LD document with RDFC-1.0 and returns the canonical
    /// N-Quads plus a bare-label id map (input label =&gt; canonical label).
    /// </summary>
    public static (List<string> NQuads, Dictionary<string, string> IdMap) CanonicalizeWithIdMap(JToken doc)
    {
        return ContextBudget.Guard("canonicalize", () => CanonicalizeStore(ParseToStore(doc, rejectDropped: true)));
    }

    /// <summary>
    /// Canonicalizes an N-Quads dataset (the label-replacement step of SD).
    /// </summary>
    public static (List<string> NQuads, Dictionary<string, string> IdMap) CanonicalizeNQuadsWithIdMap(IEnumerable<string> nquads)
    {
        return ContextBudget.Guard("canonicalize", () =>
        {
            var store = new TripleStore();
            using var reader = new StringReader(string.Concat(nquads));
            new NQuadsParser(NQuadsSyntax.Rdf11).Load(store, reader);
            return CanonicalizeStore(store);
        });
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

    // Go toRDFDataset (rejectDropped) / ToRDFNQuads: expand once, apply json-gold's literal rules, convert the
    // expanded form. The text round trip keeps the old input handling (dates stay strings).
    private static TripleStore ParseToStore(JToken doc, bool rejectDropped = false)
    {
        var expanded = Expand(ParseJson(doc.ToString()), rejectDropped);
        NormalizeLiterals(expanded);
        var store = new TripleStore();
        using var reader = new StringReader(expanded.ToString(Formatting.None)); // expanding expanded input is a no-op
        new JsonLdParser(Options(null)).Load(store, reader);
        return store;
    }

    private static (List<string>, Dictionary<string, string>) CanonicalizeStore(TripleStore store)
    {
        var result = BlankNodeWork.Normalize(store);
        var idMap = new Dictionary<string, string>();
        foreach (var kv in result.IssuedIdentifiersMap)
        {
            idMap[StripBnodePrefix(kv.Key)] = StripBnodePrefix(kv.Value);
        }
        return (SplitNQuadsKeepNl(result.SerializedNQuads), idMap);
    }

    private static string StripBnodePrefix(string s) => s.StartsWith("_:") ? s.Substring(2) : s;

    /// <summary>Splits a serialized N-Quads document into quads, keeping each trailing "\n".</summary>
    internal static List<string> SplitNQuadsKeepNl(string s)
    {
        var outList = new List<string>();
        if (string.IsNullOrEmpty(s))
        {
            return outList;
        }
        foreach (var part in s.Split('\n'))
        {
            if (part.Trim().Length == 0)
            {
                continue;
            }
            outList.Add(part + "\n");
        }
        return outList;
    }
}
