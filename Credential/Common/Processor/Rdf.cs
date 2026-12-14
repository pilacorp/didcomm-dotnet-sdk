using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.DidV2;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Processor;

// RDF over plain strings, ported from json-gold v0.7.0 (the Go SDK's library), like the rest of this folder's
// JSON-LD: signatures are made over exactly what it produces.

public enum TermKind { Iri, Blank, Literal }

/// <summary>An RDF term; blank node values keep their "_:" prefix.</summary>
public readonly record struct Term(TermKind Kind, string Value, string Datatype = "", string Language = "");

public sealed record Quad(Term Subject, Term Predicate, Term Object, Term? Graph);

/// <summary>N-Quads as json-gold writes and reads them.</summary>
public static class NQuads
{
    private const string XsdString = "http://www.w3.org/2001/XMLSchema#string";
    private const string LangString = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString";

    private static string Escape(string s) =>
        s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n").Replace("\r", "\\r").Replace("\t", "\\t");

    // json-gold's sequential replacements, not a real unescape: signatures depend on it.
    private static string Unescape(string s) =>
        s.Replace("\\\\", "\\").Replace("\\\"", "\"").Replace("\\n", "\n").Replace("\\r", "\r").Replace("\\t", "\t");

    internal static string Format(Term t) => t.Kind switch
    {
        TermKind.Blank => t.Value,
        TermKind.Iri => "<" + Escape(t.Value) + ">",
        _ => "\"" + Escape(t.Value) + "\""
             + (t.Datatype == LangString ? "@" + t.Language : t.Datatype != XsdString ? "^^<" + Escape(t.Datatype) + ">" : ""),
    };

    /// <summary>One quad as a line ending in "\n".</summary>
    public static string Serialize(Quad q) =>
        $"{Format(q.Subject)} {Format(q.Predicate)} {Format(q.Object)}{(q.Graph is { } g ? " " + Format(g) : "")} .\n";

    private const string PnBase = @"A-Za-z\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u02FF\u0370-\u037D\u037F-\u1FFF\u200C-\u200D\u2070-\u218F\u2C00-\u2FEF\u3001-\uD7FF\uF900-\uFDCF\uFDF0-\uFFFD_";
    private const string PnChars = PnBase + @"0-9\-\u00B7\u0300-\u036F\u203F-\u2040";
    private const string Iri = @"(?:<([^:]+:[^>]*)>)";
    private const string BNode = "(_:(?:[" + PnBase + "0-9])(?:(?:[" + PnChars + ".])*(?:[" + PnChars + "]))?)";
    private const string Wso = @"[ \t]*";
    private const string Ws = @"[ \t]+";

    private static readonly Regex QuadLine = new(
        "^" + Wso + "(?:" + Iri + "|" + BNode + ")" + Ws
        + Iri + Ws
        + "(?:" + Iri + "|" + BNode + "|(?:\"([^\"\\\\]*(?:\\\\.[^\"\\\\]*)*)\"(?:(?:\\^\\^" + Iri + ")|(?:@([a-z]+(?:-[a-zA-Z0-9]+)*)))?))" + Wso
        + "(?:\\.|(?:(?:" + Iri + "|" + BNode + ")" + Wso + "\\.))" + Wso + "$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>Parses N-Quads, dropping duplicate quads.</summary>
    public static List<Quad> Parse(string input)
    {
        var quads = new List<Quad>();
        var seen = new HashSet<Quad>();
        var number = 0;
        foreach (var raw in input.Split('\n'))
        {
            number++;
            var line = raw.EndsWith('\r') ? raw[..^1] : raw;
            if (line.All(c => c is ' ' or '\t')) continue;
            var m = QuadLine.Match(line);
            if (!m.Success)
            {
                throw new InvalidOperationException($"error while parsing N-Quads; invalid quad. line: {number}");
            }
            string G(int i) => m.Groups[i].Success ? Unescape(m.Groups[i].Value) : "";
            var subject = G(1) != "" ? new Term(TermKind.Iri, G(1)) : new Term(TermKind.Blank, G(2));
            var obj = G(4) != "" ? new Term(TermKind.Iri, G(4))
                : G(5) != "" ? new Term(TermKind.Blank, G(5))
                : new Term(TermKind.Literal, G(6), G(7) != "" ? G(7) : G(8) != "" ? LangString : XsdString, G(8));
            Term? graph = G(9) != "" ? new Term(TermKind.Iri, G(9)) : G(10) != "" ? new Term(TermKind.Blank, G(10)) : null;
            var quad = new Quad(subject, new Term(TermKind.Iri, G(3)), obj, graph);
            if (seen.Add(quad)) quads.Add(quad);
        }
        return quads;
    }
}

/// <summary>json-gold's IRI tests: what it treats as absolute, and which quads it throws away.</summary>
internal static class IriRules
{
    private static readonly Regex Scheme = new(@"\A([A-Za-z][A-Za-z0-9+.\-]*):", RegexOptions.CultureInvariant);
    private static readonly Regex BadEscape = new("%(?![0-9A-Fa-f]{2})", RegexOptions.CultureInvariant);

    /// <summary>Go url.Parse succeeds and the result has a scheme, or a blank node label.</summary>
    internal static bool IsAbsolute(string value)
    {
        if (value.StartsWith("_:", StringComparison.Ordinal)) return true;
        // url.Parse refuses control characters before the fragment only.
        var fragment = value.IndexOf('#');
        if (value.Take(fragment < 0 ? value.Length : fragment).Any(c => c < 0x20 || c == 0x7f)) return false;
        var scheme = Scheme.Match(value);
        if (!scheme.Success) return false;
        var rest = value[scheme.Length..];
        var hash = rest.IndexOf('#');
        if (hash >= 0)
        {
            if (BadEscape.IsMatch(rest[hash..])) return false;
            rest = rest[..hash];
        }
        var query = rest.IndexOf('?');
        if (query >= 0) rest = rest[..query];
        if (!rest.StartsWith('/')) return true; // opaque: Go validates nothing further
        if (BadEscape.IsMatch(rest)) return false;
        if (!rest.StartsWith("//", StringComparison.Ordinal)) return true;

        var authority = rest[2..];
        var slash = authority.IndexOf('/');
        if (slash >= 0) authority = authority[..slash];
        var host = authority[(authority.LastIndexOf('@') + 1)..];
        var port = "";
        if (host.StartsWith('['))
        {
            var end = host.LastIndexOf(']');
            if (end < 0) return false;
            var literal = host[1..end];
            var zone = literal.IndexOf("%25", StringComparison.Ordinal);
            if (zone >= 0) literal = literal[..zone];
            if (!IPAddress.TryParse(literal, out var ip) || ip.AddressFamily != AddressFamily.InterNetworkV6) return false;
            port = host[(end + 1)..];
        }
        else
        {
            var colon = host.LastIndexOf(':');
            if (colon >= 0) port = host[colon..];
            host = colon >= 0 ? host[..colon] : host;
            if (host.IndexOfAny([' ', '\\', '^', '`', '{', '|', '}']) >= 0) return false;
        }
        return port.Length == 0 || port[0] == ':' && port[1..].All(char.IsAsciiDigit);
    }

    /// <summary>Go IsRelativeIri: what RDF conversion leaves out. A keyword is not.</summary>
    internal static bool IsRelative(string value) => !JsonLdContext.IsKeyword(value) && !IsAbsolute(value);

    private const string S = @"[^\t\n\f\r ]";
    private const string UrlSchema = @"((ftp|tcp|udp|wss?|https?):\/\/)";
    private const string UrlUsername = "(" + S + "+(:" + S + "*)?@)";
    private const string UrlPath = @"((\/|\?|#)" + S + "*)";
    private const string UrlPort = "(:([0-9]{1,5}))";
    private const string UrlIp = @"([1-9][0-9]?|1[0-9][0-9]|2[01][0-9]|22[0-3])(\.(1?[0-9]{1,2}|2[0-4][0-9]|25[0-5])){2}(?:\.([0-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-4]))";
    private const string UrlSubdomain = @"((www\.)|([a-zA-Z0-9]+([-_\.]?[a-zA-Z0-9])*[a-zA-Z0-9]\.[a-zA-Z0-9]+))";

    // NonBacktracking: Go's RE2 is linear, a backtracking engine is exponential on a long bad host.
    private static readonly Regex Url = new(
        "^" + UrlSchema + "?" + UrlUsername + "?" + "((" + UrlIp + @"|(\[::\])|(([a-zA-Z0-9]([a-zA-Z0-9\-_]+)?[a-zA-Z0-9]([-\.][a-zA-Z0-9]+)*)|(" + UrlSubdomain + @"?))?(([a-zA-Z\u00a1-\uffff0-9]+-?-?)*[a-zA-Z\u00a1-\uffff0-9]+)(?:\.([a-zA-Z\u00a1-\uffff]{1,}))?))\.?" + UrlPort + "?" + UrlPath + @"?\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex Surrogates = new("[\uD800-\uDBFF][\uDC00-\uDFFF]", RegexOptions.CultureInvariant);

    /// <summary>json-gold validIRI: only http(s) IRIs are checked, with govalidator's IsURL.</summary>
    internal static bool IsValid(string value)
    {
        if (!value.StartsWith("http://", StringComparison.Ordinal) && !value.StartsWith("https://", StringComparison.Ordinal))
        {
            return true;
        }
        // Go matches runes; a supplementary character is outside every class named by the pattern.
        var runes = Surrogates.Replace(value, "~");
        if (runes.Length >= 2083 || !IsAbsolute(value)) return false;
        var rest = value[(value.IndexOf("//", StringComparison.Ordinal) + 2)..];
        var end = rest.IndexOfAny(['/', '?', '#']);
        var host = (end < 0 ? rest : rest[..end]);
        host = host[(host.LastIndexOf('@') + 1)..];
        var path = end >= 0 && rest[end] == '/' ? rest[end..].Split('?', '#')[0] : "";
        if (host.StartsWith('.') || host.Length == 0 && path.Length > 0 && !path.Contains('.')) return false;
        // govalidator's IPv6 alternation is too large for NonBacktracking: check the literal itself, then
        // let a fixed one stand in for it.
        if (host.StartsWith('['))
        {
            var close = host.IndexOf(']');
            if (close < 0 || !IPAddress.TryParse(host[1..close], out var ip) || ip.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }
            runes = runes.Replace(host[..(close + 1)], "[::]");
        }
        return Url.IsMatch(runes);
    }
}

/// <summary>JSON-LD expanded form to RDF (json-gold GenerateNodeMap, GraphToRDF, objectToRDF).</summary>
internal sealed class JsonLdToRdf
{
    private const string Rdf = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
    private const string Xsd = "http://www.w3.org/2001/XMLSchema#";

    private readonly bool _strict;
    private readonly Issuer _issuer = new("_:b");
    private readonly Dictionary<string, Dictionary<string, JObject>> _graphs = new() { ["@default"] = new() };
    private readonly List<Quad> _quads = new();
    private readonly Dictionary<JArray, HashSet<string>> _keys = new(ReferenceEqualityComparer.Instance);

    private JsonLdToRdf(bool strict) => _strict = strict;

    /// <summary>
    /// With <paramref name="strict"/> anything json-gold would silently leave out of the dataset is an error, so a
    /// signature never covers less than the document. (Go v1.14.1 accepts, for one, claims added under a term
    /// mapped to a blank node label.) Without it they are dropped as Go drops them.
    /// </summary>
    internal static List<Quad> Convert(JArray expanded, bool strict)
    {
        var converter = new JsonLdToRdf(strict);
        converter.Map((JArray)expanded.DeepClone(), "@default", "", "", null);
        foreach (var (name, graph) in converter._graphs.OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            converter.Graph(name, graph);
        }
        return converter._quads;
    }

    private void Dropped(string what, string value)
    {
        if (_strict)
        {
            throw new InvalidOperationException(
                $"json-ld: {what} \"{value}\" would be dropped from the RDF dataset, leaving data unsigned");
        }
    }

    // activeSubject is a node id, or (for a reverse property) a reference object.
    private void Map(JToken element, string graphName, object? activeSubject, string activeProperty, JArray? list)
    {
        if (element is JArray array)
        {
            foreach (var item in array) Map(item, graphName, activeSubject, activeProperty, list);
            return;
        }
        var elem = element as JObject ?? throw new InvalidOperationException("malformed JSON-LD input");
        if (!_graphs.TryGetValue(graphName, out var graph)) _graphs[graphName] = graph = new();
        var subjectNode = activeSubject is string s ? graph.GetValueOrDefault(s) : null;
        // A reverse property's values are nodes, so there is nothing to attach to it. Elsewhere a value with no
        // subject node (an index map of values under "@graph") panics in json-gold.
        void Attach(JToken value)
        {
            if (subjectNode != null) AddValue(subjectNode, activeProperty, value);
            else if (activeSubject is not JObject) throw new InvalidOperationException("malformed JSON-LD input");
        }

        if (elem["@type"] is { } type)
        {
            var types = new JArray((type as JArray ?? new JArray(type)).Select(t =>
                (JToken)((string)t! is var v && v.StartsWith("_:", StringComparison.Ordinal) ? _issuer.Get(v) : (string)t!)));
            elem["@type"] = elem["@value"] != null ? types[0] : types;
        }

        if (elem.ContainsKey("@value"))
        {
            if (list != null) list.Add(elem);
            else Attach(elem);
            return;
        }
        if (elem["@list"] is { } members)
        {
            var result = new JArray();
            Map(members, graphName, activeSubject, activeProperty, result);
            var listObject = new JObject { ["@list"] = result };
            if (list != null) list.Add(listObject);
            else Attach(listObject);
            return;
        }

        var id = (string?)elem["@id"];
        if (id == null) id = _issuer.Get("");
        else if (id.StartsWith("_:", StringComparison.Ordinal)) id = _issuer.Get(id);
        if (!graph.TryGetValue(id, out var node)) graph[id] = node = new JObject { ["@id"] = id };

        if (activeSubject is JObject reverse)
        {
            AddValue(node, activeProperty, reverse);
        }
        else if (activeProperty != "")
        {
            var reference = new JObject { ["@id"] = id };
            if (list != null) list.Add(reference);
            else Attach(reference);
        }

        if (elem["@type"] is JArray nodeTypes)
        {
            foreach (var t in nodeTypes) AddValue(node, "@type", t);
        }
        if (elem["@index"] is { } index)
        {
            if (node["@index"] is { } existing && !JToken.DeepEquals(existing, index))
            {
                throw new InvalidOperationException("conflicting @index property detected");
            }
            node["@index"] = index.DeepClone();
        }
        if (elem["@reverse"] is JObject reverseMap)
        {
            var referenced = new JObject { ["@id"] = id };
            foreach (var property in reverseMap.Properties())
            {
                foreach (var value in (JArray)property.Value) Map(value, graphName, referenced, property.Name, null);
            }
        }
        if (elem["@graph"] is { } sub) Map(sub, id, "", "", null);
        if (elem["@included"] is { } included) Map(included, graphName, "", "", null);

        foreach (var property in elem.Properties().OrderBy(p => p.Name, StringComparer.Ordinal))
        {
            if (property.Name is "@id" or "@type" or "@index" or "@reverse" or "@graph" or "@included") continue;
            var name = property.Name.StartsWith("_:", StringComparison.Ordinal) ? _issuer.Get(property.Name) : property.Name;
            if (!node.ContainsKey(name)) node[name] = new JArray();
            Map(property.Value, graphName, id, name, null);
        }
    }

    // json-gold keeps one of two equal values (CompareValues): the same node id, or the same @value, @type,
    // @language and @index. A key set, not a scan: the input is untrusted.
    private void AddValue(JObject node, string property, JToken value)
    {
        if (node[property] is not JArray values) node[property] = values = new JArray();
        if (!_keys.TryGetValue(values, out var keys)) _keys[values] = keys = new(StringComparer.Ordinal);
        // Go compares two @value objects, or two arrays, with == and panics.
        if (value is JObject { } v1 && v1["@value"] is JContainer container && !keys.Add("container " + container.Type))
        {
            throw new InvalidOperationException("malformed JSON-LD input: comparing uncomparable type");
        }
        var key = Key(value);
        if (key == null || keys.Add(key)) values.Add(value.DeepClone());

        static string? Key(JToken v) => v switch
        {
            JObject o when o.ContainsKey("@value") => "v" + new JArray(
                new[] { "@value", "@type", "@language", "@index" }.Select(k => o[k] switch
                {
                    JValue { Type: JTokenType.Integer or JTokenType.Float } n => new JArray(ToDouble(n)),
                    { } t => t.DeepClone(),
                    null => JValue.CreateUndefined(),
                })).ToString(Formatting.None),
            JObject o when o["@id"] is { } id => "i" + (string)id!,
            JObject => null, // list objects are never equal
            _ => "s" + v.ToString(Formatting.None),
        };
    }

    private static double ToDouble(JValue v) => EcdsaSd.SdJsonLd.ToFloat64(v.Value!);

    private static Term Node(string id) =>
        new(id.StartsWith("_:", StringComparison.Ordinal) ? TermKind.Blank : TermKind.Iri, id);

    private void Graph(string graphName, Dictionary<string, JObject> graph)
    {
        if (graph.Count == 0) return;
        if (graphName != "@default" && IriRules.IsRelative(graphName))
        {
            Dropped("graph name", graphName);
            return;
        }
        Term? name = graphName == "@default" ? null : Node(graphName);
        foreach (var (id, node) in graph.OrderBy(n => n.Key, StringComparer.Ordinal))
        {
            if (IriRules.IsRelative(id))
            {
                if (node.Count > 1) Dropped("id", id);
                continue;
            }
            foreach (var property in node.Properties().OrderBy(p => p.Name, StringComparer.Ordinal))
            {
                Term predicate;
                if (property.Name == "@type") predicate = new Term(TermKind.Iri, Rdf + "type");
                else if (property.Name.StartsWith('@')) continue;
                else if (property.Name.StartsWith("_:", StringComparison.Ordinal) || !IriRules.IsAbsolute(property.Name))
                {
                    Dropped("property", property.Name);
                    continue;
                }
                else predicate = new Term(TermKind.Iri, property.Name);

                foreach (var item in (JArray)property.Value)
                {
                    if (Object(item, name) is { } obj) Add(new Quad(Node(id), predicate, obj, name));
                }
            }
        }
    }

    private void Add(Quad quad)
    {
        foreach (var term in new[] { quad.Subject, quad.Predicate, quad.Object, quad.Graph })
        {
            if (term is not { } t) continue;
            var bad = t.Kind switch
            {
                TermKind.Iri => IriRules.IsValid(t.Value) ? null : t.Value,
                TermKind.Literal when t.Language != "" && !Regex.IsMatch(t.Language, @"\A[a-zA-Z]+(-[a-zA-Z0-9]+)*\z") => t.Language,
                TermKind.Literal => t.Datatype == "" || IriRules.IsValid(t.Datatype) ? null : t.Datatype,
                _ => null,
            };
            if (bad != null)
            {
                Dropped("IRI or language", bad);
                return;
            }
        }
        _quads.Add(quad);
    }

    private Term? Object(JToken item, Term? graph)
    {
        if (item is not JObject o) return Node((string)item!); // an @type value

        if (o.TryGetValue("@value", out var value))
        {
            var datatype = (string?)o["@type"];
            if (datatype == "@json") datatype = Rdf + "JSON";
            if (value.Type == JTokenType.Boolean)
            {
                return new Term(TermKind.Literal, (bool)value ? "true" : "false", datatype ?? Xsd + "boolean");
            }
            if (value is JValue { Type: JTokenType.Integer or JTokenType.Float } number)
            {
                var d = ToDouble(number);
                var isInteger = d >= -9223372036854775808d && d < 9223372036854775808d && Math.Floor(d) == d;
                var lexical = isInteger && datatype != Xsd + "double"
                    ? ((long)d).ToString(CultureInfo.InvariantCulture)
                    : CanonicalDouble(d);
                return new Term(TermKind.Literal, lexical, datatype ?? Xsd + (isInteger ? "integer" : "double"));
            }
            if (o["@language"] is { } language)
            {
                return new Term(TermKind.Literal, Text(value), datatype ?? Rdf + "langString", (string)language!);
            }
            if (datatype == Rdf + "JSON")
            {
                // json-gold canonicalizes the text of a string and the marshalled form of an object; an array, null or
                // anything else has no text. What it cannot canonicalize it does not refuse: the literal says so
                // (node.go), and that is what the lenient form (Hash(), legacy proofs) has to sign. Strict refuses.
                var json = value.Type switch
                {
                    JTokenType.String => (string)value!,
                    JTokenType.Object => value.ToString(Formatting.None),
                    _ when !_strict => "",
                    _ => throw new InvalidOperationException("malformed JSON-LD input: unsupported @json value"),
                };
                try
                {
                    return new Term(TermKind.Literal, Encoding.UTF8.GetString(Rfc8785.Transform(json)), datatype);
                }
                catch (InvalidOperationException e) when (!_strict)
                {
                    return new Term(TermKind.Literal, "JSON Canonicalization error " + e.Message, datatype);
                }
            }
            return new Term(TermKind.Literal, Text(value), datatype ?? Xsd + "string");
        }

        if (o["@list"] is JArray members) return List(members, graph);

        var id = (string)o["@id"]!;
        if (IriRules.IsRelative(id))
        {
            Dropped("id", id);
            return null;
        }
        return Node(id);

        static string Text(JToken v) => v.Type == JTokenType.String
            ? (string)v!
            : throw new InvalidOperationException("malformed JSON-LD input: @value is not a string");
    }

    private Term List(JArray members, Term? graph)
    {
        var nil = new Term(TermKind.Iri, Rdf + "nil");
        if (members.Count == 0) return nil;
        var head = new Term(TermKind.Blank, _issuer.Get(""));
        var subject = head;
        for (var i = 0; i < members.Count; i++)
        {
            var obj = Object(members[i], graph)
                ?? throw new InvalidOperationException("malformed JSON-LD input: list member is not an RDF term");
            var next = i == members.Count - 1 ? nil : new Term(TermKind.Blank, _issuer.Get(""));
            Add(new Quad(subject, new Term(TermKind.Iri, Rdf + "first"), obj, graph));
            Add(new Quad(subject, new Term(TermKind.Iri, Rdf + "rest"), next, graph));
            subject = next;
        }
        return head;
    }

    private static readonly Regex CanonicalDoubleRe = new(@"([0-9])0*E\+?(-)?0*([0-9])");

    // json-gold GetCanonicalDouble: %1.15E with the mantissa's trailing zeros, "+" and exponent padding removed.
    private static string CanonicalDouble(double d) =>
        CanonicalDoubleRe.Replace(d.ToString("E15", CultureInfo.InvariantCulture), "$1E$2$3");
}

/// <summary>Issues blank node labels, remembering which old label got which.</summary>
internal sealed class Issuer(string prefix)
{
    private readonly Dictionary<string, string> _issued = new();
    private int _next;

    public List<string> Order { get; private init; } = new();

    public bool Has(string old) => _issued.ContainsKey(old);

    public string Get(string old)
    {
        if (old != "" && _issued.TryGetValue(old, out var existing)) return existing;
        var id = prefix + _next++.ToString(CultureInfo.InvariantCulture);
        if (old != "")
        {
            _issued[old] = id;
            Order.Add(old);
        }
        return id;
    }

    public Issuer Clone()
    {
        var copy = new Issuer(prefix) { _next = _next, Order = new(Order) };
        foreach (var (k, v) in _issued) copy._issued[k] = v;
        return copy;
    }
}

/// <summary>RDFC-1.0 / URDNA2015. Call it through <see cref="BlankNodeWork.Normalize"/>, which bounds the search.</summary>
internal sealed class Urdna2015
{
    private readonly Dictionary<string, List<Quad>> _quadsOf = new();
    private readonly Dictionary<string, string> _firstDegree = new();
    private readonly Issuer _canonical = new("_:c14n");

    /// <summary>The sorted canonical lines, and input blank label -&gt; canonical label (both with "_:").</summary>
    internal static (List<string> Lines, Dictionary<string, string> IdMap) Normalize(IReadOnlyList<Quad> quads) =>
        new Urdna2015().Run(quads);

    private static IEnumerable<(Term Term, string Position)> Nodes(Quad q)
    {
        yield return (q.Subject, "s");
        yield return (q.Object, "o");
        if (q.Graph is { } g) yield return (g, "g");
    }

    private (List<string>, Dictionary<string, string>) Run(IReadOnlyList<Quad> quads)
    {
        foreach (var quad in quads)
        {
            foreach (var (term, _) in Nodes(quad))
            {
                if (term.Kind != TermKind.Blank) continue;
                if (!_quadsOf.TryGetValue(term.Value, out var list)) _quadsOf[term.Value] = list = new();
                list.Add(quad);
            }
        }

        var pending = new SortedSet<string>(_quadsOf.Keys, StringComparer.Ordinal);
        var shared = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        for (var simple = true; simple;)
        {
            simple = false;
            shared.Clear();
            foreach (var id in pending)
            {
                var hash = FirstDegree(id);
                if (!shared.TryGetValue(hash, out var ids)) shared[hash] = ids = new();
                ids.Add(id);
            }
            foreach (var (hash, ids) in shared.ToList())
            {
                if (ids.Count > 1) continue;
                _canonical.Get(ids[0]);
                pending.Remove(ids[0]);
                shared.Remove(hash);
                simple = true;
            }
        }

        foreach (var ids in shared.Values)
        {
            var paths = new List<(string Hash, Issuer Issuer)>();
            foreach (var id in ids)
            {
                if (_canonical.Has(id)) continue;
                var issuer = new Issuer("_:b");
                issuer.Get(id);
                paths.Add(NDegree(id, issuer));
            }
            foreach (var (_, issuer) in paths.OrderBy(p => p.Hash, StringComparer.Ordinal))
            {
                foreach (var existing in issuer.Order) _canonical.Get(existing);
            }
        }

        var idMap = new Dictionary<string, string>();
        Term Relabel(Term t)
        {
            if (t.Kind != TermKind.Blank) return t;
            // As json-gold, a label that already looks canonical is kept.
            var label = t.Value.StartsWith("_:c14n", StringComparison.Ordinal) ? t.Value : _canonical.Get(t.Value);
            idMap[t.Value] = label;
            return t with { Value = label };
        }
        var lines = quads.Select(q => NQuads.Serialize(new Quad(Relabel(q.Subject), q.Predicate, Relabel(q.Object),
            q.Graph is { } g ? Relabel(g) : null))).ToList();
        lines.Sort(CodePointOrder.Instance);
        return (lines, idMap);
    }

    private string FirstDegree(string id)
    {
        if (_firstDegree.TryGetValue(id, out var cached)) return cached;
        Term Mask(Term t) => t.Kind != TermKind.Blank ? t : t with { Value = t.Value == id ? "_:a" : "_:z" };
        var lines = _quadsOf[id].Select(q => NQuads.Serialize(new Quad(Mask(q.Subject), q.Predicate, Mask(q.Object),
            q.Graph is { } g ? Mask(g) : null))).ToList();
        lines.Sort(CodePointOrder.Instance);
        return _firstDegree[id] = Hash(string.Concat(lines));
    }

    private static string Hash(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    private (string Hash, Issuer Issuer) NDegree(string id, Issuer issuer)
    {
        var related = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var quad in _quadsOf[id])
        {
            foreach (var (term, position) in Nodes(quad))
            {
                if (term.Kind != TermKind.Blank || term.Value == id) continue;
                var label = _canonical.Has(term.Value) ? _canonical.Get(term.Value)
                    : issuer.Has(term.Value) ? issuer.Get(term.Value)
                    : FirstDegree(term.Value);
                var hash = Hash(position + (position == "g" ? "" : "<" + quad.Predicate.Value + ">") + label);
                if (!related.TryGetValue(hash, out var list)) related[hash] = list = new();
                list.Add(term.Value);
            }
        }

        var data = new StringBuilder();
        foreach (var (hash, nodes) in related)
        {
            data.Append(hash);
            var chosenPath = "";
            Issuer? chosen = null;
            nodes.Sort(StringComparer.Ordinal);
            var permutation = nodes.ToArray();
            do
            {
                var copy = issuer.Clone();
                var path = new StringBuilder();
                var recursion = new List<string>();
                bool Worse() => chosenPath.Length != 0 && path.Length >= chosenPath.Length
                    && string.CompareOrdinal(path.ToString(), chosenPath) > 0;
                var skip = false;
                foreach (var node in permutation)
                {
                    if (_canonical.Has(node)) path.Append(_canonical.Get(node));
                    else
                    {
                        if (!copy.Has(node)) recursion.Add(node);
                        path.Append(copy.Get(node));
                    }
                    if (skip = Worse()) break;
                }
                if (skip) continue;
                foreach (var node in recursion)
                {
                    var (resultHash, resultIssuer) = NDegree(node, copy);
                    path.Append(copy.Get(node)).Append('<').Append(resultHash).Append('>');
                    copy = resultIssuer;
                    if (skip = Worse()) break;
                }
                if (skip) continue;
                if (chosenPath.Length == 0 || string.CompareOrdinal(path.ToString(), chosenPath) < 0)
                {
                    chosenPath = path.ToString();
                    chosen = copy;
                }
            } while (NextPermutation(permutation));
            data.Append(chosenPath);
            issuer = chosen!;
        }
        return (Hash(data.ToString()), issuer);
    }

    // The next distinct ordering in ordinal order; false after the last.
    private static bool NextPermutation(string[] a)
    {
        var i = a.Length - 2;
        while (i >= 0 && string.CompareOrdinal(a[i], a[i + 1]) >= 0) i--;
        if (i < 0) return false;
        var j = a.Length - 1;
        while (string.CompareOrdinal(a[j], a[i]) <= 0) j--;
        (a[i], a[j]) = (a[j], a[i]);
        Array.Reverse(a, i + 1, a.Length - i - 1);
        return true;
    }
}

/// <summary>Code point (UTF-8 byte) order, as RDFC-1.0 and Go sort; UTF-16 order differs above U+D7FF.</summary>
internal sealed class CodePointOrder : IComparer<string>
{
    internal static readonly CodePointOrder Instance = new();

    public int Compare(string? x, string? y)
    {
        static int Rank(char c) => c < 0xD800 ? c : c <= 0xDFFF ? c + 0x2000 : c - 0x800;
        var n = Math.Min(x!.Length, y!.Length);
        for (var i = 0; i < n; i++)
        {
            if (x[i] != y[i]) return Rank(x[i]) - Rank(y[i]);
        }
        return x.Length - y.Length;
    }
}
