using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using Newtonsoft.Json.Linq;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Processor;

// JSON-LD context processing and IRI expansion, ported from json-gold v0.7.0 context.go (the Go SDK's library,
// Apache-2.0) in its JSON-LD 1.1 mode. Quirks are kept on purpose: signatures are made over what it produces.
// A cast that fails here is where json-gold panics; ContextBudget.Guard turns it into an error, as Go's recover.

internal sealed class TermDefinition
{
    public string Id = "";
    public bool Reverse;
    public string[]? Container;
    public string Type = "";
    public string Nest = "";
    public JToken? Context;
    public bool HasContext;
    public bool? Prefix;
    public string Index = "";
    public bool Protected;
    public string? Direction;
    public bool HasDirection;
    public string? Language;
    public bool HasLanguage;
    public bool TermHasColon;

    public bool SameAs(TermDefinition o) =>
        Id == o.Id && Reverse == o.Reverse && Type == o.Type && HasContext == o.HasContext && Nest == o.Nest
        && Index == o.Index && Protected == o.Protected
        && (Container == null ? o.Container == null : o.Container != null && Container.SequenceEqual(o.Container))
        && Direction == o.Direction && HasDirection == o.HasDirection
        && Language == o.Language && HasLanguage == o.HasLanguage && DeepCompare(Context, o.Context);

    // Go DeepCompare with listOrderMatters = false.
    private static bool DeepCompare(JToken? a, JToken? b)
    {
        if (a is null or { Type: JTokenType.Null }) return b is null or { Type: JTokenType.Null };
        switch (a)
        {
            case JObject x when b is JObject y:
                return x.Count == y.Count && x.Properties().All(p => y.TryGetValue(p.Name, out var v) && DeepCompare(p.Value, v));
            case JArray x when b is JArray y:
                if (x.Count != y.Count) return false;
                var matched = new bool[y.Count];
                foreach (var item in x)
                {
                    var j = 0;
                    while (j < y.Count && (matched[j] || !DeepCompare(item, y[j]))) j++;
                    if (j == y.Count) return false;
                    matched[j] = true;
                }
                return true;
            default:
                return b != null && JToken.DeepEquals(a, b);
        }
    }
}

internal sealed partial class JsonLdContext
{
    private static readonly Regex IgnoredKeyword = new(@"\A@[a-zA-Z]+\z", RegexOptions.CultureInvariant);

    private readonly Func<string, JToken> _load;

    internal bool Safe { get; }

    private string _base = "";
    private string? _vocab;
    private string? _language;
    private string _direction = "";
    private Dictionary<string, TermDefinition?> _terms = new(StringComparer.Ordinal);
    private HashSet<string> _protected = new(StringComparer.Ordinal);

    internal JsonLdContext? Previous { get; private set; }

    internal string DefaultDirection => _direction;

    internal JsonLdContext(Func<string, JToken> load, bool safe)
    {
        _load = load;
        Safe = safe;
    }

    // Definitions and previous contexts are never changed once made, so both are shared.
    private JsonLdContext Copy() => new(_load, Safe)
    {
        _base = _base,
        _vocab = _vocab,
        _language = _language,
        _direction = _direction,
        _terms = new(_terms, StringComparer.Ordinal),
        _protected = new(_protected, StringComparer.Ordinal),
        Previous = Previous,
    };

    internal JsonLdContext RevertToPreviousContext() => Previous ?? this;

    internal static bool IsKeyword(string key) => key is "@base" or "@container" or "@context" or "@default"
        or "@direction" or "@embed" or "@explicit" or "@json" or "@id" or "@included" or "@index" or "@first"
        or "@graph" or "@import" or "@language" or "@list" or "@nest" or "@none" or "@omitDefault" or "@prefix"
        or "@preserve" or "@propagate" or "@protected" or "@requireAll" or "@reverse" or "@set" or "@type"
        or "@value" or "@version" or "@vocab";

    internal static string Text(JToken? token) => token is { Type: JTokenType.String }
        ? (string)token!
        : throw new InvalidCastException("expected a string");

    private static bool IsNull(JToken? token) => token is null or { Type: JTokenType.Null };

    internal static JArray Arrayify(JToken? v) => v as JArray ?? new JArray(v ?? JValue.CreateNull());

    private static InvalidOperationException Error(string code, string detail = "") =>
        new(detail.Length == 0 ? code : $"{code}: {detail}");

    internal TermDefinition? Term(string key) => _terms.GetValueOrDefault(key);

    internal bool HasContainer(string property, string value) => Term(property)?.Container?.Contains(value) == true;

    internal JsonLdContext Parse(JToken? localContext) => Parse(localContext, [], false, true, false);

    internal JsonLdContext Parse(JToken? localContext, bool propagate, bool overrideProtected) =>
        Parse(localContext, [], false, propagate, overrideProtected);

    private JsonLdContext Parse(JToken? localContext, List<string> remoteContexts, bool parsingRemote, bool propagate,
        bool overrideProtected)
    {
        var contexts = Arrayify(localContext);
        if (contexts.Count == 0) return this;
        if (contexts[0] is JObject first && first["@propagate"] is { Type: JTokenType.Boolean } p) propagate = (bool)p;

        var result = Copy();
        if (!propagate && result.Previous == null) result.Previous = this;

        foreach (var context in contexts)
        {
            JObject map;
            switch (context.Type)
            {
                case JTokenType.Null:
                    if (!overrideProtected && result._protected.Count != 0)
                        throw Error("invalid context nullification", "tried to nullify a context with protected terms");
                    var empty = new JsonLdContext(_load, Safe);
                    if (!propagate) empty.Previous = result;
                    result = empty;
                    continue;
                case JTokenType.String:
                {
                    var uri = Iri.Resolve(result._base, (string)context!);
                    if (remoteContexts.Contains(uri)) throw Error("recursive context inclusion", uri);
                    remoteContexts.Add(uri);
                    // A remote context that includes itself is not caught by json-gold, only by the load budget, which
                    // allows 1024 nested loads. Where the stack cannot hold them, refuse instead of overflowing it.
                    if (!RuntimeHelpers.TryEnsureSufficientExecutionStack()) throw new ContextOverflowException();
                    var remote = RemoteContext(uri);
                    // json-gold hands the nested parse an empty chain (a Go copy into a zero-length slice).
                    result = result.Parse(remote, [], true, true, overrideProtected);
                    continue;
                }
                case JTokenType.Object:
                    map = (JObject)context;
                    break;
                default:
                    throw Error("invalid local context");
            }

            if (!IsNull(map["@context"]))
                map = map["@context"] as JObject ?? throw Error("invalid local context");

            if (map.TryGetValue("@version", out var version) && !(version.Type == JTokenType.Float && (double)version == 1.1))
                throw Error("invalid @version value", "unsupported JSON-LD version");

            if (map.TryGetValue("@import", out var import))
            {
                if (import.Type != JTokenType.String) throw Error("invalid @import value", "@import must be a string");
                if (RemoteContext(Iri.Resolve(result._base, (string)import!)) is not JObject imported)
                    throw Error("invalid remote context", "@import must be an object");
                if (imported.ContainsKey("@import")) throw Error("invalid context entry", "must not include @import entry");
                foreach (var entry in map.Properties()) imported[entry.Name] = entry.Value.DeepClone();
                map = imported;
            }

            if (!parsingRemote && map.TryGetValue("@base", out var baseValue))
            {
                if (IsNull(baseValue)) result._base = "";
                else if (baseValue.Type == JTokenType.String)
                {
                    var iri = (string)baseValue!;
                    if (IriRules.IsAbsolute(iri)) result._base = iri;
                    else if (!IriRules.IsAbsolute(result._base)) throw Error("invalid base IRI", result._base);
                    else result._base = Iri.Resolve(result._base, iri);
                }
                else throw Error("invalid base IRI", "@base must be a string or null");
            }

            if (map.TryGetValue("@language", out var language))
            {
                result._language = IsNull(language) ? null
                    : language.Type == JTokenType.String ? ((string)language!).ToLowerInvariant()
                    : throw Error("invalid default language");
            }

            if (map.TryGetValue("@direction", out var direction))
            {
                result._direction = IsNull(direction) ? ""
                    : direction.Type == JTokenType.String && (string)direction! is "rtl" or "ltr" ? (string)direction!
                    : throw Error("invalid base direction");
            }

            var defined = new Dictionary<string, bool>(StringComparer.Ordinal);
            if (map.TryGetValue("@propagate", out var propagateValue))
            {
                if (propagateValue.Type != JTokenType.Boolean)
                    throw Error("invalid @propagate value", "@propagate value must be a boolean");
                defined["@propagate"] = true;
            }

            if (map.TryGetValue("@vocab", out var vocab))
            {
                if (IsNull(vocab)) result._vocab = null;
                else if (vocab.Type == JTokenType.String)
                    result._vocab = result.ExpandIri((string)vocab!, true, true, null, null);
                else throw Error("invalid vocab mapping", "@vocab must be a string or null");
            }

            if (map.TryGetValue("@protected", out var isProtected))
            {
                defined["@protected"] = isProtected.Type == JTokenType.Boolean
                    ? (bool)isProtected
                    : throw new InvalidCastException("@protected is not a boolean");
            }

            foreach (var key in map.Properties().Select(x => x.Name).ToList())
            {
                if (key is "@base" or "@direction" or "@import" or "@language" or "@protected" or "@version" or "@vocab") continue;
                result.CreateTerm(map, key, defined, overrideProtected);
            }
        }
        return result;
    }

    private JToken RemoteContext(string uri) =>
        _load(uri) is JObject doc && doc.TryGetValue("@context", out var context)
            ? context
            : throw Error("invalid remote context", uri);

    private void CreateTerm(JObject context, string term, Dictionary<string, bool> defined, bool overrideProtected)
    {
        if (defined.TryGetValue(term, out var done))
        {
            if (done) return;
            throw Error("cyclic IRI mapping", term);
        }
        defined[term] = false;

        var value = context[term];
        var map = value as JObject;
        if (IsNull(value) || map != null && map.TryGetValue("@id", out var nullId) && IsNull(nullId))
        {
            _terms[term] = null;
            defined[term] = true;
            return;
        }

        var simple = false;
        if (value!.Type == JTokenType.String)
        {
            map = new JObject { ["@id"] = value.DeepClone() };
            simple = true;
        }
        if (map == null) throw Error("invalid term definition", term);

        if (IsKeyword(term))
        {
            var isSet = value is JObject keyword
                && keyword.Properties().All(x => x.Name is "@container" or "@protected")
                && (IsNull(keyword["@container"]) || keyword["@container"] is { Type: JTokenType.String } c && (string)c! == "@set");
            if (term != "@type" || !isSet) throw Error("keyword redefinition", term);
        }
        else if (IgnoredKeyword.IsMatch(term))
        {
            return;
        }

        var previous = _terms.GetValueOrDefault(term);
        _terms.Remove(term);
        var definition = new TermDefinition();

        foreach (var entry in map.Properties())
        {
            if (entry.Name is not ("@container" or "@id" or "@language" or "@reverse" or "@type" or "@context"
                    or "@direction" or "@index" or "@nest" or "@prefix" or "@protected"))
                throw Error("invalid term definition", $"a term definition must not contain {entry.Name}");
        }

        var colon = term.IndexOf(':');
        definition.TermHasColon = colon > 0;

        if (map.TryGetValue("@reverse", out var reverse))
        {
            if (map.ContainsKey("@id") || map.ContainsKey("@nest"))
                throw Error("invalid reverse property", "an @reverse term definition must not contain @id or @nest");
            if (reverse.Type != JTokenType.String) throw Error("invalid IRI mapping", "expected string for @reverse value");
            var id = ExpandIri((string)reverse!, false, true, context, defined);
            if (!IriRules.IsAbsolute(id)) throw Error("invalid IRI mapping", "@reverse must be an absolute IRI");
            if (IgnoredKeyword.IsMatch((string)reverse!)) return;
            definition.Id = id;
            definition.Reverse = true;
        }
        else if (map.TryGetValue("@id", out var idValue))
        {
            if (idValue.Type != JTokenType.String) throw Error("invalid IRI mapping", "expected value of @id to be a string");
            var idText = (string)idValue!;
            if (term != idText)
            {
                if (!IsKeyword(idText) && IgnoredKeyword.IsMatch(idText)) return;
                var res = ExpandIri(idText, false, true, context, defined);
                if (!IsKeyword(res) && !IriRules.IsAbsolute(res))
                    throw Error("invalid IRI mapping", "resulting IRI mapping should be a keyword, absolute IRI or blank node");
                if (res == "@context") throw Error("invalid keyword alias", "cannot alias @context");
                definition.Id = res;
                // A term that looks like an IRI must expand to its own mapping: (?::[^:])|/
                if (Regex.IsMatch(term, ":[^:]|/"))
                {
                    defined[term] = true;
                    var termIri = ExpandIri(term, false, true, context, defined);
                    if (termIri != res) throw Error("invalid IRI mapping", $"term {term} expands to {res}, not {termIri}");
                    defined.Remove(term);
                }
                definition.Prefix = !definition.TermHasColon && res.Length > 0 && ":/?#[]@".Contains(res[^1]) && simple;
            }
        }

        if (definition.Id == "")
        {
            if (definition.TermHasColon)
            {
                var prefix = term[..colon];
                if (context.ContainsKey(prefix)) CreateTerm(context, prefix, defined, overrideProtected);
                definition.Id = _terms.TryGetValue(prefix, out var parent) ? parent!.Id + term[(colon + 1)..] : term;
            }
            else if (_vocab != null) definition.Id = _vocab + term;
            else if (term != "@type") throw Error("invalid IRI mapping", "relative term definition without vocab mapping");
        }

        var hasProtected = map.TryGetValue("@protected", out var own);
        if (hasProtected && own!.Type != JTokenType.Boolean) throw new InvalidCastException("@protected is not a boolean");
        if (hasProtected && (bool)own! || defined.GetValueOrDefault("@protected") && !(hasProtected && !(bool)own!))
        {
            _protected.Add(term);
            definition.Protected = true;
        }
        defined[term] = true;

        if (map.TryGetValue("@type", out var typeValue))
        {
            if (typeValue.Type != JTokenType.String) throw Error("invalid type mapping");
            var type = (string)typeValue!;
            if (type is not ("@id" or "@vocab" or "@json" or "@none"))
            {
                type = ExpandIri(type, false, true, context, defined);
                if (!IriRules.IsAbsolute(type) || type.StartsWith("_:", StringComparison.Ordinal))
                    throw Error("invalid type mapping", "an @context @type value must be an absolute IRI");
            }
            definition.Type = type;
        }

        if (map.TryGetValue("@container", out var containerValue))
        {
            var container = containerValue is JArray list ? list.Select(Text).ToArray() : [Text(containerValue)];
            if (container.Contains("@list") && container.Length != 1)
                throw Error("invalid container mapping", "@list must have no other values");
            if (container.Contains("@graph"))
            {
                if (container.Any(x => x is not ("@graph" or "@id" or "@index" or "@set")))
                    throw Error("invalid container mapping", "@graph allows only @id, @index and @set");
            }
            else if (container.Length > (container.Contains("@set") ? 2 : 1))
            {
                throw Error("invalid container mapping", "@set can only be combined with one more type");
            }
            if (container.Contains("@type"))
            {
                if (definition.Type == "") definition.Type = "@id";
                if (definition.Type is not ("@id" or "@vocab"))
                    throw Error("invalid type mapping", "container: @type requires @type to be @id or @vocab");
            }
            if (container.Any(x => x is not ("@list" or "@set" or "@index" or "@language" or "@graph" or "@id" or "@type")))
                throw Error("invalid container mapping");
            if (definition.Reverse && container.Any(x => x is not ("@index" or "@set")))
                throw Error("invalid reverse property", "@container for @reverse must be @index or @set");
            definition.Container = container;
            if (term == "@type") definition.Id = "@type";
        }

        if (map.TryGetValue("@index", out var index))
        {
            if (!map.ContainsKey("@container") || definition.Container == null)
                throw Error("invalid term definition", $"@index without @index in @container on term {term}");
            if (index.Type != JTokenType.String || ((string)index!).StartsWith('@'))
                throw Error("invalid term definition", $"@index must expand to an IRI on term {term}");
            definition.Index = (string)index!;
        }

        if (map.TryGetValue("@context", out var scoped))
        {
            definition.Context = scoped;
            definition.HasContext = true;
        }

        if (map.TryGetValue("@language", out var language) && !map.ContainsKey("@type"))
        {
            definition.Language = IsNull(language) ? null
                : language.Type == JTokenType.String ? ((string)language!).ToLowerInvariant()
                : throw Error("invalid language mapping", "@language must be a string or null");
            definition.HasLanguage = true;
        }

        if (map.TryGetValue("@prefix", out var prefixValue))
        {
            if (term.Contains(':') || term.Contains('/'))
                throw Error("invalid term definition", "@prefix used on compact or relative IRI term");
            if (prefixValue.Type != JTokenType.Boolean) throw Error("invalid @prefix value");
            if (IsKeyword(definition.Id)) throw Error("invalid term definition", "keywords may not be used as prefixes");
            definition.Prefix = (bool)prefixValue;
        }

        if (map.TryGetValue("@direction", out var direction))
        {
            definition.Direction = IsNull(direction) ? null
                : direction.Type == JTokenType.String ? ((string)direction!).ToLowerInvariant()
                : throw Error("invalid base direction");
            definition.HasDirection = true;
        }

        if (map.TryGetValue("@nest", out var nest))
        {
            if (nest.Type != JTokenType.String || (string)nest! is var n && n != "@nest" && n[0] == '@')
                throw Error("invalid @nest value");
            definition.Nest = (string)nest!;
        }

        if (definition.Id is "@context" or "@preserve")
            throw Error("invalid keyword alias", "@context and @preserve cannot be aliased");

        if (previous is { Protected: true } && !overrideProtected)
        {
            _protected.Add(term);
            definition.Protected = true;
            if (!previous.SameAs(definition))
                throw Error("protected term redefinition", "tried to redefine a protected term");
        }

        _terms[term] = definition;
    }

    internal string ExpandIri(string value, bool relative, bool vocab) => ExpandIri(value, relative, vocab, null, null);

    private string ExpandIri(string value, bool relative, bool vocab, JObject? context, Dictionary<string, bool>? defined)
    {
        if (IsKeyword(value)) return value;
        if (IgnoredKeyword.IsMatch(value)) return "";

        if (context != null && context.ContainsKey(value) && !defined!.GetValueOrDefault(value))
            CreateTerm(context, value, defined!, false);

        if (vocab && _terms.TryGetValue(value, out var definition)) return definition?.Id ?? "";

        var colon = value.IndexOf(':');
        if (colon > 0)
        {
            var prefix = value[..colon];
            var suffix = value[(colon + 1)..];
            if (prefix == "_" || suffix.StartsWith("//", StringComparison.Ordinal)) return value;
            if (context != null && context.ContainsKey(prefix) && !defined!.GetValueOrDefault(prefix))
                CreateTerm(context, prefix, defined!, false);
            // A prefix term nulled by the context makes json-gold dereference nil.
            if (_terms.TryGetValue(prefix, out var parent) && parent!.Id != "" && parent.Prefix == true)
                return parent.Id + suffix;
            if (IriRules.IsAbsolute(value)) return value;
        }

        if (vocab && _vocab != null) return _vocab + value;
        if (relative) return Iri.Resolve(_base, value);
        if (context != null && !IriRules.IsAbsolute(value)) throw Error("invalid IRI mapping", "not an absolute IRI: " + value);
        return value;
    }

    internal JObject ExpandValue(string activeProperty, JToken value)
    {
        var definition = Term(activeProperty);
        if (definition?.Type is "@id" or "@vocab")
        {
            return value.Type == JTokenType.String
                ? new JObject { ["@id"] = ExpandIri((string)value!, true, definition.Type == "@vocab") }
                : new JObject { ["@value"] = value.DeepClone() };
        }
        var result = new JObject { ["@value"] = value.DeepClone() };
        if (definition != null && definition.Type is not ("" or "@none"))
        {
            result["@type"] = definition.Type;
        }
        else if (value.Type == JTokenType.String)
        {
            var language = definition is { HasLanguage: true } ? definition.Language : _language;
            if (language != null) result["@language"] = language;
            var direction = definition is { HasDirection: true } ? definition.Direction : _direction == "" ? null : _direction;
            if (direction != null) result["@direction"] = direction;
        }
        return result;
    }
}

/// <summary>Relative IRI resolution, used only under a @base (without one a reference stays as written).</summary>
internal static class Iri
{
    private static readonly Regex Safe = new(@"\A[A-Za-z0-9\-._~:/?#@!$&'()*+,;=%\[\]]*\z", RegexOptions.CultureInvariant);
    private static readonly Regex Hierarchical = new(
        @"\A([A-Za-z][A-Za-z0-9+.\-]*:)(//[^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?\z", RegexOptions.CultureInvariant);

    internal static string Resolve(string baseIri, string reference)
    {
        if (baseIri == "") return reference;
        if (reference.Trim().Length == 0) return baseIri;
        var b = Hierarchical.Match(baseIri);
        // ponytail: only scheme://authority bases in URL-safe ASCII. Go's net/url rewrites other shapes in its own
        // way (urn:é + rel = urn:///rel); refusing them is the safe side, port net/url if one is ever needed.
        if (!b.Success || !Safe.IsMatch(baseIri) || !Safe.IsMatch(reference))
            throw new InvalidOperationException($"invalid base IRI: cannot resolve \"{reference}\" against \"{baseIri}\"");
        // Go's url.Parse fails on these and json-gold then dereferences nil ("2020-01-01T00:00:00Z" under a @base).
        var segment = reference.Split('/', '?', '#')[0];
        if (segment.Contains(':') && !Regex.IsMatch(segment, @"\A[A-Za-z][A-Za-z0-9+.\-]*:")
            || Regex.IsMatch(reference, "%(?![0-9A-Fa-f]{2})"))
            throw new InvalidCastException($"malformed JSON-LD input: invalid IRI reference \"{reference}\"");
        var scheme = b.Groups[1].Value.ToLowerInvariant();
        var authority = b.Groups[2].Value;
        var path = b.Groups[3].Value;
        if (reference[0] == '?') return scheme + authority + path + reference;
        if (reference[0] == '#') return scheme + authority + path + b.Groups[4].Value + reference;

        var absolute = Hierarchical.Match(reference);
        if (!absolute.Success && Regex.IsMatch(reference, @"\A[A-Za-z][A-Za-z0-9+.\-]*:"))
            return reference;
        if (absolute.Success || reference.StartsWith("//", StringComparison.Ordinal))
        {
            var full = absolute.Success ? absolute : Hierarchical.Match(scheme + reference);
            return full.Groups[1].Value.ToLowerInvariant() + full.Groups[2].Value + RemoveDotSegments(full.Groups[3].Value)
                + full.Groups[4].Value + full.Groups[5].Value;
        }
        var cut = reference.IndexOfAny(['?', '#']);
        var relative = cut < 0 ? reference : reference[..cut];
        var merged = relative.StartsWith('/') ? relative : path[..(path.LastIndexOf('/') + 1)] + relative;
        if (!merged.StartsWith('/')) merged = "/" + merged;
        return scheme + authority + RemoveDotSegments(merged) + (cut < 0 ? "" : reference[cut..]);
    }

    private static string RemoveDotSegments(string path)
    {
        if (path.EndsWith("/.", StringComparison.Ordinal) || path.EndsWith("/..", StringComparison.Ordinal)) path += "/";
        var input = path.Split('/');
        var output = new List<string>();
        for (var i = 0; i < input.Length; i++)
        {
            if (input[i] == "." || input[i] == "" && input.Length - i > 1) continue;
            if (input[i] == "..")
            {
                if (output.Count > 0) output.RemoveAt(output.Count - 1);
                continue;
            }
            output.Add(input[i]);
        }
        return (path.StartsWith('/') ? "/" : "") + string.Join('/', output);
    }
}
