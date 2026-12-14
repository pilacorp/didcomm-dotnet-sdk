using System.Text;
using Newtonsoft.Json.Linq;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Processor;

// JSON-LD compaction, ported from json-gold v0.7.0 api_compact.go and the compaction half of context.go
// (the Go SDK's library, Apache-2.0). ecdsa-sd-2023 selects JSON pointers in a compacted document, so whether
// a value is an array, a term or a CURIE has to come out as in Go.
internal sealed partial class JsonLdContext
{
    // iri -> container -> "@language" | "@type" | "@any" -> value -> term
    private Dictionary<string, Dictionary<string, Dictionary<string, Dictionary<string, string>>>>? _inverse;
    // The first term of each IRI, the only one json-gold's CURIE map keeps.
    private Dictionary<string, string>? _curieTerms;

    private Dictionary<string, Dictionary<string, Dictionary<string, Dictionary<string, string>>>> Inverse()
    {
        if (_inverse != null) return _inverse;
        var inverse = new Dictionary<string, Dictionary<string, Dictionary<string, Dictionary<string, string>>>>(StringComparer.Ordinal);
        var curies = new Dictionary<string, string>(StringComparer.Ordinal);
        var defaultLanguage = _language ?? "@none";

        foreach (var term in _terms.Keys.OrderBy(t => Encoding.UTF8.GetByteCount(t)).ThenBy(t => t, CodePointOrder.Instance))
        {
            if (_terms[term] is not { } definition) continue;
            var containerJoin = definition.Container == null ? "@none"
                : string.Concat(definition.Container.Order(StringComparer.Ordinal));
            var iri = definition.Id;
            if (!inverse.TryGetValue(iri, out var containers))
            {
                inverse[iri] = containers = new(StringComparer.Ordinal);
                if (!IsKeyword(iri) && !definition.TermHasColon)
                {
                    if (iri.Length == 0) throw new InvalidCastException("malformed JSON-LD input: term without an IRI");
                    curies[iri] = term;
                }
            }
            if (!containers.TryGetValue(containerJoin, out var map))
            {
                containers[containerJoin] = map = new(StringComparer.Ordinal)
                {
                    ["@language"] = new(StringComparer.Ordinal),
                    ["@type"] = new(StringComparer.Ordinal),
                    ["@any"] = new(StringComparer.Ordinal) { ["@none"] = term },
                };
            }
            var languages = map["@language"];
            var types = map["@type"];
            var language = definition.Language;
            var direction = definition.Direction;

            if (definition.Reverse) types.TryAdd("@reverse", term);
            else if (definition.Type == "@none")
            {
                types.TryAdd("@any", term);
                languages.TryAdd("@any", term);
                map["@any"].TryAdd("@any", term);
            }
            else if (definition.Type != "")
            {
                if (!types.ContainsKey("@type")) types[definition.Type] = term;
            }
            else if (definition.HasLanguage && definition.HasDirection)
            {
                languages.TryAdd(language != null && direction != null ? $"{language}_{direction}"
                    : language ?? (direction != null ? "_" + direction : "@null"), term);
            }
            else if (definition.HasLanguage) languages.TryAdd(language ?? "@null", term);
            else if (definition.HasDirection) languages.TryAdd(direction != null ? "_" + direction : "@none", term);
            else if (_direction != "")
            {
                languages.TryAdd("_" + _direction, term);
                languages.TryAdd("@none", term);
                types.TryAdd("@none", term);
            }
            else
            {
                languages.TryAdd(defaultLanguage, term);
                languages.TryAdd("@none", term);
                types.TryAdd("@none", term);
            }
        }
        _curieTerms = curies;
        return _inverse = inverse;
    }

    private static bool IsValueObject(JToken? v) => v is JObject o && o.ContainsKey("@value");

    private static bool IsGraph(JToken? v) => v is JObject o && o.ContainsKey("@graph")
        && o.Properties().All(p => p.Name is "@id" or "@index" or "@graph");

    private static string? StringOf(JToken? token) => token is { Type: JTokenType.String } ? (string)token! : null;

    internal string CompactIri(string iri, JToken? value = null, bool relativeToVocab = false, bool reverse = false)
    {
        if (iri == "") return "";
        var inverse = Inverse();

        if (IsKeyword(iri))
        {
            if (inverse.TryGetValue(iri, out var aliases) && aliases.TryGetValue("@none", out var none)
                && none["@type"].TryGetValue("@none", out var alias))
                return alias;
            relativeToVocab = true;
        }

        if (relativeToVocab)
        {
            if (inverse.ContainsKey(iri) && SelectTerm(iri, value, reverse) is { Length: > 0 } term) return term;
            if (_vocab != null && iri.StartsWith(_vocab, StringComparison.Ordinal) && iri != _vocab)
            {
                var suffix = iri[_vocab.Length..];
                if (!_terms.ContainsKey(suffix)) return suffix;
            }
        }

        var compact = "";
        foreach (var (prefixIri, term) in _curieTerms!)
        {
            if (prefixIri.Length >= iri.Length || !iri.StartsWith(prefixIri, StringComparison.Ordinal)) continue;
            if (_terms.GetValueOrDefault(term) is not { Prefix: true }) continue;
            var curie = term + ":" + iri[prefixIri.Length..];
            var usable = !_terms.TryGetValue(curie, out var mapping) || value == null && mapping!.Id == iri;
            // json-gold prefers the longest matching IRI's term only through shortest-then-least CURIE.
            if (usable && (compact == "" || ShortestLeast(curie, compact))) compact = curie;
        }
        if (compact != "") return compact;

        foreach (var (term, definition) in _terms)
        {
            if (definition is { Prefix: true } && iri.StartsWith(term + ":", StringComparison.Ordinal))
                throw new InvalidOperationException($"IRI confused with prefix: absolute IRI {iri} confused with prefix {term}");
        }
        // Relative to @base unless the caller compacts a vocabulary IRI (a keyword's relativeToVocab included).
        return relativeToVocab ? iri : Iri.RemoveBase(_base, iri);
    }

    private static bool ShortestLeast(string a, string b)
    {
        int x = Encoding.UTF8.GetByteCount(a), y = Encoding.UTF8.GetByteCount(b);
        return x != y ? x < y : CodePointOrder.Instance.Compare(a, b) < 0;
    }

    private string SelectTerm(string iri, JToken? value, bool reverse)
    {
        var defaultLanguage = _language != null && _direction != "" ? $"{_language}_{_direction}" : _language ?? "@none";
        var containers = new List<string>();
        var map = value as JObject;
        if (map != null)
        {
            if (map.ContainsKey("@index") && !map.ContainsKey("@graph")) containers.AddRange(["@index", "@index@set"]);
            if (map.TryGetValue("@preserve", out var preserved))
            {
                value = ((JArray)preserved)[0];
                map = value as JObject;
            }
        }

        if (IsGraph(value))
        {
            var hasIndex = map!.ContainsKey("@index");
            var hasId = map.ContainsKey("@id");
            if (hasIndex) containers.AddRange(["@graph@index", "@graph@index@set", "@index", "@index@set"]);
            if (hasId) containers.AddRange(["@graph@id", "@graph@id@set"]);
            containers.AddRange(["@graph", "@graph@set", "@set"]);
            if (!hasIndex) containers.AddRange(["@graph@index", "@graph@index@set", "@index", "@index@set"]);
            if (!hasId) containers.AddRange(["@graph@id", "@graph@id@set"]);
        }
        else if (map != null && !IsValueObject(map))
        {
            containers.AddRange(["@id", "@id@set", "@type", "@set@type"]);
        }

        var typeLanguage = "@language";
        string? typeLanguageValue = "@null";

        if (reverse)
        {
            typeLanguage = "@type";
            typeLanguageValue = "@reverse";
            containers.Add("@set");
        }
        else if (map != null && map.TryGetValue("@list", out var listToken))
        {
            if (!map.ContainsKey("@index")) containers.Add("@list");
            var list = (JArray)listToken;
            string commonType = "", commonLanguage = "";
            if (list.Count == 0)
            {
                commonLanguage = defaultLanguage;
                commonType = "@id";
            }
            foreach (var item in list)
            {
                var itemLanguage = "@none";
                var itemType = "@none";
                if (item is JObject v && v.ContainsKey("@value"))
                {
                    var language = StringOf(v["@language"]);
                    if (v["@direction"] is { } direction) itemLanguage = $"{language}_{direction}";
                    else if (language != null) itemLanguage = language;
                    else if (v["@type"] is { } type) itemType = Text(type);
                    else itemLanguage = "@null";
                }
                else itemType = "@id";

                if (commonLanguage == "") commonLanguage = itemLanguage;
                else if (commonLanguage != itemLanguage && IsValueObject(item)) commonLanguage = "@none";
                if (commonType == "") commonType = itemType;
                else if (commonType != itemType) commonType = "@none";
                if (commonLanguage == "@none" && commonType == "@none") break;
            }
            if (commonLanguage == "") commonLanguage = "@none";
            if (commonType == "") commonType = "@none";
            if (commonType != "@none")
            {
                typeLanguage = "@type";
                typeLanguageValue = commonType;
            }
            else typeLanguageValue = commonLanguage;
        }
        else
        {
            if (IsValueObject(value))
            {
                var hasIndex = map!.ContainsKey("@index");
                var language = StringOf(map["@language"]);
                var direction = map["@direction"]?.ToString();
                if (language != null && !hasIndex)
                {
                    containers.AddRange(["@language", "@language@set"]);
                    typeLanguageValue = direction != null ? $"{language}_{direction}" : language;
                }
                else if (direction != null && !hasIndex) typeLanguageValue = "_" + direction;
                else if (map["@type"] is { } type)
                {
                    typeLanguage = "@type";
                    typeLanguageValue = Text(type);
                }
            }
            else
            {
                typeLanguage = "@type";
                typeLanguageValue = "@id";
            }
            containers.Add("@set");
        }
        containers.Add("@none");
        if (map != null && !map.ContainsKey("@index")) containers.AddRange(["@index", "@index@set"]);
        if (IsValueObject(value) && map!.Count == 1) containers.AddRange(["@language", "@language@set"]);
        if (string.IsNullOrEmpty(typeLanguageValue)) typeLanguageValue = "@null";

        var preferred = new List<string>();
        if (typeLanguageValue is "@reverse" or "@id" && map != null && map.TryGetValue("@id", out var id))
        {
            if (typeLanguageValue == "@reverse") preferred.Add("@reverse");
            var result = CompactIri(Text(id), null, true);
            if (_terms.TryGetValue(result, out var definition) && definition!.Id != "" && Text(id) == definition.Id)
                preferred.AddRange(["@vocab", "@id", "@none"]);
            else preferred.AddRange(["@id", "@vocab", "@none"]);
        }
        else preferred.AddRange([typeLanguageValue, "@none"]);
        preferred.Add("@any");
        foreach (var value2 in preferred.ToList())
        {
            var underscore = value2.LastIndexOf('_');
            if (underscore != -1) preferred.Add(value2[underscore..]);
        }

        var byContainer = Inverse()[iri];
        foreach (var container in containers)
        {
            if (!byContainer.TryGetValue(container, out var typeLanguages)) continue;
            foreach (var item in preferred)
            {
                if (typeLanguages[typeLanguage].TryGetValue(item, out var term)) return term;
            }
        }
        return "";
    }

    private JToken CompactValue(string activeProperty, JObject value)
    {
        JToken result = value;
        var definition = Term(activeProperty);
        var language = definition is { HasLanguage: true } ? definition.Language ?? "" : _language ?? "";
        var direction = definition is { HasDirection: true } ? definition.Direction ?? "" : _direction;
        var isIndexContainer = HasContainer(activeProperty, "@index");
        var hasIndex = value.ContainsKey("@index");
        var type = value["@type"];
        var propType = definition?.Type ?? "";
        var languageValue = value["@language"] is { Type: not JTokenType.Null } l ? Text(l) : "";
        var directionValue = value["@direction"] is { Type: not JTokenType.Null } d ? Text(d) : "";
        var typeIsProperty = StringOf(type) == propType;

        if (value.TryGetValue("@id", out var id) && value.Properties().All(p => p.Name is "@id" or "@index"))
        {
            if (propType == "@id") result = CompactIri(Text(id));
            else if (propType == "@vocab") result = CompactIri(Text(id), null, true);
            else result = new JObject { [CompactIri("@id", null, true)] = CompactIri(Text(id)) };
        }
        else if (type != null && typeIsProperty)
        {
            result = value["@value"] ?? JValue.CreateNull();
        }
        else if (propType == "@none" || type != null && !typeIsProperty)
        {
            result = value;
        }
        else if (value["@value"]?.Type != JTokenType.String && (hasIndex && isIndexContainer || !hasIndex))
        {
            result = value["@value"] ?? JValue.CreateNull();
        }
        else if (languageValue == language && directionValue == direction)
        {
            if (hasIndex && isIndexContainer || !hasIndex) return value["@value"] ?? JValue.CreateNull();
        }

        if (result is JObject typed && typed["@type"] != null && StringOf(type) != "@json")
        {
            var copy = (JObject)typed.DeepClone();
            copy["@type"] = copy["@type"] is JArray types
                ? new JArray(types.Select(t => CompactIri(Text(t), null, true)))
                : CompactIri(Text(copy["@type"]), null, true);
            result = copy;
        }

        if (result is JObject map)
        {
            var aliased = new JObject();
            foreach (var p in map.Properties())
            {
                if (p.Name == "@index" && !(hasIndex && !isIndexContainer)) continue;
                aliased[CompactIri(p.Name, null, true)] = p.Value.DeepClone();
            }
            result = aliased;
        }
        return result;
    }

    // Go AddValue.
    private static void AddValue(JObject subject, string property, JToken value, bool propertyIsArray,
        bool valueAsArray = false, bool allowDuplicate = true)
    {
        var found = subject.TryGetValue(property, out var current);
        if (valueAsArray)
        {
            subject[property] = value;
        }
        else if (value is JArray values)
        {
            if (values.Count == 0 && propertyIsArray && !found) subject[property] = new JArray();
            foreach (var v in values) AddValue(subject, property, v, propertyIsArray, false, allowDuplicate);
        }
        else if (found)
        {
            var has = !allowDuplicate && Arrayify(current).Any(v => JToken.DeepEquals(v, value));
            if (current is not JArray array && (!has || propertyIsArray))
            {
                array = new JArray(current!);
                subject[property] = array;
            }
            if (!has) ((JArray)subject[property]!).Add(value);
        }
        else
        {
            subject[property] = propertyIsArray ? new JArray(value) : value;
        }
    }

    /// <summary>Go JsonLdProcessor.Compact on an expanded document, "@context" included.</summary>
    internal JObject CompactDocument(JArray expanded, JToken? context)
    {
        context = context?.DeepClone();
        if (context is JObject wrapper && wrapper.TryGetValue("@context", out var inner)) context = inner;
        var active = Parse(context ?? JValue.CreateNull());

        var compacted = active.Compact("", expanded);
        if (compacted is JArray list)
        {
            compacted = list.Count == 0 ? new JObject() : new JObject { [active.CompactIri("@graph")] = list };
        }
        var result = (JObject)compacted!;
        if (result.Count > 0)
        {
            if (context is JArray { Count: 1 } single) result["@context"] = single[0];
            else if (context is not JObject { Count: 0 }) result["@context"] = context ?? JValue.CreateNull();
        }
        return result;
    }

    private JToken? Compact(string activeProperty, JToken? element)
    {
        if (element is JArray items)
        {
            var list = new JArray();
            foreach (var item in items)
            {
                if (Compact(activeProperty, item) is { Type: not JTokenType.Null } compacted) list.Add(compacted);
            }
            return list.Count == 1 && Term(activeProperty)?.Container is not { Length: > 0 } ? list[0] : list;
        }

        var activeCtx = this;
        if (Term(activeProperty) is { HasContext: true } scoped) activeCtx = Parse(scoped.Context, true, true);
        if (element is not JObject elem) return element?.DeepClone();

        var isValueOrReference = elem.ContainsKey("@value") || elem.Count == 1 && elem.ContainsKey("@id");
        if (isValueOrReference)
        {
            var value = activeCtx.CompactValue(activeProperty, elem);
            if (value is not JObject || activeCtx.Term(activeProperty)?.Type == "@json") return value.DeepClone();
        }
        if (elem.TryGetValue("@list", out var wholeList) && activeCtx.HasContainer(activeProperty, "@list"))
            return activeCtx.Compact(activeProperty, wholeList);

        var insideReverse = activeProperty == "@reverse";
        var result = new JObject();
        var inputCtx = activeCtx;
        if (!isValueOrReference) activeCtx = activeCtx.RevertToPreviousContext();
        if (inputCtx.Term(activeProperty) is { Context: { Type: not JTokenType.Null } propertyScoped })
            activeCtx = activeCtx.Parse(propertyScoped, true, true);

        if (elem.TryGetValue("@type", out var elementTypes))
        {
            var typeCtx = activeCtx;
            var types = Arrayify(elementTypes).Where(t => t.Type == JTokenType.String)
                .Select(t => typeCtx.CompactIri((string)t!, null, true)).ToList();
            types.Sort(CodePointOrder.Instance);
            foreach (var type in types)
            {
                if (inputCtx.Term(type) is { HasContext: true } td) activeCtx = activeCtx.Parse(td.Context, false, false);
            }
        }

        foreach (var property in elem.Properties().Select(p => p.Name).Order(CodePointOrder.Instance).ToList())
        {
            var expandedValue = elem[property]!;
            if (property == "@id")
            {
                var alias = activeCtx.CompactIri(property, null, true);
                var ids = Arrayify(expandedValue).Select(v => activeCtx.CompactIri(Text(v))).ToList();
                result[alias] = ids.Count == 1 ? ids[0] : new JArray(ids);
                continue;
            }
            if (property == "@type")
            {
                var alias = activeCtx.CompactIri(property, null, true);
                var types = new JArray(Arrayify(expandedValue).Select(v => inputCtx.CompactIri(Text(v), null, true)));
                var isSet = activeCtx.Term(alias)?.Container is [var first, ..] && first == "@set";
                JToken value = types.Count == 1 && !isSet ? types[0] : types;
                AddValue(result, alias, value, value is JArray a && (a.Count == 0 || isSet));
                continue;
            }
            if (property == "@reverse")
            {
                var reversed = (JObject)activeCtx.Compact("@reverse", expandedValue)!;
                foreach (var name in reversed.Properties().Select(p => p.Name).ToList())
                {
                    if (activeCtx.Term(name) is not { Reverse: true }) continue;
                    AddValue(result, name, reversed[name]!.DeepClone(), activeCtx.HasContainer(name, "@set"));
                    reversed.Remove(name);
                }
                if (reversed.Count > 0) AddValue(result, activeCtx.CompactIri("@reverse"), reversed, false);
                continue;
            }
            if (property == "@index" && activeCtx.HasContainer(activeProperty, "@index")) continue;
            if (property != "@graph" && property != "@list" && IsKeyword(property))
            {
                AddValue(result, activeCtx.CompactIri(property), expandedValue.DeepClone(), false);
                continue;
            }

            var values = expandedValue as JArray;
            if (values is { Count: 0 })
            {
                var name = activeCtx.CompactIri(property, values, true, insideReverse);
                AddValue(activeCtx.NestOf(result, name), name, new JArray(), true);
            }

            foreach (var expandedItem in values ?? [])
            {
                var name = activeCtx.CompactIri(property, expandedItem, true, insideReverse);
                var isListContainer = activeCtx.HasContainer(name, "@list");
                var isGraphContainer = activeCtx.HasContainer(name, "@graph");
                var isSetContainer = activeCtx.HasContainer(name, "@set");
                var isLanguageContainer = activeCtx.HasContainer(name, "@language");
                var isIndexContainer = activeCtx.HasContainer(name, "@index");
                var isIdContainer = activeCtx.HasContainer(name, "@id");
                var isTypeContainer = activeCtx.HasContainer(name, "@type");
                var nest = activeCtx.NestOf(result, name);

                var itemMap = expandedItem as JObject;
                var isGraph = IsGraph(itemMap);
                var isList = itemMap != null && itemMap.ContainsKey("@list");
                var compacted = activeCtx.Compact(name,
                    isList ? itemMap!["@list"] : isGraph ? itemMap!["@graph"] : expandedItem) ?? JValue.CreateNull();

                if (isList)
                {
                    compacted = Arrayify(compacted);
                    if (!isListContainer)
                    {
                        var listWrapper = new JObject { [activeCtx.CompactIri("@list")] = compacted };
                        if (itemMap!["@index"] is { } listIndex) listWrapper[activeCtx.CompactIri("@index")] = listIndex.DeepClone();
                        compacted = listWrapper;
                    }
                    else
                    {
                        AddValue(nest, name, compacted, true, true);
                        continue;
                    }
                }

                if (isGraph)
                {
                    var isSimple = !itemMap!.ContainsKey("@id");
                    if (isGraphContainer && (isIdContainer || isIndexContainer && isSimple))
                    {
                        var mapObject = Member(nest, name);
                        var key = itemMap[isIdContainer ? "@id" : "@index"] is { } k ? Text(k) : activeCtx.CompactIri("@none");
                        AddValue(mapObject, key, compacted, isSetContainer);
                    }
                    else if (isGraphContainer && isSimple)
                    {
                        if (compacted is JArray { Count: > 1 })
                            compacted = new JObject { [activeCtx.CompactIri("@included", null, true)] = compacted };
                        AddValue(nest, name, compacted, isSetContainer);
                    }
                    else
                    {
                        if (compacted is JArray { Count: 1 } one) compacted = one[0].DeepClone();
                        var wrapper = new JObject { [activeCtx.CompactIri("@graph")] = compacted };
                        if (itemMap["@id"] is { } graphId) wrapper[activeCtx.CompactIri("@id")] = graphId.DeepClone();
                        if (itemMap["@index"] is { } graphIndex) wrapper[activeCtx.CompactIri("@index")] = graphIndex.DeepClone();
                        AddValue(nest, name, wrapper, isSetContainer);
                    }
                }
                else if (isLanguageContainer || isIndexContainer || isIdContainer || isTypeContainer)
                {
                    var mapObject = Member(nest, name);
                    var mapKey = "";
                    if (isLanguageContainer)
                    {
                        if (compacted is JObject c && c.TryGetValue("@value", out var inner)) compacted = inner.DeepClone();
                        if (itemMap?["@language"] is { } language) mapKey = Text(language);
                    }
                    else if (isIndexContainer)
                    {
                        var indexKey = activeCtx.Term(name) is { Index.Length: > 0 } indexed ? indexed.Index : "@index";
                        var containerKey = activeCtx.CompactIri(indexKey, null, true);
                        var c = compacted as JObject;
                        if (indexKey == "@index")
                        {
                            mapKey = StringOf(itemMap?["@index"]) ?? "";
                            c?.Remove(containerKey);
                        }
                        else if (c?[indexKey] is { } props && Arrayify(props.DeepClone()) is { Count: > 0 } all
                            && all[0].Type == JTokenType.String)
                        {
                            mapKey = (string)all[0]!;
                            all.RemoveAt(0);
                            if (all.Count == 0) c.Remove(indexKey);
                            else c[indexKey] = all.Count == 1 ? all[0].DeepClone() : all;
                        }
                    }
                    else if (isIdContainer)
                    {
                        var idKey = activeCtx.CompactIri("@id");
                        var c = (JObject)compacted;
                        if (c.TryGetValue(idKey, out var id))
                        {
                            mapKey = Text(id);
                            c.Remove(idKey);
                        }
                    }
                    else
                    {
                        var typeKey = activeCtx.CompactIri("@type");
                        var c = (JObject)compacted;
                        var types = new JArray();
                        if (c.TryGetValue(typeKey, out var found))
                        {
                            types = (JArray)Arrayify(found).DeepClone();
                            c.Remove(typeKey);
                            if (types.Count > 0)
                            {
                                mapKey = Text(types[0]);
                                types.RemoveAt(0);
                            }
                        }
                        if (c.Count == 1 && itemMap?["@id"] is { } id)
                            compacted = activeCtx.Compact(name, new JObject { ["@id"] = id.DeepClone() })!;
                        if (types.Count > 0) AddValue(c, typeKey, types, false, false, false);
                    }
                    if (mapKey == "") mapKey = activeCtx.CompactIri("@none", null, true);
                    AddValue(mapObject, mapKey, compacted, isSetContainer);
                }
                else
                {
                    AddValue(nest, name, compacted,
                        isSetContainer || isListContainer || compacted is JArray { Count: 0 } || property is "@list" or "@graph");
                }
            }
        }
        return result;
    }

    private static JObject Member(JObject parent, string name)
    {
        if (parent[name] is not { } existing) parent[name] = existing = new JObject();
        return (JObject)existing;
    }

    private JObject NestOf(JObject result, string name)
    {
        if (Term(name) is not { Nest.Length: > 0 } td) return result;
        if (ExpandIri(td.Nest, false, true) != "@nest")
            throw new InvalidOperationException("invalid @nest value: nested property must have an @nest value resolving to @nest");
        if (result[td.Nest] is not JObject nest) result[td.Nest] = nest = new JObject();
        return nest;
    }
}
