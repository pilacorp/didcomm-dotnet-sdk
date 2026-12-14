using Newtonsoft.Json.Linq;
using Ctx = Pila.CredentialSdk.DidComm.Credential.Common.Processor.JsonLdContext;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Processor;

/// <summary>
/// JSON-LD expansion, ported from json-gold v0.7.0 api_expand.go (the Go SDK's library, Apache-2.0). With a safe
/// context a property that expands to nothing is an error instead of being left out.
/// </summary>
internal static class JsonLdExpander
{
    internal static JArray Expand(JToken input, Ctx context)
    {
        var expanded = Element(context, "", input, false, null);
        if (expanded is JObject map)
        {
            if (map.Count == 1 && map["@graph"] is { } graph) expanded = graph;
            else if (map.Count == 0) expanded = null;
        }
        return expanded == null ? new JArray() : Ctx.Arrayify(expanded);
    }

    // null is Go's nil: nothing to add.
    private static JToken? Element(Ctx activeCtx, string activeProperty, JToken? element, bool insideIndex, Ctx? typeScoped)
    {
        switch (element)
        {
            case null or { Type: JTokenType.Null }:
                return null;

            case JArray array:
            {
                var result = new JArray();
                foreach (var item in array)
                {
                    var v = Element(activeCtx, activeProperty, item, insideIndex, typeScoped);
                    if (v is JArray inner && (activeProperty == "@list" || activeCtx.HasContainer(activeProperty, "@list")))
                        v = new JObject { ["@list"] = inner };
                    if (v is JArray values)
                    {
                        foreach (var x in values) result.Add(x);
                    }
                    else if (v != null) result.Add(v);
                }
                return result;
            }

            case JObject elem:
                return Object(activeCtx, activeProperty, elem, insideIndex, typeScoped);

            default:
                if (activeProperty is "" or "@graph") return null;
                return activeCtx.ExpandValue(activeProperty, element);
        }
    }

    private static List<string> OrderedKeys(JObject o) =>
        o.Properties().Select(p => p.Name).Order(CodePointOrder.Instance).ToList();

    private static JToken? Object(Ctx activeCtx, string activeProperty, JObject elem, bool insideIndex, Ctx? typeScoped)
    {
        var expandedActiveProperty = activeCtx.ExpandIri(activeProperty, false, true);
        var propertyScoped = activeCtx.Term(activeProperty)?.Context;

        if (typeScoped == null && activeCtx.Previous != null) typeScoped = activeCtx;

        var mustRevert = !insideIndex;
        var keys = OrderedKeys(elem);
        var hasContext = elem.TryGetValue("@context", out var elemContext);
        if (mustRevert && typeScoped != null && keys.Count <= 2 && !hasContext)
        {
            foreach (var key in keys)
            {
                var property = typeScoped.ExpandIri(key, false, true);
                if (property == "@value")
                {
                    mustRevert = false;
                    activeCtx = typeScoped;
                    break;
                }
                if (property == "@id" && keys.Count == 1)
                {
                    mustRevert = false;
                    break;
                }
            }
        }
        if (mustRevert) activeCtx = activeCtx.RevertToPreviousContext();
        if (propertyScoped is { Type: not JTokenType.Null }) activeCtx = activeCtx.Parse(propertyScoped, true, true);
        if (hasContext) activeCtx = activeCtx.Parse(elemContext);

        typeScoped = activeCtx;

        string? typeKey = null;
        foreach (var key in keys)
        {
            if (activeCtx.ExpandIri(key, false, true) != "@type") continue;
            var types = elem[key] switch
            {
                JArray a => a.Select(t => t.Type == JTokenType.String ? (string)t! : throw InvalidType()).ToList(),
                { Type: JTokenType.String } s => [(string)s!],
                _ => throw InvalidType(),
            };
            types.Sort(CodePointOrder.Instance);
            foreach (var type in types)
            {
                if (typeScoped.Term(type) is { HasContext: true } td) activeCtx = activeCtx.Parse(td.Context, false, false);
            }
            typeKey = key;
        }

        var result = new JObject();
        Members(activeCtx, activeProperty, expandedActiveProperty, elem, result, typeKey, typeScoped);

        if (result.TryGetValue("@value", out var value))
        {
            if (result.Properties().Any(p => p.Name is not ("@value" or "@index" or "@language" or "@type" or "@direction")))
                throw new InvalidOperationException("invalid value object: value object has unknown keys");
            var hasLanguage = result.ContainsKey("@language");
            var type = result["@type"];
            if ((hasLanguage || result.ContainsKey("@direction")) && type != null)
                throw new InvalidOperationException(
                    "invalid value object: value object must not include @type with either @language or @direction");
            var isJson = type is { Type: JTokenType.String } && (string)type! == "@json";
            if (value.Type == JTokenType.Null && !isJson) return null;
            if (hasLanguage)
            {
                if (Ctx.Arrayify(value).Any(v => v.Type != JTokenType.String && v is not JObject { Count: 0 }))
                    throw new InvalidOperationException("invalid language-tagged value: only strings may be language-tagged");
            }
            else if (type != null)
            {
                var types = Ctx.Arrayify(type);
                var json = types.Count == 1 && types[0].Type == JTokenType.String && (string)types[0]! == "@json";
                if (!json && types.Any(t => t is not JObject { Count: 0 } && !(t.Type == JTokenType.String
                        && IriRules.IsAbsolute((string)t!) && !((string)t!).StartsWith("_:", StringComparison.Ordinal))))
                    throw new InvalidOperationException(
                        "invalid typed value: @value and @type need an absolute IRI for the value of @type");
            }
        }
        else if (result["@type"] is { } type)
        {
            if (type is not JArray) result["@type"] = new JArray(type);
        }
        else
        {
            var hasSet = result.TryGetValue("@set", out var set);
            if (hasSet || result.ContainsKey("@list"))
            {
                if (result.Count > (result.ContainsKey("@index") ? 2 : 1))
                    throw new InvalidOperationException("invalid set or list object: @set or @list may only contain @index");
                if (hasSet) return set;
            }
        }

        if (result.Count == 1 && result.ContainsKey("@language")) return null;
        if (activeProperty is "" or "@graph"
            && (result.Count == 0 || result.ContainsKey("@value") || result.ContainsKey("@list")
                || result.Count == 1 && result.ContainsKey("@id")))
            return null;
        return result;
    }

    private static InvalidOperationException InvalidType() =>
        new("invalid type value: @type value must be a string or array of strings");

    // json-gold ignores the error from expanding the value of @list and @set, which drops what is under them.
    // A safe expansion reports it instead: nothing may leave a signature silently.
    private static JToken? Swallowing(Ctx activeCtx, string activeProperty, JToken value)
    {
        try
        {
            return Element(activeCtx, activeProperty, value, false, null);
        }
        // Only what json-gold returns as an error; a failed cast or null here is a panic there, which still fails.
        catch (InvalidOperationException e) when (!activeCtx.Safe && e is not JsonLdLimitException)
        {
            return null;
        }
    }

    private static void Append(JObject map, string key, JToken value)
    {
        if (map[key] is not JArray list)
        {
            // A new array of one's own is taken whole: adding its items one by one clones each (a token with a parent
            // is copied), which costs a document nested N levels N^2.
            map[key] = list = value is JArray { Parent: null } whole ? whole : new JArray();
            if (ReferenceEquals(list, value)) return;
        }
        if (value is JArray values)
        {
            foreach (var x in values) list.Add(x);
        }
        else list.Add(value);
    }

    private static void Members(Ctx activeCtx, string activeProperty, string expandedActiveProperty, JObject elem,
        JObject result, string? typeKey, Ctx typeScoped)
    {
        // With no @type key json-gold reads the member named "".
        var inputType = elem[typeKey ?? ""];
        if (inputType is JArray typeList) inputType = typeList.Count > 0 ? typeList[^1] : null;
        if (inputType is JObject) throw InvalidType();
        var jsonInput = inputType is { Type: not JTokenType.Null }
            && activeCtx.ExpandIri(Ctx.Text(inputType), false, true) == "@json";

        var nests = new List<string>();
        foreach (var key in OrderedKeys(elem))
        {
            var value = elem[key]!;
            if (key == "@context") continue;
            var property = activeCtx.ExpandIri(key, false, true);
            if (property == "" || !property.Contains(':') && !Ctx.IsKeyword(property))
            {
                if (activeCtx.Safe)
                    throw new InvalidOperationException(
                        $"invalid property: dropping property \"{key}\" that did not expand into an absolute IRI or keyword");
                continue;
            }

            if (Ctx.IsKeyword(property))
            {
                Keyword(activeCtx, activeProperty, expandedActiveProperty, property, key, value, result, jsonInput,
                    typeScoped, nests);
                continue;
            }

            var td = activeCtx.Term(key);
            var termCtx = td is { HasContext: true } ? activeCtx.Parse(td.Context, true, true) : activeCtx;
            var valueMap = value as JObject;
            JToken? expanded;

            if (termCtx.HasContainer(key, "@language") && valueMap != null)
            {
                var list = new JArray();
                foreach (var language in OrderedKeys(valueMap))
                {
                    var expandedLanguage = termCtx.ExpandIri(language, false, true);
                    foreach (var item in Ctx.Arrayify(valueMap[language]))
                    {
                        if (item.Type == JTokenType.Null) continue;
                        if (item.Type != JTokenType.String)
                            throw new InvalidOperationException("invalid language map value: expected a string");
                        var v = new JObject { ["@value"] = item.DeepClone() };
                        if (expandedLanguage != "@none") v["@language"] = GoCase.Lower(language);
                        if (td!.HasDirection)
                        {
                            if (td.Direction != null) v["@direction"] = td.Direction;
                        }
                        else if (termCtx.DefaultDirection != "") v["@direction"] = termCtx.DefaultDirection;
                        list.Add(v);
                    }
                }
                expanded = list;
            }
            else if (termCtx.HasContainer(key, "@index") && valueMap != null)
            {
                var indexKey = termCtx.Term(key) is { Index.Length: > 0 } indexed ? indexed.Index : "@index";
                var propertyIndex = indexKey != "@index" ? activeCtx.ExpandIri(indexKey, false, true) : "";
                expanded = IndexMap(termCtx, key, valueMap, indexKey, termCtx.HasContainer(key, "@graph"), propertyIndex);
            }
            else if (termCtx.HasContainer(key, "@id") && valueMap != null)
            {
                expanded = IndexMap(termCtx, key, valueMap, "@id", termCtx.HasContainer(key, "@graph"), "");
            }
            else if (termCtx.HasContainer(key, "@type") && valueMap != null)
            {
                expanded = IndexMap(termCtx.RevertToPreviousContext(), key, valueMap, "@type", false, "");
            }
            else if (property is "@list" or "@set")
            {
                var next = property == "@list" && expandedActiveProperty == "@graph" ? "" : activeProperty;
                expanded = Element(termCtx, next, value, false, null);
            }
            else if (activeCtx.Term(key)?.Type == "@json")
            {
                expanded = new JObject { ["@type"] = "@json", ["@value"] = value.DeepClone() };
            }
            else
            {
                expanded = Element(termCtx, key, value, false, null);
            }

            if (expanded == null) continue;

            if (termCtx.HasContainer(key, "@list") && !(expanded is JObject listObject && listObject.ContainsKey("@list")))
                expanded = new JObject { ["@list"] = Ctx.Arrayify(expanded) };

            if (termCtx.HasContainer(key, "@graph") && !termCtx.HasContainer(key, "@id") && !termCtx.HasContainer(key, "@index"))
            {
                var graphs = new JArray();
                foreach (var ev in Ctx.Arrayify(expanded)) graphs.Add(new JObject { ["@graph"] = Ctx.Arrayify(ev) });
                expanded = graphs;
            }

            if (termCtx.Term(key) is { Reverse: true })
            {
                if (result["@reverse"] is not JObject reverseMap) result["@reverse"] = reverseMap = new JObject();
                foreach (var item in Ctx.Arrayify(expanded))
                {
                    if (item is JObject o && (o.ContainsKey("@value") || o.ContainsKey("@list")))
                        throw new InvalidOperationException("invalid reverse property value");
                    Append(reverseMap, property, item);
                }
            }
            else
            {
                Append(result, property, expanded);
            }
        }

        foreach (var nest in nests)
        {
            foreach (var nested in Ctx.Arrayify(elem[nest]))
            {
                if (nested is not JObject map || map.Properties().Any(p => activeCtx.ExpandIri(p.Name, false, true) == "@value"))
                    throw new InvalidOperationException("invalid @nest value: nested value must be a node object");
                Members(activeCtx, activeProperty, expandedActiveProperty, map, result, typeKey, typeScoped);
            }
        }
    }

    private static void Keyword(Ctx activeCtx, string activeProperty, string expandedActiveProperty, string property,
        string key, JToken value, JObject result, bool jsonInput, Ctx typeScoped, List<string> nests)
    {
        if (expandedActiveProperty == "@reverse")
            throw new InvalidOperationException("invalid reverse property map: a keyword cannot be used as a @reverse property");
        var exists = result.ContainsKey(property);
        if (exists && property is not ("@type" or "@included"))
            throw new InvalidOperationException($"colliding keywords: {property} already exists in result");

        JToken? expanded = null;
        switch (property)
        {
            case "@id":
                expanded = value.Type == JTokenType.String
                    ? activeCtx.ExpandIri((string)value!, true, false)
                    : throw new InvalidOperationException("invalid @id value: value of @id must be a string");
                break;

            case "@included":
            {
                var included = Ctx.Arrayify(Element(activeCtx, activeProperty, value, false, null));
                foreach (var v in included)
                {
                    if (v is not JObject o || o.ContainsKey("@value") || o.ContainsKey("@set") || o.ContainsKey("@list")
                        || o.Count == 1 && o.ContainsKey("@id"))
                        throw new InvalidOperationException("invalid @included value: values of @included must expand to node objects");
                }
                if (result["@included"] is JArray previous) included = new JArray(previous.Concat(included));
                expanded = included;
                break;
            }

            case "@type":
                if (value is JArray list)
                {
                    expanded = new JArray(list.Select(t => t.Type == JTokenType.String
                        ? (object)typeScoped.ExpandIri((string)t!, true, true)
                        : throw InvalidType()));
                }
                else if (value.Type == JTokenType.String)
                {
                    expanded = typeScoped.ExpandIri((string)value!, true, true);
                    if (exists) expanded = new JArray(Ctx.Arrayify(result["@type"]).Append(expanded));
                }
                else if (value is JObject { Count: 0 })
                {
                    expanded = value.DeepClone();
                }
                else throw InvalidType();
                break;

            case "@graph":
                expanded = Ctx.Arrayify(Element(activeCtx, "@graph", value, false, null));
                break;

            case "@value":
                if (!jsonInput && value is JObject or JArray)
                    throw new InvalidOperationException("invalid value object value: value of @value must be a scalar or null");
                result["@value"] = value.DeepClone();
                return;

            case "@language":
                expanded = value.Type == JTokenType.String
                    ? GoCase.Lower((string)value!)
                    : throw new InvalidOperationException("invalid language-tagged string: @language value must be a string");
                break;

            case "@direction":
                expanded = value.Type == JTokenType.String
                    ? value.DeepClone()
                    : throw new InvalidOperationException("invalid base direction: @direction must be 'ltr' or 'rtl'");
                break;

            case "@index":
                expanded = value.Type == JTokenType.String
                    ? value.DeepClone()
                    : throw new InvalidOperationException("invalid @index value: value of @index must be a string");
                break;

            case "@list":
                if (activeProperty is "" or "@graph") return;
                expanded = Ctx.Arrayify(Swallowing(activeCtx, activeProperty, value));
                break;

            case "@set":
                expanded = Swallowing(activeCtx, activeProperty, value);
                break;

            case "@reverse":
                Reverse(activeCtx, value, result);
                return;

            case "@nest":
                nests.Add(key);
                break;

            case "@default":
                expanded = Swallowing(activeCtx, property, value);
                break;

            case "@explicit" or "@embed" or "@requireAll" or "@omitDefault":
                expanded = new JArray(value.DeepClone());
                break;
        }
        if (expanded != null) result[property] = expanded;
    }

    private static void Reverse(Ctx activeCtx, JToken value, JObject result)
    {
        if (value is not JObject) throw new InvalidOperationException("invalid @reverse value: @reverse value must be an object");
        var expanded = (JObject)Element(activeCtx, "@reverse", value, false, null)!;

        var doubled = expanded["@reverse"] as JObject;
        if (doubled != null)
        {
            foreach (var p in doubled.Properties()) Append(result, p.Name, p.Value);
        }
        if (expanded.Count > (doubled != null ? 1 : 0))
        {
            if (result["@reverse"] is not JObject reverseMap) result["@reverse"] = reverseMap = new JObject();
            foreach (var p in expanded.Properties().Where(p => p.Name != "@reverse"))
            {
                foreach (var item in (JArray)p.Value)
                {
                    var o = (JObject)item;
                    if (o.ContainsKey("@value") || o.ContainsKey("@list"))
                        throw new InvalidOperationException("invalid reverse property value");
                    Append(reverseMap, p.Name, item);
                }
            }
        }
    }

    private static JArray IndexMap(Ctx activeCtx, string activeProperty, JObject value, string indexKey, bool asGraph,
        string propertyIndex)
    {
        var result = new JArray();
        foreach (var mapKey in OrderedKeys(value))
        {
            var key = mapKey;
            var indexCtx = indexKey == "@type" && activeCtx.Term(key) is { HasContext: true } td
                ? activeCtx.Parse(td.Context)
                : activeCtx;

            var items = (JArray)Element(indexCtx, activeProperty, Ctx.Arrayify(value[key]), true, null)!;

            // "@none" is compared before and after expansion, as a value object is never equal to it.
            JToken expandedKey = propertyIndex != ""
                ? key == "@none" ? "@none" : indexCtx.ExpandValue(indexKey, key)
                : indexCtx.ExpandIri(key, false, true);
            var none = expandedKey.Type == JTokenType.String && (string)expandedKey! == "@none";

            if (indexKey == "@id") key = indexCtx.ExpandIri(key, true, false);
            else if (indexKey == "@type") key = Ctx.Text(expandedKey);

            foreach (var entry in items)
            {
                var itemValue = entry;
                if (asGraph && !(entry is JObject g && g.ContainsKey("@graph")
                        && g.Properties().All(p => p.Name is "@id" or "@index" or "@graph")))
                    itemValue = new JObject { ["@graph"] = Ctx.Arrayify(entry) };
                var item = (JObject)itemValue;
                if (indexKey == "@type")
                {
                    if (!none)
                    {
                        if (item["@type"] is { } types) item["@type"] = new JArray(Ctx.Arrayify(types).Prepend(key));
                        else item["@type"] = new JArray(key);
                    }
                }
                else if (item.ContainsKey("@value") && indexKey is not ("@language" or "@type" or "@index"))
                {
                    throw new InvalidOperationException($"invalid value object: Attempt to add illegal key to value object: {indexKey}");
                }
                else if (propertyIndex != "")
                {
                    if (!none)
                    {
                        item[propertyIndex] = item[propertyIndex] is { } present
                            ? new JArray(Ctx.Arrayify(present).Prepend(expandedKey))
                            : new JArray(expandedKey);
                    }
                }
                else if (!item.ContainsKey(indexKey) && !none)
                {
                    item[indexKey] = key;
                }
                result.Add(item);
            }
        }
        return result;
    }
}
