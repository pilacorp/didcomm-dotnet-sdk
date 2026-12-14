namespace Pila.CredentialSdk.DidComm.Credential.Jose;

/// <summary>One value of the payload as the issuer issued it.</summary>
public sealed class ClaimNode
{
    /// <summary>The recreated value, shared with <see cref="Recreated.Claims"/>; null when hidden.</summary>
    public object? Value { get; internal set; }
    /// <summary>This value was itself opened from a disclosure.</summary>
    public bool Disclosed { get; internal set; }
    /// <summary>An array element with no disclosure (hidden claim or decoy).</summary>
    public bool Hidden { get; internal init; }
    /// <summary>Claims of an object; null otherwise.</summary>
    public Dictionary<string, ClaimNode>? Fields { get; internal init; }
    /// <summary>Digests of the object's _sd with no disclosure, decoys included.</summary>
    public int HiddenFields { get; internal set; }
    /// <summary>Elements of an array at their places at issuance; null otherwise.</summary>
    public List<ClaimNode>? Elements { get; internal init; }
}

/// <summary>Result of <see cref="SelectiveDisclosure.Recreate"/>. Its trees are shared and must not be modified.</summary>
public sealed class Recreated
{
    /// <summary>The processed payload: disclosed claims in place, no _sd or _sd_alg.</summary>
    public Dictionary<string, object?> Claims { get; }
    /// <summary>The payload as issued, hidden positions kept.</summary>
    public ClaimNode Issued { get; }

    // Index of the opened claims and their ancestors only. Node 0 is Claims.
    private readonly Dictionary<(int, object), int> _steps;
    private readonly Dictionary<int, Disclosure> _opened;

    internal Recreated(Dictionary<string, object?> claims, ClaimNode issued, Dictionary<(int, object), int> steps, Dictionary<int, Disclosure> opened)
    {
        Claims = claims;
        Issued = issued;
        _steps = steps;
        _opened = opened;
    }

    /// <summary>
    /// What a holder must send to reveal the claim at <paramref name="path"/>: concealed ancestors
    /// outermost first, then its own. Null when the path is invalid or not in <see cref="Claims"/>.
    /// Indexes count the recreated arrays.
    /// </summary>
    public List<Disclosure>? Disclosures(IReadOnlyList<object?> path)
    {
        if (!SelectiveDisclosure.Exists(Claims, path)) return null;
        var result = new List<Disclosure>();
        var node = 0;
        foreach (var el in path)
        {
            if (!_steps.TryGetValue((node, el!), out node)) break; // nothing below is concealed
            if (_opened.TryGetValue(node, out var d)) result.Add(d);
        }
        return result;
    }

    /// <summary>True when the claim, an ancestor or a descendant came from a disclosure.</summary>
    public bool Disclosed(IReadOnlyList<object?> path)
    {
        if (!SelectiveDisclosure.Exists(Claims, path)) return false;
        var node = 0;
        foreach (var el in path)
        {
            if (!_steps.TryGetValue((node, el!), out node)) return false;
            if (_opened.ContainsKey(node)) return true;
        }
        return true; // an indexed node with nothing opened above it has an opened descendant
    }
}

public static partial class SelectiveDisclosure
{
    internal static bool Exists(Dictionary<string, object?> claims, IReadOnlyList<object?> path) =>
        IsValidPath(path) && Lookup(claims, path, out _);

    /// <summary>
    /// Applies the disclosures to the signed payload (a tree as <see cref="JoseJson.DecodeObject"/> gives
    /// it, not modified). Every disclosure must be referenced exactly once; unreferenced ones are only
    /// hashed, never parsed.
    /// </summary>
    public static Recreated Recreate(IReadOnlyDictionary<string, object?> payload, IReadOnlyList<string> disclosures)
    {
        if (disclosures.Count > MaxDisclosures) throw Malformed($"more than {MaxDisclosures} disclosures");
        if (payload.TryGetValue(SdAlgKey, out var alg) && alg is not Sha256Name) throw Malformed($"_sd_alg is not supported, only \"{Sha256Name}\"");
        var state = new Recreator();
        foreach (var encoded in disclosures)
        {
            if (!state.ByDigest.TryAdd(DigestOf(encoded), encoded)) throw Malformed("a disclosure is given twice");
        }
        var root = state.Object(payload, new At(null, null, 0));
        if (state.ByDigest.Keys.Any(d => !state.Seen.Contains(d))) throw Malformed("no digest references a disclosure");
        return new Recreated((Dictionary<string, object?>)root.Value!, root, state.Steps, state.Opened);
    }

    // The place of a value in the recreated claims. The value at depth d is at nesting level d+1.
    private sealed class At(At? up, object? element, int depth)
    {
        public readonly At? Up = up;
        public readonly object? Element = element;
        public readonly int Depth = depth;
        public int Node = depth == 0 ? 0 : -1;
        public At Child(object element) => new(this, element, Depth + 1);
    }

    private sealed class Recreator
    {
        public readonly Dictionary<string, string> ByDigest = new(StringComparer.Ordinal);
        public readonly HashSet<string> Seen = new(StringComparer.Ordinal);
        public readonly Dictionary<(int, object), int> Steps = new();
        public readonly Dictionary<int, Disclosure> Opened = new();

        private int Index(At a)
        {
            if (a.Node < 0)
            {
                var parent = Index(a.Up!);
                a.Node = Steps.Count + 1;
                Steps[(parent, a.Element!)] = a.Node;
            }
            return a.Node;
        }

        private ClaimNode Value(object? value, At a)
        {
            if (a.Depth + 1 > MaxDepth && value is Dictionary<string, object?> or List<object?>)
                throw Malformed($"nesting deeper than {MaxDepth}");
            return value switch
            {
                Dictionary<string, object?> obj => Object(obj, a),
                List<object?> list => Array(list, a),
                _ => new ClaimNode { Value = value },
            };
        }

        public ClaimNode Object(IReadOnlyDictionary<string, object?> obj, At a)
        {
            if (obj.ContainsKey(Ellipsis)) throw Malformed("\"...\" is not an array element placeholder");
            if (a.Depth > 0 && obj.ContainsKey(SdAlgKey)) throw Malformed("_sd_alg below the top level");
            var output = new Dictionary<string, object?>(obj.Count);
            var node = new ClaimNode { Value = output, Fields = new Dictionary<string, ClaimNode>(obj.Count) };
            foreach (var key in obj.Keys.Where(k => k is not (SdKey or SdAlgKey)).OrderBy(k => k, StringComparer.Ordinal))
            {
                var child = Value(obj[key], a.Child(key));
                output[key] = child.Value;
                node.Fields[key] = child;
            }
            if (!obj.TryGetValue(SdKey, out var sd)) return node;
            if (sd is not List<object?> digests) throw Malformed("_sd is not an array");
            foreach (var item in digests)
            {
                if (item is not string digest) throw Malformed("_sd holds a value that is not a string");
                var d = Match(digest);
                if (d == null)
                {
                    node.HiddenFields++;
                    continue;
                }
                if (d.ArrayElement) throw Malformed("_sd references an array element disclosure");
                if (output.ContainsKey(d.Name)) throw Malformed("a disclosure repeats the claim " + JoseException.Quote(d.Name));
                var at = a.Child(d.Name);
                Opened[Index(at)] = d;
                var child = Value(d.Value, at);
                child.Disclosed = true;
                output[d.Name] = child.Value;
                node.Fields[d.Name] = child;
            }
            return node;
        }

        private ClaimNode Array(List<object?> list, At a)
        {
            var output = new List<object?>(list.Count);
            var node = new ClaimNode { Value = output, Elements = new List<ClaimNode>(list.Count) };
            foreach (var el in list)
            {
                // A placeholder is an object with exactly one key "..." holding a string.
                if (el is not Dictionary<string, object?> { Count: 1 } p || !p.TryGetValue(Ellipsis, out var v) || v is not string digest)
                {
                    var plain = Value(el, a.Child(output.Count));
                    output.Add(plain.Value);
                    node.Elements.Add(plain);
                    continue;
                }
                var d = Match(digest);
                if (d == null)
                {
                    node.Elements.Add(new ClaimNode { Hidden = true });
                    continue;
                }
                if (!d.ArrayElement) throw Malformed("an array element references an object property disclosure");
                var at = a.Child(output.Count);
                Opened[Index(at)] = d;
                var child = Value(d.Value, at);
                child.Disclosed = true;
                output.Add(child.Value);
                node.Elements.Add(child);
            }
            return node;
        }

        // Records the digest and parses its disclosure only now; null when none was received.
        private Disclosure? Match(string digest)
        {
            if (!Seen.Add(digest)) throw Malformed("a digest appears more than once");
            return ByDigest.TryGetValue(digest, out var encoded) ? ParseDisclosure(encoded) : null;
        }
    }
}
