using System.Security.Cryptography;
using System.Text;

namespace Pila.CredentialSdk.DidComm.Credential.Jose;

/// <summary>One concealed claim: [salt, name, value], or [salt, value] for an array element.</summary>
public sealed class Disclosure
{
    public string Salt { get; init; } = "";
    /// <summary>Empty for an array element; "" is also a valid claim name, so see <see cref="ArrayElement"/>.</summary>
    public string Name { get; init; } = "";
    public object? Value { get; init; }
    public bool ArrayElement { get; init; }
    /// <summary>The base64url string exactly as received or created.</summary>
    public string Encoded { get; init; } = "";
    /// <summary>base64url(SHA-256(<see cref="Encoded"/>)).</summary>
    public string Digest { get; init; } = "";
}

/// <summary>Options of <see cref="SelectiveDisclosure.Conceal"/>; the default adds no decoy.</summary>
public sealed record ConcealOptions
{
    /// <summary>Pad every object _sd and every array's placeholders with decoys up to this number (0..1000).</summary>
    public int MinDigests { get; init; }
    /// <summary>Pad objects only, so array indexes stay as issued.</summary>
    public bool NoArrayDecoys { get; init; }

    // Test seams: with the random bytes and decoy positions Go drew, the output is Go's byte for byte.
    internal Func<int, byte[]> Random { get; init; } = RandomNumberGenerator.GetBytes;
    internal Func<int, int> Position { get; init; } = RandomNumberGenerator.GetInt32;
}

/// <summary>
/// SD-JWT (RFC 9901), as Go's jose/sdjwt. A claim path is a list of object keys (string) and array
/// indexes (non-negative int).
/// </summary>
public static partial class SelectiveDisclosure
{
    private const int MaxBytes = 1 << 20;
    private const int MaxDisclosures = 1000;
    private const int MaxDepth = 32;
    private const int MaxPaths = 1000;
    private const int MaxMinDigests = 1000;
    private const int MaxDigests = 20000;

    private const string SdKey = "_sd";
    private const string SdAlgKey = "_sd_alg";
    private const string Ellipsis = "...";
    private const string Sha256Name = "sha-256";

    /// <summary>
    /// Splits &lt;jwt&gt;~&lt;d1&gt;~…~&lt;kb-jwt or empty&gt;. No signature, base64 or JSON check.
    /// </summary>
    public static (string IssuerJwt, List<string> Disclosures, string KbJwt) Split(string compact)
    {
        if (compact == null || Encoding.UTF8.GetByteCount(compact) > MaxBytes) throw Malformed($"SD-JWT over {MaxBytes} bytes");
        var tildes = compact.AsSpan().Count('~');
        if (tildes == 0) throw Malformed("no ~ separator");
        // Counted before splitting, so a megabyte of ~ costs nothing.
        if (tildes - 1 > MaxDisclosures) throw Malformed($"more than {MaxDisclosures} disclosures");
        var parts = compact.Split('~');
        if (!IsCompactJws(parts[0])) throw Malformed("the Issuer-signed JWT is not three non-empty dot-separated parts");
        if (parts[^1] != "" && !IsCompactJws(parts[^1])) throw Malformed("the part after the last ~ is not a JWT (missing trailing ~?)");
        var disclosures = parts[1..^1].ToList();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var d in disclosures)
        {
            if (d == "") throw Malformed("empty disclosure (~~)");
            if (!seen.Add(d)) throw Malformed("a disclosure is given twice");
        }
        return (parts[0], disclosures, parts[^1]);
    }

    private static bool IsCompactJws(string s)
    {
        var parts = s.Split('.', 4);
        return parts.Length == 3 && parts.All(p => p.Length > 0);
    }

    /// <summary>Reads a received disclosure; the digest is over the string itself.</summary>
    public static Disclosure ParseDisclosure(string encoded)
    {
        var items = JoseJson.Decode(JoseJson.DecodeSegment(encoded)) as List<object?>;
        if (items is not { Count: 2 or 3 }) throw Malformed("a disclosure is a JSON array of 2 or 3 items");
        if (items[0] is not string salt) throw Malformed("disclosure salt is not a string");
        if (items.Count == 2)
            return new Disclosure { Salt = salt, Value = items[1], ArrayElement = true, Encoded = encoded, Digest = DigestOf(encoded) };
        if (items[1] is not string name) throw Malformed("disclosure claim name is not a string");
        if (Reserved(name)) throw Malformed($"disclosure claim name \"{name}\" is reserved");
        return new Disclosure { Salt = salt, Name = name, Value = items[2], Encoded = encoded, Digest = DigestOf(encoded) };
    }

    private static bool Reserved(string name) => name is SdKey or SdAlgKey or Ellipsis;

    internal static string DigestOf(string s) => JoseJson.EncodeSegment(SHA256.HashData(Encoding.UTF8.GetBytes(s)));

    // ---- paths ----------------------------------------------------------------

    /// <summary>The path as a JSON-like array, e.g. ["nationalities",0].</summary>
    public static string FormatPath(IReadOnlyList<object?> path) => "[" + string.Join(",", path.Select(el => el switch
    {
        string s => JoseException.GoQuote(s),
        int i => i.ToString(System.Globalization.CultureInfo.InvariantCulture),
        // Go's %T of the types a decoded path can hold.
        null => "<nil>",
        double => "float64",
        bool => "bool",
        _ => el.GetType().Name,
    })) + "]";

    private static bool IsValidPath(IReadOnlyList<object?>? path) =>
        path is { Count: > 0 } && path.All(el => el is string || el is int i && i >= 0);

    // Longer first, then element by element: a name before an index, names by bytes, indexes by value.
    private static int ComparePaths(IReadOnlyList<object?> p, IReadOnlyList<object?> q)
    {
        if (p.Count != q.Count) return q.Count - p.Count;
        for (var i = 0; i < p.Count; i++)
        {
            var c = (p[i], q[i]) switch
            {
                (string a, string b) => JoseJson.CompareUtf8(a, b),
                (string, _) => -1,
                (_, string) => 1,
                _ => ((int)p[i]!).CompareTo((int)q[i]!),
            };
            if (c != 0) return c;
        }
        return 0;
    }

    private static bool Lookup(object? value, IEnumerable<object?> path, out object? found)
    {
        found = null;
        foreach (var el in path)
        {
            if (el is string key && value is Dictionary<string, object?> obj && obj.TryGetValue(key, out var child)) value = child;
            else if (el is int i && value is List<object?> list && i >= 0 && i < list.Count) value = list[i];
            else return false;
        }
        found = value;
        return true;
    }

    // ---- conceal (issuer) -----------------------------------------------------

    /// <summary>
    /// Makes the claims at <paramref name="paths"/> selectively disclosable. Returns a new payload (the
    /// input is not changed) and the disclosures, deeper paths first.
    /// </summary>
    public static (Dictionary<string, object?> Payload, List<Disclosure> Disclosures) Conceal(
        IDictionary<string, object?>? claims,
        IReadOnlyList<IReadOnlyList<object?>>? paths,
        ConcealOptions? options = null)
    {
        options ??= new ConcealOptions();
        paths ??= Array.Empty<IReadOnlyList<object?>>();
        var minDigests = options.MinDigests;
        if (minDigests is < 0 or > MaxMinDigests) throw Invalid($"MinDigests {minDigests} is outside [0, {MaxMinDigests}]");
        if (paths.Count > MaxPaths) throw Invalid($"{paths.Count} paths, at most {MaxPaths}");
        var payload = CopyClaims(claims);
        var containers = CheckClaims(payload);
        if (minDigests > 0 && containers > MaxDigests / minDigests)
            throw Invalid($"{containers} objects and arrays x MinDigests {minDigests} is over {MaxDigests} digests");
        foreach (var p in paths)
        {
            if (!IsValidPath(p)) throw Invalid("a path is empty, has a negative index or an element that is not a string or int");
            // On the claims as given: later an object holds an _sd that a path could name.
            if (!Lookup(payload, p, out _)) throw Invalid($"path {FormatPath(p)} does not exist in the claims");
        }
        // Deeper paths first, so no later path runs through a concealed value.
        var order = paths.ToList();
        order.Sort(ComparePaths);
        for (var i = 1; i < order.Count; i++)
        {
            if (ComparePaths(order[i - 1], order[i]) == 0) throw Invalid($"path {FormatPath(order[i])} given twice");
        }

        var disclosures = new List<Disclosure>(order.Count);
        foreach (var p in order)
        {
            Lookup(payload, p.Take(p.Count - 1), out var parent);
            Lookup(parent, new[] { p[^1] }, out var value);
            value = Finish(value, options);
            var salt = JoseJson.EncodeSegment(options.Random(16));
            var name = p[^1] as string;
            var items = name != null ? new List<object?> { salt, name, value } : new List<object?> { salt, value };
            var encoded = JoseJson.EncodeSegment(JoseJson.Encode(items));
            var d = new Disclosure
            {
                Salt = salt,
                Name = name ?? "",
                Value = value,
                ArrayElement = name == null,
                Encoded = encoded,
                Digest = DigestOf(encoded),
            };
            if (parent is Dictionary<string, object?> obj)
            {
                obj.Remove(name!);
                if (obj.TryGetValue(SdKey, out var sd)) ((List<string>)sd!).Add(d.Digest);
                else obj[SdKey] = new List<string> { d.Digest };
            }
            else
            {
                ((List<object?>)parent!)[(int)p[^1]!] = new ArrayDigest(d.Digest);
            }
            disclosures.Add(d);
        }
        Finish(payload, options);
        if (paths.Count > 0 || minDigests > 0) payload[SdAlgKey] = Sha256Name;
        return (payload, disclosures);
    }

    // A concealed array element until Finish writes it; CheckClaims keeps the input free of both forms.
    private sealed record ArrayDigest(string Digest);

    // Pads with decoys, sorts _sd and writes array placeholders.
    private static object? Finish(object? value, ConcealOptions options)
    {
        if (value is Dictionary<string, object?> obj)
        {
            foreach (var key in obj.Keys.Where(k => k != SdKey).ToList()) obj[key] = Finish(obj[key], options);
            var digests = obj.TryGetValue(SdKey, out var sd) ? (List<string>)sd! : new List<string>();
            while (digests.Count < options.MinDigests) digests.Add(Decoy(options));
            if (digests.Count == 0) return obj;
            digests.Sort(StringComparer.Ordinal);
            obj[SdKey] = digests.Cast<object?>().ToList();
        }
        else if (value is List<object?> list)
        {
            var placeholders = 0;
            for (var i = 0; i < list.Count; i++)
            {
                if (list[i] is ArrayDigest) placeholders++;
                else list[i] = Finish(list[i], options);
            }
            for (; !options.NoArrayDecoys && placeholders < options.MinDigests; placeholders++)
                list.Insert(options.Position(list.Count + 1), new ArrayDigest(Decoy(options)));
            for (var i = 0; i < list.Count; i++)
            {
                if (list[i] is ArrayDigest d) list[i] = new Dictionary<string, object?> { [Ellipsis] = d.Digest };
            }
        }
        return value;
    }

    private static string Decoy(ConcealOptions options) => JoseJson.EncodeSegment(SHA256.HashData(options.Random(16)));

    // A deep copy through JSON, so any encodable value works and the caller's map is never touched.
    internal static Dictionary<string, object?> CopyClaims(IDictionary<string, object?>? claims)
    {
        if (claims == null) return new Dictionary<string, object?>();
        var raw = JoseJson.Encode(claims);
        try
        {
            return JoseJson.DecodeObject(raw);
        }
        catch (JoseException e)
        {
            throw Invalid("claims: " + e.Message);
        }
    }

    // Refuses reserved names and counts objects and arrays.
    private static int CheckClaims(object? value)
    {
        switch (value)
        {
            case Dictionary<string, object?> obj:
                if (obj.Keys.FirstOrDefault(Reserved) is { } name) throw Invalid($"claims hold the reserved name \"{name}\"");
                return 1 + obj.Values.Sum(CheckClaims);
            case List<object?> list:
                return 1 + list.Sum(CheckClaims);
            default:
                return 0;
        }
    }

    private static JoseException Malformed(string message) => new(JoseError.Malformed, message);

    private static JoseException Invalid(string message) => new(JoseError.InvalidArgument, message);
}
