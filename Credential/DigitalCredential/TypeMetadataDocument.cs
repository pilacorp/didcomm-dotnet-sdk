using System.Collections;
using System.Security.Cryptography;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

public enum TypeMetadataError
{
    NotFound,
    Invalid,
    Claims,
    Cycle,
    Violated,
}

public sealed class TypeMetadataException : Exception
{
    public TypeMetadataError Kind { get; }

    public TypeMetadataException(TypeMetadataError kind, string message, Exception? inner = null)
        : base($"typemeta: {kind}: {message}", inner) => Kind = kind;
}

// ---- publisher model ----------------------------------------------------------

public sealed record TypeDisplay
{
    public string Locale { get; init; } = "";
    public string Name { get; init; } = "";
    public string Description { get; init; } = "";
    public TypeRendering? Rendering { get; init; }
}

public sealed record TypeRendering
{
    public SimpleRendering? Simple { get; init; }
    public IReadOnlyList<SvgTemplate>? SvgTemplates { get; init; }
}

public sealed record SimpleRendering
{
    public TypeImage? Logo { get; init; }
    public TypeImage? BackgroundImage { get; init; }
    public string BackgroundColor { get; init; } = "";
    public string TextColor { get; init; } = "";
}

public sealed record TypeImage
{
    public string Uri { get; init; } = "";
    public string? UriIntegrity { get; init; }
    public string AltText { get; init; } = "";
}

public sealed record SvgTemplate
{
    public string Uri { get; init; } = "";
    public string? UriIntegrity { get; init; }
    public SvgProperties? Properties { get; init; }
}

public sealed record SvgProperties
{
    public string Orientation { get; init; } = "";
    public string ColorScheme { get; init; } = "";
    public string Contrast { get; init; } = "";
}

public sealed record ClaimMetadata
{
    /// <summary>Object keys (string), array indexes (int, or long past int.MaxValue) and null for every element.</summary>
    public IReadOnlyList<object?> Path { get; init; } = [];
    public IReadOnlyList<ClaimDisplay>? Display { get; init; }
    public bool Mandatory { get; init; }
    /// <summary>always, allowed or never.</summary>
    public string Sd { get; init; } = "";
    public string SvgId { get; init; } = "";
}

public sealed record ClaimDisplay
{
    public string Locale { get; init; } = "";
    public string Label { get; init; } = "";
    public string Description { get; init; } = "";
}

/// <summary>A validated document and the exact bytes to serve.</summary>
public sealed class EncodedTypeMetadata
{
    private readonly byte[] _bytes;

    private EncodedTypeMetadata(string vct, byte[] bytes)
    {
        Vct = vct;
        _bytes = bytes;
    }

    public string Vct { get; }
    public byte[] Bytes => (byte[])_bytes.Clone();
    public string Integrity => TypeMetadataIntegrity.Create(_bytes);

    /// <summary>Validates publisher bytes and keeps them as they are.</summary>
    public static EncodedTypeMetadata Parse(byte[] document)
    {
        var bytes = (byte[])document.Clone();
        var d = ReadDocument.Read(bytes);
        if (d.Vct == "") throw ReadDocument.Invalid("vct is empty");
        if (d.Extends == null && d.ExtendsIntegrity != null) throw ReadDocument.Invalid("extends#integrity without extends");
        ReadDocument.CheckSvgIds(d.ReadClaims());
        return new EncodedTypeMetadata(d.Vct, bytes);
    }
}

/// <summary>A Type Metadata document to publish.</summary>
public sealed record TypeMetadataDocument
{
    public string Vct { get; init; } = "";
    public string Name { get; init; } = "";
    public string Description { get; init; } = "";
    public string Extends { get; init; } = "";
    public string ExtendsIntegrity { get; init; } = "";
    public IReadOnlyList<TypeDisplay>? Display { get; init; }
    public IReadOnlyList<ClaimMetadata>? Claims { get; init; }

    /// <summary>Marshals as Go's encoding/json does the same document, then validates.</summary>
    public EncodedTypeMetadata Encode()
    {
        var b = new StringBuilder();
        try
        {
            Write(b, Object(("vct", Vct, false), ("name", Name, true), ("description", Description, true), ("extends", Extends, true),
                ("extends#integrity", ExtendsIntegrity, true), ("display", Display?.Select(Map).ToList(), true),
                ("claims", Claims?.Select(Map).ToList(), true)));
        }
        catch (JoseException e)
        {
            throw ReadDocument.Invalid("Encode: " + e.Message);
        }
        // Go escapes these three; they only occur inside strings.
        var json = b.ToString().Replace("<", "\\u003c").Replace(">", "\\u003e").Replace("&", "\\u0026");
        return EncodedTypeMetadata.Parse(Encoding.UTF8.GetBytes(json));
    }

    private sealed class Ordered : List<(string Name, object? Value)>;

    // omitempty: "", empty lists, false and null are left out where the flag says so. An object that is set but has no
    // member is written as {} (a Go pointer to a struct).
    private static Ordered Object(params (string Name, object? Value, bool OmitEmpty)[] members)
    {
        var o = new Ordered();
        o.AddRange(members.Where(m => !m.OmitEmpty || m.Value is not (null or "" or false) && m.Value is not (ICollection { Count: 0 } and not Ordered))
            .Select(m => (m.Name, m.Value)));
        return o;
    }

    private static void Write(StringBuilder b, object? value)
    {
        switch (value)
        {
            case Ordered o:
                b.Append('{');
                for (var i = 0; i < o.Count; i++)
                {
                    if (i > 0) b.Append(',');
                    Write(b, o[i].Name);
                    b.Append(':');
                    Write(b, o[i].Value);
                }
                b.Append('}');
                break;
            case string or null:
                b.Append(Encoding.UTF8.GetString(JoseJson.Encode(value)));
                break;
            case IEnumerable list when value is not IDictionary:
                b.Append('[');
                var first = true;
                foreach (var item in list)
                {
                    if (!first) b.Append(',');
                    first = false;
                    Write(b, item);
                }
                b.Append(']');
                break;
            default:
                b.Append(Encoding.UTF8.GetString(JoseJson.Encode(value)));
                break;
        }
    }

    private static Ordered Map(TypeDisplay d) => Object(("locale", d.Locale, true), ("name", d.Name, true),
        ("description", d.Description, true), ("rendering", d.Rendering is { } r ? Map(r) : null, true));

    private static Ordered Map(TypeRendering r) => Object(("simple", r.Simple is { } s ? Map(s) : null, true),
        ("svg_templates", r.SvgTemplates?.Select(Map).ToList(), true));

    private static Ordered Map(SimpleRendering s) => Object(("logo", s.Logo is { } l ? Map(l) : null, true),
        ("background_image", s.BackgroundImage is { } i ? Map(i) : null, true), ("background_color", s.BackgroundColor, true),
        ("text_color", s.TextColor, true));

    // uri#integrity is a pointer in Go: left out only when null, so "" is written (and then refused).
    private static Ordered Map(TypeImage i)
    {
        var o = Object(("uri", i.Uri, true));
        if (i.UriIntegrity != null) o.Add(("uri#integrity", i.UriIntegrity));
        o.AddRange(Object(("alt_text", i.AltText, true)));
        return o;
    }

    private static Ordered Map(SvgTemplate t)
    {
        var o = Object(("uri", t.Uri, true));
        if (t.UriIntegrity != null) o.Add(("uri#integrity", t.UriIntegrity));
        if (t.Properties is { } p)
            o.Add(("properties", Object(("orientation", p.Orientation, true), ("color_scheme", p.ColorScheme, true), ("contrast", p.Contrast, true))));
        return o;
    }

    private static Ordered Map(ClaimMetadata c) => Object(("path", c.Path, false), ("display", c.Display?.Select(Map).ToList(), true),
        ("mandatory", c.Mandatory, true), ("sd", c.Sd, true), ("svg_id", c.SvgId, true));

    private static Ordered Map(ClaimDisplay d) => Object(("locale", d.Locale, true), ("label", d.Label, true), ("description", d.Description, true));
}

public static class TypeMetadataIntegrity
{
    /// <summary>"sha256-" and the padded standard base64 of SHA-256 of the bytes.</summary>
    public static string Create(byte[] document) => "sha256-" + Convert.ToBase64String(SHA256.HashData(document));

    /// <summary>Throws <see cref="TypeMetadataException"/> (Invalid) unless data matches the integrity metadata.</summary>
    public static void Check(byte[] data, string integrity)
    {
        if (Sri.Check(data, integrity ?? "") is { } why) throw new TypeMetadataException(TypeMetadataError.Invalid, why);
    }
}

// ---- reading ------------------------------------------------------------------

internal sealed record ClaimEntry(ClaimMetadata Claim, bool HasDisplay, bool HasMandatory, bool HasSd, bool HasSvgId);

/// <summary>One document as read; claims are read later (phase two), so errors come out in Go's class.</summary>
internal sealed class ReadDocument
{
    public const int MaxBytes = 256 << 10;
    private const int MaxClaims = 1000;
    private const int MaxPath = 64;
    private const int MaxDisplay = 100;

    public string Vct { get; private init; } = "";
    public string Name { get; private set; } = "";
    public string Description { get; private set; } = "";
    public string? Extends { get; private set; }
    public string? ExtendsIntegrity { get; private set; }
    public List<TypeDisplay>? Display { get; private set; }

    private object? _claims;
    private bool _hasClaims;

    public static TypeMetadataException Invalid(string message) => new(TypeMetadataError.Invalid, message);

    private static TypeMetadataException BadClaims(string message) => new(TypeMetadataError.Claims, message);

    public static ReadDocument Read(byte[] raw)
    {
        if (raw.Length > MaxBytes) throw Invalid($"the document is over {MaxBytes} bytes");
        object? value;
        try
        {
            value = JoseJson.Decode(raw);
        }
        catch (JoseException e)
        {
            throw new TypeMetadataException(TypeMetadataError.Invalid, e.Message, e);
        }
        if (value is not Dictionary<string, object?> obj) throw Invalid("the document is not a JSON object");
        if (obj.GetValueOrDefault("vct") is not string vct) throw Invalid("vct is absent or not a string");
        var d = new ReadDocument { Vct = vct };
        d.Name = OptString(obj, "name", "") ?? "";
        d.Description = OptString(obj, "description", "") ?? "";
        if (obj.TryGetValue("extends", out var extends))
            d.Extends = extends is string { Length: > 0 } e ? e : throw Invalid("extends is not a non-empty string");
        d.ExtendsIntegrity = OptString(obj, "extends#integrity", "");
        if (d.ExtendsIntegrity != null && (!Sri.WellFormed(d.ExtendsIntegrity) || d.ExtendsIntegrity.Trim() == ""))
            throw Invalid("extends#integrity is not integrity metadata holding a hash");
        if (obj.TryGetValue("display", out var display)) d.Display = ReadDisplays(display);
        d._hasClaims = obj.TryGetValue("claims", out d._claims);
        return d;
    }

    // Null when absent; a value that is not a string is Invalid.
    private static string? OptString(Dictionary<string, object?> m, string name, string at) =>
        !m.TryGetValue(name, out var v) ? null : v as string ?? throw Invalid($"{at}{name} is not a string");

    private static List<TypeDisplay> ReadDisplays(object? value)
    {
        if (value is not List<object?> list) throw Invalid("display is not an array");
        if (list.Count > MaxDisplay) throw Invalid($"display has over {MaxDisplay} elements");
        return list.Select((element, i) =>
        {
            var at = $"display[{i}].";
            if (element is not Dictionary<string, object?> m) throw Invalid(at + " is not an object");
            if (m.GetValueOrDefault("locale") is not string locale || !LangTag.WellFormed(locale))
                throw Invalid(at + "locale is absent or not a well-formed language tag");
            if (m.GetValueOrDefault("name") is not string name) throw Invalid(at + "name is absent or not a string");
            return new TypeDisplay
            {
                Locale = locale,
                Name = name,
                Description = OptString(m, "description", at) ?? "",
                Rendering = m.TryGetValue("rendering", out var r) ? ReadRendering(r, at + "rendering") : null,
            };
        }).ToList();
    }

    private static TypeRendering ReadRendering(object? value, string at)
    {
        if (value is not Dictionary<string, object?> m) throw Invalid(at + " is not an object");
        SimpleRendering? simple = null;
        List<SvgTemplate>? templates = null;
        if (m.TryGetValue("simple", out var s))
        {
            if (s is not Dictionary<string, object?> sm) throw Invalid(at + ".simple is not an object");
            var logo = ReadImage(sm, "logo", at + ".simple");
            var background = ReadImage(sm, "background_image", at + ".simple");
            string Color(string name) => !sm.TryGetValue(name, out var c) ? ""
                : c is string color && CssColor.IsRgb(color) ? color : throw Invalid($"{at}.simple.{name} is not an RGB color value");
            simple = new SimpleRendering { Logo = logo, BackgroundImage = background, BackgroundColor = Color("background_color"), TextColor = Color("text_color") };
        }
        if (m.TryGetValue("svg_templates", out var t))
        {
            if (t is not List<object?> list) throw Invalid(at + ".svg_templates is not an array");
            templates = list.Select((e, i) => ReadSvgTemplate(e, list.Count > 1, $"{at}.svg_templates[{i}]")).ToList();
        }
        return new TypeRendering { Simple = simple, SvgTemplates = templates };
    }

    private static TypeImage? ReadImage(Dictionary<string, object?> m, string name, string at)
    {
        if (!m.TryGetValue(name, out var v)) return null;
        at += "." + name;
        if (v is not Dictionary<string, object?> image) throw Invalid(at + " is not an object");
        var uri = ReadUri(image, at);
        var alt = name == "logo" ? OptString(image, "alt_text", at + ".") ?? "" : "";
        return new TypeImage { Uri = uri, AltText = alt, UriIntegrity = ReadUriIntegrity(image, at) };
    }

    private static string? ReadUriIntegrity(Dictionary<string, object?> m, string at)
    {
        var v = OptString(m, "uri#integrity", at + ".");
        return v == null || Sri.WellFormed(v) ? v : throw Invalid(at + ".uri#integrity is not integrity metadata");
    }

    private static SvgTemplate ReadSvgTemplate(object? value, bool several, string at)
    {
        if (value is not Dictionary<string, object?> m) throw Invalid(at + " is not an object");
        var uri = ReadUri(m, at);
        var integrity = ReadUriIntegrity(m, at);
        if (!m.TryGetValue("properties", out var p))
        {
            if (several) throw Invalid(at + " has no properties, required when there is more than one template");
            return new SvgTemplate { Uri = uri, UriIntegrity = integrity };
        }
        if (p is not Dictionary<string, object?> pm) throw Invalid(at + ".properties is not an object");
        string Property(string name, string a, string b) => !pm.TryGetValue(name, out var v) ? ""
            : v is string s && (s == a || s == b) ? s : throw Invalid($"{at}.properties.{name} is neither {a} nor {b}");
        var properties = new SvgProperties
        {
            Orientation = Property("orientation", "portrait", "landscape"),
            ColorScheme = Property("color_scheme", "light", "dark"),
            Contrast = Property("contrast", "normal", "high"),
        };
        if (properties == new SvgProperties()) throw Invalid(at + ".properties has none of orientation, color_scheme and contrast");
        return new SvgTemplate { Uri = uri, UriIntegrity = integrity, Properties = properties };
    }

    // https with a host, or data: with a comma.
    private static string ReadUri(Dictionary<string, object?> m, string at)
    {
        if (m.GetValueOrDefault("uri") is not string s) throw Invalid(at + ".uri is absent or not a string");
        var u = Url.Parse(s);
        if (u != null && Uris.Valid(s) && (u.IsHttps || (u.Scheme == "data" && u.Opaque?.Contains(',') == true))) return s;
        throw Invalid(at + ".uri is neither an https URL with a host nor a data: URI");
    }

    public List<ClaimEntry> ReadClaims()
    {
        if (!_hasClaims) return [];
        if (_claims is not List<object?> list) throw BadClaims("claims is not an array");
        if (list.Count > MaxClaims) throw BadClaims($"claims has over {MaxClaims} elements");
        return list.Select((e, i) => ReadClaim(e, $"claims[{i}]")).ToList();
    }

    private static ClaimEntry ReadClaim(object? value, string at)
    {
        if (value is not Dictionary<string, object?> m) throw BadClaims(at + " is not an object");
        if (m.GetValueOrDefault("path") is not List<object?> { Count: > 0 } raw) throw BadClaims(at + ".path is absent or not a non-empty array");
        if (raw.Count > MaxPath) throw BadClaims($"{at}.path has over {MaxPath} elements");
        var path = raw.Select(el => el switch
        {
            null or string => el,
            // Go's int is 64 bits: two indexes past int.MaxValue stay two paths. A long only where an int does not hold it.
            JsonNumber n when JsonInt.TryNonNegative(n.Value, out var index, out _) => index <= int.MaxValue ? (object)(int)index : index,
            _ => throw BadClaims(at + ".path holds an element that is not a string, null or a non-negative integer"),
        }).ToList();

        List<ClaimDisplay>? display = null;
        var hasDisplay = m.TryGetValue("display", out var dv);
        if (hasDisplay)
        {
            if (dv is not List<object?> list) throw BadClaims(at + ".display is not an array");
            if (list.Count > MaxDisplay) throw BadClaims($"{at}.display has over {MaxDisplay} elements");
            display = list.Select((e, i) =>
            {
                var da = $"{at}.display[{i}]";
                if (e is not Dictionary<string, object?> dm) throw BadClaims(da + " is not an object");
                if (dm.GetValueOrDefault("locale") is not string locale || !LangTag.WellFormed(locale))
                    throw BadClaims(da + ".locale is absent or not a well-formed language tag");
                if (dm.GetValueOrDefault("label") is not string label) throw BadClaims(da + ".label is absent or not a string");
                var description = !dm.TryGetValue("description", out var d) ? "" : d as string ?? throw BadClaims(da + ".description is not a string");
                return new ClaimDisplay { Locale = locale, Label = label, Description = description };
            }).ToList();
        }
        var mandatory = false;
        var hasMandatory = m.TryGetValue("mandatory", out var mv);
        if (hasMandatory) mandatory = mv as bool? ?? throw BadClaims(at + ".mandatory is not a boolean");
        var sd = "";
        var hasSd = m.TryGetValue("sd", out var sv);
        if (hasSd) sd = sv is "always" or "allowed" or "never" ? (string)sv : throw BadClaims(at + ".sd is not always, allowed or never");
        var svgId = "";
        var hasSvgId = m.TryGetValue("svg_id", out var iv);
        if (hasSvgId)
        {
            svgId = iv is string { Length: > 0 } id && !char.IsAsciiDigit(id[0]) && id.All(c => c == '_' || char.IsAsciiLetterOrDigit(c))
                ? id : throw BadClaims(at + ".svg_id is not alphanumerics and underscores starting with no digit");
        }
        var claim = new ClaimMetadata { Path = path, Display = display, Mandatory = mandatory, Sd = sd, SvgId = svgId };
        return new ClaimEntry(claim, hasDisplay, hasMandatory, hasSd, hasSvgId);
    }

    public static bool UniqueSvgIds(IEnumerable<ClaimEntry> claims)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        return claims.All(c => c.Claim.SvgId == "" || seen.Add(c.Claim.SvgId));
    }

    public static void CheckSvgIds(IEnumerable<ClaimEntry> claims)
    {
        if (!UniqueSvgIds(claims)) throw BadClaims("an svg_id is used by more than one claim");
    }
}

/// <summary>CSS Color Level 3 §4.2.1 RGB values: #RGB, #RRGGBB, rgb(...).</summary>
internal static class CssColor
{
    private static readonly char[] Space = [' ', '\t', '\n', '\r', '\f'];

    public static bool IsRgb(string s)
    {
        if (s.StartsWith('#')) return s.Length is 4 or 7 && s.Skip(1).All(char.IsAsciiHexDigit);
        if (s.Length < 5 || !s.StartsWith("rgb(", StringComparison.OrdinalIgnoreCase) || s[^1] != ')') return false;
        var values = s[4..^1].Split(',').Select(v => v.Trim(Space)).ToArray();
        if (values.Length != 3) return false;
        var percent = values[0].EndsWith('%');
        return values.All(v => v.EndsWith('%') == percent && (percent ? Number(v[..^1]) : Integer(v)));
    }

    private static string Unsigned(string s) => s.Length > 0 && s[0] is '+' or '-' ? s[1..] : s;

    private static bool Integer(string s) => Unsigned(s) is { Length: > 0 } u && u.All(char.IsAsciiDigit);

    private static bool Number(string s)
    {
        var parts = Unsigned(s).Split('.', 2);
        return parts.Length == 1
            ? parts[0].Length > 0 && parts[0].All(char.IsAsciiDigit)
            : parts[0].All(char.IsAsciiDigit) && parts[1].Length > 0 && parts[1].All(char.IsAsciiDigit);
    }
}

/// <summary>Well-formed RFC 5646 §2.1 language tags.</summary>
internal static class LangTag
{
    private static readonly HashSet<string> Irregular =
    [
        "en-gb-oed", "i-ami", "i-bnn", "i-default", "i-enochian", "i-hak", "i-klingon", "i-lux", "i-mingo",
        "i-navajo", "i-pwn", "i-tao", "i-tay", "i-tsu", "sgn-be-fr", "sgn-be-nl", "sgn-ch-de",
    ];

    public static bool WellFormed(string s)
    {
        if (s.Any(c => c != '-' && !char.IsAsciiLetterOrDigit(c))) return false;
        s = s.ToLowerInvariant();
        if (Irregular.Contains(s)) return true;
        var subs = s.Split('-');
        if (subs.Any(t => t.Length is 0 or > 8)) return false;
        var i = 0;
        bool Next(Func<string, bool> ok)
        {
            if (i >= subs.Length || !ok(subs[i])) return false;
            i++;
            return true;
        }
        static bool Alpha(string t) => t.All(char.IsAsciiLetter);
        static bool Digit(string t) => t.All(char.IsAsciiDigit);
        if (subs[0] != "x")
        {
            if (!Next(t => t.Length >= 2 && Alpha(t))) return false;
            if (subs[0].Length <= 3)
                for (var n = 0; n < 3 && Next(t => t.Length == 3 && Alpha(t)); n++) { }
            Next(t => t.Length == 4 && Alpha(t)); // script
            Next(t => t.Length == 2 && Alpha(t) || t.Length == 3 && Digit(t)); // region
            while (Next(t => t.Length >= 5 || t.Length == 4 && char.IsAsciiDigit(t[0]))) { } // variant
            while (i < subs.Length && subs[i].Length == 1 && subs[i] != "x")
            {
                i++;
                if (!Next(t => t.Length >= 2)) return false;
                while (Next(t => t.Length >= 2)) { }
            }
        }
        if (Next(t => t == "x"))
        {
            if (i == subs.Length) return false;
            i = subs.Length;
        }
        return i == subs.Length;
    }
}
