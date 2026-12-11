using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

/// <summary>RFC 3986 syntax on the raw string (Go internal/uri). System.Uri accepts and rewrites far more.</summary>
internal static class Uris
{
    /// <summary>A URI that, with scheme http or https, also has a host.</summary>
    public static bool Check(string s)
    {
        if (!Valid(s)) return false;
        var colon = s.IndexOf(':');
        var scheme = s[..colon];
        if (!scheme.Equals("http", StringComparison.OrdinalIgnoreCase) && !scheme.Equals("https", StringComparison.OrdinalIgnoreCase)) return true;
        var rest = s[(colon + 1)..];
        if (!rest.StartsWith("//", StringComparison.Ordinal)) return false;
        rest = rest[2..];
        var end = rest.IndexOfAny(['/', '?', '#']);
        var authority = end >= 0 ? rest[..end] : rest;
        authority = authority[(authority.IndexOf('@') + 1)..];
        return authority.StartsWith('[') || authority.Split(':')[0] != "";
    }

    /// <summary>RFC 7519 §2: any string; one holding ":" must be a URI.</summary>
    public static bool StringOrUri(string s) => !s.Contains(':') || Valid(s);

    public static bool Valid(string s)
    {
        if (Cut(ref s, '#') is { } fragment && !Chars(fragment, ":@/?")) return false;
        if (Cut(ref s, '?') is { } query && !Chars(query, ":@/?")) return false;
        var path = Cut(ref s, ':');
        if (path == null || s.Length == 0 || !char.IsAsciiLetter(s[0]) || s.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('+' or '-' or '.')))
            return false;
        if (path.StartsWith("//", StringComparison.Ordinal))
        {
            var authority = path[2..];
            path = Cut(ref authority, '/') ?? "";
            if (!Authority(authority)) return false;
        }
        return Chars(path, ":@/");
    }

    // s keeps the part before the first sep; returns the part after it, null when there is none.
    private static string? Cut(ref string s, char sep)
    {
        var i = s.IndexOf(sep);
        if (i < 0) return null;
        var after = s[(i + 1)..];
        s = s[..i];
        return after;
    }

    private static bool Authority(string s)
    {
        var at = s.IndexOf('@');
        if (at >= 0)
        {
            if (!Chars(s[..at], ":")) return false;
            s = s[(at + 1)..];
        }
        var host = s;
        var port = "";
        if (s.StartsWith('['))
        {
            var close = s.IndexOf(']');
            if (close < 0 || !IpLiteral(s[1..close])) return false;
            host = "";
            var after = s[(close + 1)..];
            if (after != "")
            {
                if (after[0] != ':') return false;
                port = after[1..];
            }
        }
        else
        {
            port = Cut(ref host, ':') ?? "";
        }
        return port.All(char.IsAsciiDigit) && Chars(host, "");
    }

    private static bool IpLiteral(string s)
    {
        if (s.Length > 0 && s[0] is 'v' or 'V')
        {
            var hex = s[1..];
            var tail = Cut(ref hex, '.');
            return tail is { Length: > 0 } && hex.Length > 0 && !tail.Contains('%') && Chars(tail, ":") && hex.All(char.IsAsciiHexDigit);
        }
        return IsIPv6(s) && !s.Contains('%');
    }

    /// <summary>
    /// Go netip.ParseAddr(s).Is6(): the text form of RFC 4291 as netip reads it, a zone after "%" included. Groups of
    /// 1 to 4 hex digits, one "::" standing for at least one group, and an IPv4 tail with no leading zero in an octet.
    /// IPAddress.TryParse is looser on each.
    /// </summary>
    public static bool IsIPv6(string s)
    {
        // ParseAddr reads what the first of "." ":" and "%" says it is.
        var first = s.IndexOfAny(['.', ':', '%']);
        if (first < 0 || s[first] != ':') return false;
        var zone = s.IndexOf('%');
        var address = zone >= 0 ? s[..zone] : s;
        if (zone >= 0 && zone == s.Length - 1) return false;
        var groups = 0;
        var ellipsis = false;
        var rest = address;
        if (rest.StartsWith("::", StringComparison.Ordinal))
        {
            ellipsis = true;
            rest = rest[2..];
            if (rest == "") return true;
        }
        while (groups < 8)
        {
            var n = 0;
            while (n < rest.Length && char.IsAsciiHexDigit(rest[n])) n++;
            if (n is 0 or > 4) return false;
            // An embedded IPv4 takes the place of the last two groups.
            if (n < rest.Length && rest[n] == '.')
            {
                if (!ellipsis && groups != 6) return false;
                if (groups + 2 > 8 || !IPv4Fields(rest)) return false;
                groups += 2;
                rest = "";
                break;
            }
            groups++;
            rest = rest[n..];
            if (rest == "") break;
            if (rest[0] != ':' || rest.Length == 1) return false;
            rest = rest[1..];
            if (rest[0] == ':')
            {
                if (ellipsis) return false;
                ellipsis = true;
                rest = rest[1..];
                if (rest == "") break;
            }
        }
        if (rest != "") return false;
        return groups < 8 ? ellipsis : !ellipsis;
    }

    // Go netip parseIPv4Fields: four decimal fields of at most 255, none with a leading zero.
    private static bool IPv4Fields(string s)
    {
        var fields = s.Split('.');
        return fields.Length == 4 && fields.All(f => f.Length is >= 1 and <= 3 && f.All(char.IsAsciiDigit)
            && (f.Length == 1 || f[0] != '0') && int.Parse(f) <= 255);
    }

    private static bool Chars(string s, string extra)
    {
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (c == '%')
            {
                if (i + 2 >= s.Length || !char.IsAsciiHexDigit(s[i + 1]) || !char.IsAsciiHexDigit(s[i + 2])) return false;
                i += 2;
            }
            else if (!char.IsAsciiLetterOrDigit(c) && "-._~!$&'()*+,;=".IndexOf(c) < 0 && extra.IndexOf(c) < 0) return false;
        }
        return true;
    }
}

/// <summary>The parts of a URL the way Go's url.Parse reads them: the retrieval rules are decided on these.</summary>
internal sealed record Url(string Scheme, bool HasUserInfo, string Host, string Port, string Path, string? Opaque)
{
    public bool IsHttps => Scheme == "https" && Host != "" && !HasUserInfo;

    /// <summary>The port, the scheme's default when absent.</summary>
    public string EffectivePort => Port != "" ? Port : Scheme == "http" ? "80" : "443";

    public static Url? Parse(string s)
    {
        if (s.Any(c => c < 0x20 || c == 0x7f)) return null;
        var cut = s.IndexOf('#');
        if (cut >= 0)
        {
            if (!EscapesWellFormed(s[(cut + 1)..])) return null;
            s = s[..cut];
        }
        var colon = s.IndexOf(':');
        if (colon <= 0 || !char.IsAsciiLetter(s[0]) || s[..colon].Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('+' or '-' or '.')))
            return null;
        var scheme = s[..colon].ToLowerInvariant();
        var rest = s[(colon + 1)..];
        cut = rest.IndexOf('?');
        if (cut >= 0) rest = rest[..cut]; // Go keeps the query raw
        if (!rest.StartsWith('/')) return new Url(scheme, false, "", "", "", rest);
        if (!EscapesWellFormed(rest)) return null;
        if (!rest.StartsWith("//", StringComparison.Ordinal)) return new Url(scheme, false, "", "", rest, null);
        rest = rest[2..];
        var slash = rest.IndexOf('/');
        var authority = slash >= 0 ? rest[..slash] : rest;
        var path = slash >= 0 ? rest[slash..] : "";
        var at = authority.LastIndexOf('@');
        authority = authority[(at + 1)..];
        string host, port = "";
        if (authority.StartsWith('['))
        {
            var close = authority.LastIndexOf(']');
            if (close < 0) return null;
            host = authority[1..close];
            var after = authority[(close + 1)..];
            if (after != "")
            {
                if (after[0] != ':') return null;
                port = after[1..];
            }
            if (!Uris.IsIPv6(host)) return null;
        }
        else
        {
            var sep = authority.IndexOf(':');
            host = sep >= 0 ? authority[..sep] : authority;
            if (sep >= 0) port = authority[(sep + 1)..];
            // Go url.Parse leaves " < > and ] in a host.
            if (host.Any(c => c is ' ' or '\\' or '^' or '`' or '{' or '|' or '}' or '[')) return null;
        }
        if (!port.All(char.IsAsciiDigit)) return null;
        var decoded = DecodeHost(host);
        return decoded == null ? null : new Url(scheme, at >= 0, decoded, port, path, null);
    }

    public static bool EscapesWellFormed(string s)
    {
        for (var i = s.IndexOf('%'); i >= 0; i = s.IndexOf('%', i + 3))
            if (i + 2 >= s.Length || !char.IsAsciiHexDigit(s[i + 1]) || !char.IsAsciiHexDigit(s[i + 2])) return false;
        return true;
    }

    // Go url.Parse: in a host, %XX may only spell a byte of a non-ASCII character (or %25 before a zone).
    private static string? DecodeHost(string host)
    {
        if (!host.Contains('%')) return host;
        var bytes = new List<byte>();
        for (var i = 0; i < host.Length; i++)
        {
            if (host[i] != '%')
            {
                bytes.AddRange(Encoding.UTF8.GetBytes(host.Substring(i, 1)));
                continue;
            }
            if (i + 2 >= host.Length || !char.IsAsciiHexDigit(host[i + 1]) || !char.IsAsciiHexDigit(host[i + 2])) return null;
            var b = Convert.ToByte(host.Substring(i + 1, 2), 16);
            if (b < 0x80 && b != '%') return null;
            bytes.Add(b);
            i += 2;
        }
        return Encoding.UTF8.GetString(bytes.ToArray());
    }
}

/// <summary>W3C Subresource Integrity metadata (Go internal/sri).</summary>
internal static class Sri
{
    // Strongest first.
    private static readonly (string Name, Func<byte[], byte[]> Sum)[] Algs =
        [("sha512", SHA512.HashData), ("sha384", SHA384.HashData), ("sha256", SHA256.HashData)];

    private static string[] Tokens(string s) => s.Split(new[] { ' ', '\t', '\n', '\f', '\r' }, StringSplitOptions.RemoveEmptyEntries);

    public static bool WellFormed(string integrity) => Tokens(integrity).All(t => ParseToken(t).Alg >= 0);

    /// <summary>Null when data matches, else why not.</summary>
    public static string? Check(byte[] data, string integrity)
    {
        if (!WellFormed(integrity)) return "integrity metadata is not well formed: each token is sha256-, sha384- or sha512- and base64";
        var tokens = Tokens(integrity).Select(ParseToken).ToList();
        if (tokens.Count == 0) return "integrity metadata holds no sha256, sha384 or sha512 hash expression";
        var strongest = tokens.Min(t => t.Alg);
        var sum = Algs[strongest].Sum(data);
        // A digest that does not decode matches nothing but still outranks weaker algorithms.
        return tokens.Any(t => t.Alg == strongest && Decode(t.Value) is { } d && sum.AsSpan().SequenceEqual(d))
            ? null
            : $"the document does not match its {Algs[strongest].Name} integrity metadata";
    }

    private static byte[]? Decode(string value)
    {
        var body = value.TrimEnd('=');
        if (body.Length % 4 == 1) return null;
        return Convert.FromBase64String(body.PadRight((body.Length + 3) / 4 * 4, '='));
    }

    private static (int Alg, string Value) ParseToken(string token)
    {
        var q = token.IndexOf('?');
        if (q >= 0)
        {
            if (token.AsSpan(q + 1).ContainsAnyExceptInRange('\x21', '\x7e')) return (-1, "");
            token = token[..q];
        }
        var dash = token.IndexOf('-');
        if (dash < 0) return (-1, "");
        var (name, value) = (token[..dash], token[(dash + 1)..]);
        var body = value.TrimEnd('=');
        if (body.Length == 0 || value.Length - body.Length > 2 || body.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('+' or '/')))
            return (-1, "");
        var alg = Array.FindIndex(Algs, a => name.Equals(a.Name, StringComparison.OrdinalIgnoreCase));
        return (alg, value);
    }
}

/// <summary>A JSON number read by value as a non-negative integer, with no rounding (Go internal/jsonint).</summary>
internal static class JsonInt
{
    /// <summary>False when not a non-negative integer; tooLarge when it is one that a long cannot hold.</summary>
    public static bool TryNonNegative(string number, out long value, out bool tooLarge)
    {
        value = 0;
        tooLarge = false;
        var s = number;
        var negative = s.StartsWith('-');
        if (negative) s = s[1..];
        var i = Digits(s, 0);
        if (i == 0 || (s[0] == '0' && i > 1)) return false;
        var whole = s[..i];
        var fraction = "";
        if (i < s.Length && s[i] == '.')
        {
            var j = Digits(s, i + 1);
            if (j == i + 1) return false;
            fraction = s[(i + 1)..j];
            i = j;
        }
        long exponent = 0;
        if (i < s.Length && s[i] is 'e' or 'E')
        {
            i++;
            var negativeExponent = i < s.Length && s[i] == '-';
            if (i < s.Length && s[i] is '-' or '+') i++;
            var j = Digits(s, i);
            if (j == i) return false;
            for (; i < j; i++)
                if (exponent < 1L << 40) exponent = exponent * 10 + (s[i] - '0');
            if (negativeExponent) exponent = -exponent;
        }
        if (i != s.Length) return false;
        var all = whole + fraction;
        var significant = all.Trim('0');
        if (significant == "") return true; // 0, -0, 0.0e9
        if (negative) return false;
        var shift = exponent - fraction.Length + (all.Length - all.TrimEnd('0').Length);
        if (shift < 0) return false;
        if (significant.Length + shift > 19 || !long.TryParse(significant + new string('0', (int)shift), out value))
        {
            value = 0;
            tooLarge = true;
            return false;
        }
        return true;
    }

    private static int Digits(string s, int i)
    {
        while (i < s.Length && char.IsAsciiDigit(s[i])) i++;
        return i;
    }
}
