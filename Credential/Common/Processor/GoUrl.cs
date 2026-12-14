using System.Text;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Processor;

/// <summary>
/// Go 1.26 net/url as json-gold uses it (Parse, ResolveReference, String). A Go string is its UTF-8 bytes, so here a
/// string holds one byte per char (<see cref="ToBytes"/>, <see cref="FromBytes"/>). The host rule for several colons
/// is the one of a module that sets go below 1.26 (GODEBUG urlstrictcolons=0), as the Go SDK's own go.mod does.
/// </summary>
internal sealed class GoUrl
{
    private enum Mode { Path, PathSegment, Host, Zone, UserPassword, QueryComponent, Fragment }

    public string Scheme = "", Opaque = "", Host = "", Path = "", Fragment = "", RawQuery = "", RawPath = "", RawFragment = "";
    public bool HasUser;
    public string UserName = "";
    public string? Password;
    public bool ForceQuery, OmitHost;

    internal static string ToBytes(string s) => Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(s));

    internal static string FromBytes(string s) => Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(s));

    /// <summary>url.Parse; null where Go returns an error.</summary>
    public static GoUrl? Parse(string raw)
    {
        var hash = raw.IndexOf('#');
        var head = hash < 0 ? raw : raw[..hash];
        var url = ParseHead(head);
        if (url == null) return null;
        var fragment = hash < 0 ? "" : raw[(hash + 1)..];
        return fragment == "" || url.SetFragment(fragment) ? url : null;
    }

    public bool IsAbs => Scheme != "";

    private static GoUrl? ParseHead(string raw)
    {
        if (raw.Any(c => c < ' ' || c == 0x7f)) return null;
        var url = new GoUrl();
        if (raw == "*")
        {
            url.Path = "*";
            return url;
        }
        if (!GetScheme(raw, out var scheme, out var rest)) return null;
        url.Scheme = scheme.ToLowerInvariant();

        if (rest.EndsWith('?') && rest.Count(c => c == '?') == 1)
        {
            url.ForceQuery = true;
            rest = rest[..^1];
        }
        else
        {
            var q = rest.IndexOf('?');
            if (q >= 0)
            {
                url.RawQuery = rest[(q + 1)..];
                rest = rest[..q];
            }
        }

        if (!rest.StartsWith('/'))
        {
            if (url.Scheme != "")
            {
                url.Opaque = rest; // a rootless path is opaque
                return url;
            }
            var slash = rest.IndexOf('/');
            if ((slash < 0 ? rest : rest[..slash]).Contains(':')) return null;
        }

        if ((url.Scheme != "" || !rest.StartsWith("///", StringComparison.Ordinal)) && rest.StartsWith("//", StringComparison.Ordinal))
        {
            var authority = rest[2..];
            rest = "";
            var slash = authority.IndexOf('/');
            if (slash >= 0)
            {
                rest = authority[slash..];
                authority = authority[..slash];
            }
            if (!url.ParseAuthority(authority)) return null;
        }
        else if (url.Scheme != "" && rest.StartsWith('/'))
        {
            url.OmitHost = true;
        }
        return url.SetPath(rest) ? url : null;
    }

    private static bool GetScheme(string raw, out string scheme, out string path)
    {
        scheme = "";
        path = raw;
        for (var i = 0; i < raw.Length; i++)
        {
            var c = raw[i];
            if (c is >= 'a' and <= 'z' or >= 'A' and <= 'Z') continue;
            if (c is >= '0' and <= '9' or '+' or '-' or '.')
            {
                if (i == 0) return true;
                continue;
            }
            if (c == ':')
            {
                if (i == 0) return false;
                scheme = raw[..i];
                path = raw[(i + 1)..];
                return true;
            }
            return true;
        }
        return true;
    }

    private bool ParseAuthority(string authority)
    {
        var at = authority.LastIndexOf('@');
        var host = ParseHost(Scheme, at < 0 ? authority : authority[(at + 1)..]);
        if (host == null) return false;
        Host = host;
        if (at < 0) return true;
        var info = authority[..at];
        if (!info.All(c => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9'
                or '-' or '.' or '_' or ':' or '~' or '!' or '$' or '&' or '\'' or '(' or ')' or '*' or '+' or ',' or ';' or '=' or '%' or '@'))
            return false;
        var colon = info.IndexOf(':');
        var name = Unescape(colon < 0 ? info : info[..colon], Mode.UserPassword);
        if (name == null) return false;
        HasUser = true;
        UserName = name;
        if (colon >= 0)
        {
            Password = Unescape(info[(colon + 1)..], Mode.UserPassword);
            if (Password == null) return false;
        }
        return true;
    }

    private static string? ParseHost(string scheme, string host)
    {
        var open = host.LastIndexOf('[');
        if (open >= 0)
        {
            var close = host.LastIndexOf(']');
            if (close < 0) return null;
            var colonPort = host[(close + 1)..];
            if (!ValidOptionalPort(colonPort)) return null;
            var port = Unescape(colonPort, Mode.Host);
            if (port == null) return null;
            var name = host[(open + 1)..close];
            string? literal;
            var zone = name.IndexOf("%25", StringComparison.Ordinal);
            if (zone >= 0)
            {
                var first = Unescape(name[..zone], Mode.Host);
                var second = Unescape(name[zone..], Mode.Zone);
                literal = first == null || second == null ? null : first + second;
            }
            else
            {
                literal = Unescape(name, Mode.Host);
            }
            // Only an IPv6 address may sit in brackets: netip.ParseAddr must succeed and not give an IPv4 one.
            if (literal == null || !IsIPv6(literal)) return null;
            return "[" + literal + "]" + port;
        }
        var colon = host.LastIndexOf(':');
        if (colon >= 0 && !ValidOptionalPort(host[colon..])) return null;
        return Unescape(host, Mode.Host);
    }

    private static bool ValidOptionalPort(string port) => port == "" || port[0] == ':' && port.Skip(1).All(c => c is >= '0' and <= '9');

    // netip.ParseAddr: only the case that makes an IPv6 address (the first of '.', ':' and '%' is a colon).
    private static bool IsIPv6(string s)
    {
        foreach (var c in s)
        {
            if (c == ':') return ParseIPv6(s);
            if (c is '.' or '%') return false;
        }
        return false;
    }

    private static bool ParseIPv6(string input)
    {
        var s = input;
        var zone = "";
        var pct = s.IndexOf('%');
        if (pct >= 0)
        {
            zone = s[(pct + 1)..];
            s = s[..pct];
            if (zone == "") return false;
        }
        var ellipsis = -1;
        if (s.Length >= 2 && s[0] == ':' && s[1] == ':')
        {
            ellipsis = 0;
            s = s[2..];
            if (s.Length == 0) return true;
        }
        var i = 0;
        while (i < 16)
        {
            var off = 0;
            uint acc = 0;
            for (; off < s.Length; off++)
            {
                var c = s[off];
                if (c is >= '0' and <= '9') acc = (acc << 4) + (uint)(c - '0');
                else if (c is >= 'a' and <= 'f') acc = (acc << 4) + (uint)(c - 'a' + 10);
                else if (c is >= 'A' and <= 'F') acc = (acc << 4) + (uint)(c - 'A' + 10);
                else break;
                if (off > 3 || acc > 0xffff) return false;
            }
            if (off == 0) return false;
            if (off < s.Length && s[off] == '.')
            {
                if (ellipsis < 0 && i != 12 || i + 4 > 16) return false;
                var end = input.Length - (zone.Length > 0 ? zone.Length + 1 : 0);
                if (!ParseIPv4Fields(input[(end - s.Length)..end])) return false;
                s = "";
                i += 4;
                break;
            }
            i += 2;
            s = s[off..];
            if (s.Length == 0) break;
            if (s[0] != ':' || s.Length == 1) return false;
            s = s[1..];
            if (s[0] == ':')
            {
                if (ellipsis >= 0) return false;
                ellipsis = i;
                s = s[1..];
                if (s.Length == 0) break;
            }
        }
        if (s.Length != 0) return false;
        return i < 16 ? ellipsis >= 0 : ellipsis < 0;
    }

    private static bool ParseIPv4Fields(string s)
    {
        int val = 0, pos = 0, digits = 0;
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] is >= '0' and <= '9')
            {
                if (digits == 1 && val == 0) return false;
                val = val * 10 + s[i] - '0';
                digits++;
                if (val > 255) return false;
            }
            else if (s[i] == '.')
            {
                if (i == 0 || i == s.Length - 1 || s[i - 1] == '.' || pos == 3) return false;
                pos++;
                val = 0;
                digits = 0;
            }
            else
            {
                return false;
            }
        }
        return pos >= 3;
    }

    private bool SetPath(string p)
    {
        var path = Unescape(p, Mode.Path);
        if (path == null) return false;
        Path = path;
        RawPath = p == Escape(path, Mode.Path) ? "" : p;
        return true;
    }

    private bool SetFragment(string f)
    {
        var fragment = Unescape(f, Mode.Fragment);
        if (fragment == null) return false;
        Fragment = fragment;
        RawFragment = f == Escape(fragment, Mode.Fragment) ? "" : f;
        return true;
    }

    public string EscapedPath()
    {
        if (RawPath != "" && ValidEncoded(RawPath, Mode.Path) && Unescape(RawPath, Mode.Path) == Path) return RawPath;
        return Path == "*" ? "*" : Escape(Path, Mode.Path);
    }

    private string EscapedFragment() =>
        RawFragment != "" && ValidEncoded(RawFragment, Mode.Fragment) && Unescape(RawFragment, Mode.Fragment) == Fragment
            ? RawFragment
            : Escape(Fragment, Mode.Fragment);

    private static bool ValidEncoded(string s, Mode mode) =>
        s.All(c => c is '!' or '$' or '&' or '\'' or '(' or ')' or '*' or '+' or ',' or ';' or '=' or ':' or '@' or '[' or ']' or '%'
            || !ShouldEscape(c, mode));

    /// <summary>URL.String.</summary>
    public override string ToString()
    {
        var buf = new StringBuilder();
        if (Scheme != "") buf.Append(Scheme).Append(':');
        if (Opaque != "")
        {
            buf.Append(Opaque);
        }
        else
        {
            if ((Scheme != "" || Host != "" || HasUser) && !(OmitHost && Host == "" && !HasUser))
            {
                if (Host != "" || Path != "" || HasUser) buf.Append("//");
                if (HasUser)
                {
                    buf.Append(Escape(UserName, Mode.UserPassword));
                    if (Password != null) buf.Append(':').Append(Escape(Password, Mode.UserPassword));
                    buf.Append('@');
                }
                if (Host != "") buf.Append(Escape(Host, Mode.Host));
            }
            var path = EscapedPath();
            if (path != "" && path[0] != '/' && Host != "") buf.Append('/');
            if (buf.Length == 0)
            {
                var slash = path.IndexOf('/');
                if ((slash < 0 ? path : path[..slash]).Contains(':')) buf.Append("./");
            }
            buf.Append(path);
        }
        if (ForceQuery || RawQuery != "") buf.Append('?').Append(RawQuery);
        if (Fragment != "") buf.Append('#').Append(EscapedFragment());
        return buf.ToString();
    }

    /// <summary>URL.ResolveReference on this base.</summary>
    public GoUrl ResolveReference(GoUrl reference)
    {
        var url = (GoUrl)reference.MemberwiseClone();
        if (reference.Scheme == "") url.Scheme = Scheme;
        if (reference.Scheme != "" || reference.Host != "" || reference.HasUser)
        {
            url.SetPath(ResolvePath(reference.EscapedPath(), ""));
            return url;
        }
        if (reference.Opaque != "")
        {
            url.ClearAuthority();
            return url;
        }
        if (reference.Path == "" && !reference.ForceQuery && reference.RawQuery == "")
        {
            url.RawQuery = RawQuery;
            if (reference.Fragment == "")
            {
                url.Fragment = Fragment;
                url.RawFragment = RawFragment;
            }
        }
        if (reference.Path == "" && Opaque != "")
        {
            url.Opaque = Opaque;
            url.ClearAuthority();
            return url;
        }
        url.Host = Host;
        url.HasUser = HasUser;
        url.UserName = UserName;
        url.Password = Password;
        url.SetPath(ResolvePath(EscapedPath(), reference.EscapedPath()));
        return url;
    }

    private void ClearAuthority()
    {
        HasUser = false;
        UserName = "";
        Password = null;
        Host = "";
        Path = "";
    }

    private static string ResolvePath(string basePath, string reference)
    {
        var full = reference == "" ? basePath : reference[0] != '/' ? basePath[..(basePath.LastIndexOf('/') + 1)] + reference : reference;
        if (full == "") return "";
        var dst = new StringBuilder("/");
        var first = true;
        var remaining = full;
        string elem;
        bool found;
        do
        {
            var slash = remaining.IndexOf('/');
            found = slash >= 0;
            elem = found ? remaining[..slash] : remaining;
            remaining = found ? remaining[(slash + 1)..] : "";
            if (elem == ".")
            {
                first = false;
                continue;
            }
            if (elem == "..")
            {
                var kept = dst.ToString(1, dst.Length - 1);
                var index = kept.LastIndexOf('/');
                dst.Clear().Append('/');
                if (index < 0) first = true;
                else dst.Append(kept, 0, index);
            }
            else
            {
                if (!first) dst.Append('/');
                dst.Append(elem);
                first = false;
            }
        } while (found);
        if (elem is "." or "..") dst.Append('/');
        return dst.Length > 1 && dst[1] == '/' ? dst.ToString(1, dst.Length - 1) : dst.ToString();
    }

    private static bool ShouldEscape(char c, Mode mode)
    {
        if (c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9') return false;
        if (mode is Mode.Host or Mode.Zone && c is '!' or '$' or '&' or '\'' or '(' or ')' or '*' or '+' or ',' or ';' or '=' or ':' or '[' or ']' or '<' or '>' or '"')
            return false;
        switch (c)
        {
            case '-' or '_' or '.' or '~':
                return false;
            case '$' or '&' or '+' or ',' or '/' or ':' or ';' or '=' or '?' or '@':
                switch (mode)
                {
                    case Mode.Path: return c == '?';
                    case Mode.PathSegment: return c is '/' or ';' or ',' or '?';
                    case Mode.UserPassword: return c is '@' or '/' or '?' or ':';
                    case Mode.QueryComponent: return true;
                    case Mode.Fragment: return false;
                }
                break;
        }
        if (mode == Mode.Fragment && c is '!' or '(' or ')' or '*') return false;
        return true;
    }

    private static bool IsHex(char c) => c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F';

    private static int Unhex(char c) => 9 * (c >> 6) + (c & 15);

    // null where Go returns an error.
    private static string? Unescape(string s, Mode mode)
    {
        var escapes = 0;
        for (var i = 0; i < s.Length;)
        {
            if (s[i] == '%')
            {
                escapes++;
                if (i + 2 >= s.Length || !IsHex(s[i + 1]) || !IsHex(s[i + 2])) return null;
                if (mode == Mode.Host && Unhex(s[i + 1]) < 8 && s.AsSpan(i, 3) is not "%25") return null;
                if (mode == Mode.Zone)
                {
                    var v = (char)(Unhex(s[i + 1]) << 4 | Unhex(s[i + 2]));
                    if (s.AsSpan(i, 3) is not "%25" && v != ' ' && ShouldEscape(v, Mode.Host)) return null;
                }
                i += 3;
            }
            else
            {
                if (mode is Mode.Host or Mode.Zone && s[i] < 0x80 && ShouldEscape(s[i], mode)) return null;
                i++;
            }
        }
        if (escapes == 0) return s;
        var t = new StringBuilder();
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '%')
            {
                t.Append((char)(Unhex(s[i + 1]) << 4 | Unhex(s[i + 2])));
                i += 2;
            }
            else
            {
                t.Append(s[i]);
            }
        }
        return t.ToString();
    }

    private static string Escape(string s, Mode mode)
    {
        var t = new StringBuilder();
        foreach (var c in s)
        {
            if (ShouldEscape(c, mode)) t.Append('%').Append("0123456789ABCDEF"[c >> 4]).Append("0123456789ABCDEF"[c & 15]);
            else t.Append(c);
        }
        return t.ToString();
    }
}
