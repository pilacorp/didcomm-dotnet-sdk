using System.Globalization;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Schema;

/// <summary>
/// Go net/url (Parse, String, ResolveReference) as gojsonreference uses it, so that two references are the same
/// reference exactly when Go says so. Go strings are bytes: every member here holds one byte per char (UTF-8 of the
/// text), and <see cref="ToString"/> turns the bytes back into text.
/// </summary>
internal sealed class GoUrl
{
    private string Scheme = "", Opaque = "", Host = "", Path = "", RawPath = "", RawQuery = "", Fragment = "", RawFragment = "";
    private string? UserName, Password;
    private bool ForceQuery, OmitHost;

    [Flags]
    private enum Mode { Path = 1, PathSegment = 2, Host = 4, Zone = 8, UserPassword = 16, QueryComponent = 32, Fragment = 64 }

    public static readonly GoUrl Empty = new();

    private bool HasUser => UserName != null;

    /// <summary>gojsonreference HasFullUrl, HasFileScheme and HasFullFilePath: what the loader can fetch (Unix paths).</summary>
    public bool IsCanonical => Scheme == "file" ? Path.StartsWith('/') : Scheme != "" && Host != "";

    /// <summary>What the fragment says, as a JSON pointer: null when it is not one (gojsonreference ignores that).</summary>
    public string? Pointer => Fragment == "" || Fragment[0] == '/' ? Text(Fragment) : null;

    public GoUrl WithoutFragment()
    {
        var copy = (GoUrl)MemberwiseClone();
        copy.Fragment = "";
        return copy;
    }

    /// <summary>url.Parse: throws FormatException where Go returns an error.</summary>
    public static GoUrl Parse(string text)
    {
        var raw = Bytes(text);
        var hash = raw.IndexOf('#');
        var url = ParseCore(hash < 0 ? raw : raw[..hash]);
        if (hash >= 0 && hash < raw.Length - 1) url.SetFragment(raw[(hash + 1)..]);
        return url;
    }

    /// <summary>gojsonreference Inherits: this reference's URL (without its fragment) resolved against the child.</summary>
    public GoUrl Inherits(GoUrl child) => Parse(WithoutFragment().Resolve(child).ToString());

    /// <summary>The reference as Go prints it: scheme in lower case, an empty fragment dropped.</summary>
    public override string ToString() => Text(Render());

    private static GoUrl ParseCore(string raw)
    {
        if (raw.Any(c => c < ' ' || c == 0x7f)) throw new FormatException("invalid control character in URL");
        var url = new GoUrl();
        if (raw == "*")
        {
            url.Path = "*";
            return url;
        }
        var rest = raw;
        for (var i = 0; i < raw.Length; i++)
        {
            var c = raw[i];
            if (c is >= 'a' and <= 'z' or >= 'A' and <= 'Z') continue;
            if (c is >= '0' and <= '9' or '+' or '-' or '.')
            {
                if (i == 0) break;
                continue;
            }
            if (c == ':')
            {
                if (i == 0) throw new FormatException("missing protocol scheme");
                url.Scheme = raw[..i].ToLowerInvariant();
                rest = raw[(i + 1)..];
            }
            break;
        }
        if (rest.EndsWith('?') && rest.Count(c => c == '?') == 1)
        {
            url.ForceQuery = true;
            rest = rest[..^1];
        }
        else if (rest.IndexOf('?') is var q and >= 0)
        {
            url.RawQuery = rest[(q + 1)..];
            rest = rest[..q];
        }
        if (!rest.StartsWith('/'))
        {
            if (url.Scheme != "")
            {
                url.Opaque = rest;
                return url;
            }
            if (rest.Split('/')[0].Contains(':')) throw new FormatException("first path segment in URL cannot contain colon");
        }
        if ((url.Scheme != "" || !rest.StartsWith("///", StringComparison.Ordinal)) && rest.StartsWith("//", StringComparison.Ordinal))
        {
            var authority = rest[2..];
            rest = "";
            if (authority.IndexOf('/') is var slash and >= 0)
            {
                rest = authority[slash..];
                authority = authority[..slash];
            }
            url.ParseAuthority(authority);
        }
        else if (url.Scheme != "" && rest.StartsWith('/'))
        {
            url.OmitHost = true;
        }
        url.SetPath(rest);
        return url;
    }

    private void ParseAuthority(string authority)
    {
        var at = authority.LastIndexOf('@');
        Host = ParseHost(at < 0 ? authority : authority[(at + 1)..]);
        if (at < 0) return;
        var userinfo = authority[..at];
        if (!userinfo.All(c => char.IsAsciiLetterOrDigit(c) || "-._:~!$&'()*+,;=%@".Contains(c)))
            throw new FormatException("invalid userinfo");
        var colon = userinfo.IndexOf(':');
        UserName = Unescape(colon < 0 ? userinfo : userinfo[..colon], Mode.UserPassword);
        if (colon >= 0) Password = Unescape(userinfo[(colon + 1)..], Mode.UserPassword);
    }

    private static string ParseHost(string host)
    {
        if (host.LastIndexOf('[') is var open and >= 0)
        {
            var close = host.LastIndexOf(']');
            if (close < 0) throw new FormatException("missing ']' in host");
            var colonPort = host[(close + 1)..];
            if (!ValidOptionalPort(colonPort)) throw new FormatException("invalid port after host");
            var hostname = host[(open + 1)..close];
            var zone = hostname.IndexOf("%25", StringComparison.Ordinal);
            var unescaped = zone >= 0
                ? Unescape(hostname[..zone], Mode.Host) + Unescape(hostname[zone..], Mode.Zone)
                : Unescape(hostname, Mode.Host);
            if (!Uris.IsIPv6(Text(unescaped))) throw new FormatException("invalid host");
            return "[" + unescaped + "]" + Unescape(colonPort, Mode.Host);
        }
        if (host.IndexOf(':') is var first and >= 0 && !ValidOptionalPort(host[first..])) throw new FormatException("invalid port after host");
        return Unescape(host, Mode.Host);
    }

    private static bool ValidOptionalPort(string port) => port == "" || (port[0] == ':' && port[1..].All(char.IsAsciiDigit));

    private void SetPath(string p)
    {
        Path = Unescape(p, Mode.Path);
        RawPath = p == Escape(Path, Mode.Path) ? "" : p;
    }

    private void SetFragment(string f)
    {
        Fragment = Unescape(f, Mode.Fragment);
        RawFragment = f == Escape(Fragment, Mode.Fragment) ? "" : f;
    }

    private string EscapedPath()
    {
        if (RawPath != "" && ValidEncoded(RawPath, Mode.Path) && TryUnescape(RawPath, Mode.Path) == Path) return RawPath;
        return Path == "*" ? "*" : Escape(Path, Mode.Path);
    }

    private string EscapedFragment() =>
        RawFragment != "" && ValidEncoded(RawFragment, Mode.Fragment) && TryUnescape(RawFragment, Mode.Fragment) == Fragment
            ? RawFragment
            : Escape(Fragment, Mode.Fragment);

    private string Render()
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
                    buf.Append(Escape(UserName!, Mode.UserPassword));
                    if (Password != null) buf.Append(':').Append(Escape(Password, Mode.UserPassword));
                    buf.Append('@');
                }
                if (Host != "") buf.Append(Escape(Host, Mode.Host));
            }
            var path = EscapedPath();
            if (path != "" && path[0] != '/' && Host != "") buf.Append('/');
            if (buf.Length == 0 && path.Split('/')[0].Contains(':')) buf.Append("./");
            buf.Append(path);
        }
        if (ForceQuery || RawQuery != "") buf.Append('?').Append(RawQuery);
        if (Fragment != "") buf.Append('#').Append(EscapedFragment());
        return buf.ToString();
    }

    private GoUrl Resolve(GoUrl reference)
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
            (url.UserName, url.Password, url.Host, url.Path) = (null, null, "", "");
            return url;
        }
        if (reference.Path == "" && !reference.ForceQuery && reference.RawQuery == "")
        {
            url.RawQuery = RawQuery;
            if (reference.Fragment == "") (url.Fragment, url.RawFragment) = (Fragment, RawFragment);
        }
        if (reference.Path == "" && Opaque != "")
        {
            url.Opaque = Opaque;
            (url.UserName, url.Password, url.Host, url.Path) = (null, null, "", "");
            return url;
        }
        url.Host = Host;
        (url.UserName, url.Password) = (UserName, Password);
        url.SetPath(ResolvePath(EscapedPath(), reference.EscapedPath()));
        return url;
    }

    private static string ResolvePath(string basePath, string reference)
    {
        var full = reference == "" ? basePath : reference[0] != '/' ? basePath[..(basePath.LastIndexOf('/') + 1)] + reference : reference;
        if (full == "") return "";
        var dst = new StringBuilder("/");
        var first = true;
        var remaining = full;
        string element;
        bool found;
        do
        {
            var cut = remaining.IndexOf('/');
            found = cut >= 0;
            (element, remaining) = found ? (remaining[..cut], remaining[(cut + 1)..]) : (remaining, "");
            if (element == ".")
            {
                first = false;
            }
            else if (element == "..")
            {
                var kept = dst.ToString()[1..];
                var index = kept.LastIndexOf('/');
                dst.Clear().Append('/');
                if (index < 0) first = true; else dst.Append(kept[..index]);
            }
            else
            {
                if (!first) dst.Append('/');
                dst.Append(element);
                first = false;
            }
        }
        while (found);
        if (element is "." or "..") dst.Append('/');
        var result = dst.ToString();
        return result.Length > 1 && result[1] == '/' ? result[1..] : result;
    }

    private static bool ShouldEscape(char c, Mode mode)
    {
        if (c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9') return false;
        if (mode is Mode.Host or Mode.Zone && "!$&'()*+,;=:[]<>\"".Contains(c)) return false;
        if (c is '-' or '_' or '.' or '~') return false;
        if (c is '$' or '&' or '+' or ',' or '/' or ':' or ';' or '=' or '?' or '@')
        {
            switch (mode)
            {
                case Mode.Path: return c == '?';
                case Mode.PathSegment: return c is '/' or ';' or ',' or '?';
                case Mode.UserPassword: return c is '@' or '/' or '?' or ':';
                case Mode.QueryComponent: return true;
                case Mode.Fragment: return false;
            }
        }
        return !(mode == Mode.Fragment && c is '!' or '(' or ')' or '*');
    }

    private static bool ValidEncoded(string s, Mode mode) =>
        s.All(c => "!$&'()*+,;=:@[]%".Contains(c) || !ShouldEscape(c, mode));

    private static string Escape(string s, Mode mode)
    {
        var buf = new StringBuilder();
        foreach (var c in s)
        {
            if (ShouldEscape(c, mode)) buf.Append('%').Append(((int)c).ToString("X2", CultureInfo.InvariantCulture));
            else buf.Append(c);
        }
        return buf.ToString();
    }

    private static string? TryUnescape(string s, Mode mode)
    {
        try
        {
            return Unescape(s, mode);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static string Unescape(string s, Mode mode)
    {
        var buf = new StringBuilder();
        for (var i = 0; i < s.Length;)
        {
            var c = s[i];
            if (c == '%')
            {
                if (i + 2 >= s.Length || !char.IsAsciiHexDigit(s[i + 1]) || !char.IsAsciiHexDigit(s[i + 2]))
                    throw new FormatException("invalid URL escape");
                var value = Convert.ToInt32(s.Substring(i + 1, 2), 16);
                if (mode == Mode.Host && value < 0x80 && value >> 4 < 8 && s.Substring(i, 3) != "%25") throw new FormatException("invalid URL escape");
                if (mode == Mode.Zone && s.Substring(i, 3) != "%25" && value != ' ' && ShouldEscape((char)value, Mode.Host))
                    throw new FormatException("invalid URL escape");
                buf.Append((char)value);
                i += 3;
                continue;
            }
            if (mode is Mode.Host or Mode.Zone && c < 0x80 && ShouldEscape(c, mode)) throw new FormatException("invalid character in host name");
            buf.Append(c);
            i++;
        }
        return buf.ToString();
    }

    private static string Bytes(string text) => new(Encoding.UTF8.GetBytes(text).Select(b => (char)b).ToArray());

    private static string Text(string bytes) => Encoding.UTF8.GetString(bytes.Select(c => (byte)c).ToArray());
}
