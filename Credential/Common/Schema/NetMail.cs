using System.Text;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Schema;

/// <summary>
/// Go net/mail ParseAddress (RFC 5322 mailbox or group, comments and RFC 2047 words included), which is what
/// gojsonschema's "email" format asks. Only whether it parses matters here, so no name or address is kept.
/// Text is read by UTF-16 unit: every unit from U+0080 on counts as a multi-byte character, as in Go.
/// </summary>
internal sealed class NetMail
{
    private string _s;

    private NetMail(string s) => _s = s;

    private sealed class Refused : Exception;

    public static bool IsAddress(string address)
    {
        try
        {
            var parser = new NetMail(address);
            var count = parser.ParseAddress(handleGroup: true);
            if (!parser.SkipCfws() || parser._s.Length != 0) return false;
            return count == 1; // an empty group, or a group of several, is not one address
        }
        catch (Refused)
        {
            return false;
        }
    }

    // The number of addresses read: a mailbox is one, a group has as many as its list.
    private int ParseAddress(bool handleGroup)
    {
        SkipSpace();
        if (_s.Length == 0) throw new Refused();

        // addr-spec has a more restricted grammar than name-addr, so it is tried first
        if (TryConsumeAddrSpec())
        {
            SkipSpace();
            if (_s.Length != 0 && _s[0] == '(') ConsumeDisplayNameComment();
            return 1;
        }

        if (_s[0] != '<') ConsumePhrase();
        SkipSpace();
        if (handleGroup && Consume(':')) return ConsumeGroupList();
        if (!Consume('<')) throw new Refused();
        ConsumeAddrSpec();
        if (!Consume('>')) throw new Refused();
        return 1;
    }

    // A failed addr-spec leaves the input where it was.
    private bool TryConsumeAddrSpec()
    {
        try
        {
            ConsumeAddrSpec();
            return true;
        }
        catch (Refused)
        {
            return false;
        }
    }

    private int ConsumeGroupList()
    {
        var count = 0;
        SkipSpace();
        if (Consume(';'))
        {
            if (!SkipCfws()) throw new Refused();
            return 0;
        }
        while (true)
        {
            SkipSpace();
            count += ParseAddress(handleGroup: false); // embedded groups are not allowed
            if (!SkipCfws()) throw new Refused();
            if (Consume(';'))
            {
                if (!SkipCfws()) throw new Refused();
                return count;
            }
            if (!Consume(',')) throw new Refused();
        }
    }

    private void ConsumeAddrSpec()
    {
        var before = _s;
        try
        {
            SkipSpace();
            if (_s.Length == 0) throw new Refused();
            if (_s[0] == '"')
            {
                if (ConsumeQuotedString().Length == 0) throw new Refused();
            }
            else
            {
                ConsumeAtom(dot: true, permissive: false);
            }
            if (!Consume('@')) throw new Refused();
            SkipSpace();
            if (_s.Length == 0) throw new Refused();
            if (_s[0] == '[') ConsumeDomainLiteral(); else ConsumeAtom(dot: true, permissive: false);
        }
        catch (Refused)
        {
            _s = before;
            throw;
        }
    }

    private void ConsumePhrase()
    {
        var words = 0;
        var failed = false;
        while (true)
        {
            if (words > 0 && !SkipCfws()) throw new Refused();
            SkipSpace();
            if (_s.Length == 0) break;
            try
            {
                if (_s[0] == '"') ConsumeQuotedString();
                else DecodeRfc2047Word(ConsumeAtom(dot: true, permissive: true));
            }
            catch (Refused)
            {
                failed = true;
                break;
            }
            words++;
        }
        // an error after at least one word is ignored
        if (failed && words == 0) throw new Refused();
    }

    private string ConsumeQuotedString()
    {
        var quoted = new StringBuilder();
        var escaped = false;
        for (var i = 1; ; i++)
        {
            if (i >= _s.Length) throw new Refused();
            var c = _s[i];
            if (escaped)
            {
                // quoted-pair = "\" (VCHAR / WSP)
                if (!IsVchar(c) && !IsWsp(c)) throw new Refused();
                quoted.Append(c);
                escaped = false;
            }
            else if (IsQtext(c) || IsWsp(c))
            {
                quoted.Append(c);
            }
            else if (c == '"')
            {
                _s = _s[(i + 1)..];
                return quoted.ToString();
            }
            else if (c == '\\')
            {
                escaped = true;
            }
            else
            {
                throw new Refused();
            }
        }
    }

    private string ConsumeAtom(bool dot, bool permissive)
    {
        var i = 0;
        while (i < _s.Length && IsAtext(_s[i], dot)) i++;
        if (i == 0) throw new Refused();
        var atom = _s[..i];
        _s = _s[i..];
        if (!permissive && (atom.StartsWith('.') || atom.Contains("..", StringComparison.Ordinal) || atom.EndsWith('.')))
        {
            throw new Refused();
        }
        return atom;
    }

    private void ConsumeDomainLiteral()
    {
        Consume('[');
        var length = 0;
        while (true)
        {
            if (length == _s.Length) throw new Refused();
            if (_s[length] == ']') break;
            if (!IsDtext(_s[length])) throw new Refused();
            length++;
        }
        var text = _s[..length];
        _s = _s[(length + 1)..];
        if (!CredentialSchemaValidator.IsIp(text)) throw new Refused();
    }

    private void ConsumeDisplayNameComment()
    {
        if (!Consume('(')) throw new Refused();
        if (!ConsumeComment(out var comment)) throw new Refused();
        foreach (var word in comment.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)) DecodeRfc2047Word(word);
    }

    private bool Consume(char c)
    {
        if (_s.Length == 0 || _s[0] != c) return false;
        _s = _s[1..];
        return true;
    }

    private void SkipSpace() => _s = _s.TrimStart(' ', '\t');

    private bool SkipCfws()
    {
        SkipSpace();
        while (Consume('('))
        {
            if (!ConsumeComment(out _)) return false;
            SkipSpace();
        }
        return true;
    }

    // '(' is consumed already; a comment may hold comments and quoted pairs.
    private bool ConsumeComment(out string comment)
    {
        var depth = 1;
        var text = new StringBuilder();
        while (_s.Length != 0 && depth != 0)
        {
            if (_s[0] == '\\' && _s.Length > 1) _s = _s[1..];
            else if (_s[0] == '(') depth++;
            else if (_s[0] == ')') depth--;
            if (depth > 0) text.Append(_s[0]);
            _s = _s[1..];
        }
        comment = text.ToString();
        return depth == 0;
    }

    // mime.WordDecoder.Decode with no charset reader. A word that is not a well-formed encoded-word is plain text; one
    // that is, in a charset other than utf-8, iso-8859-1 or us-ascii, is an error.
    private static void DecodeRfc2047Word(string word)
    {
        if (Encoding.UTF8.GetByteCount(word) < 8 || !word.StartsWith("=?", StringComparison.Ordinal)
            || !word.EndsWith("?=", StringComparison.Ordinal) || word.Count(c => c == '?') != 4)
        {
            return;
        }
        var inner = word[2..^2];
        var first = inner.IndexOf('?');
        var charset = inner[..first];
        var rest = inner[(first + 1)..];
        var second = rest.IndexOf('?');
        var encoding = rest[..second];
        var text = rest[(second + 1)..];
        if (charset.Length == 0 || encoding.Length != 1) return;
        var decodes = encoding[0] switch
        {
            'B' or 'b' => Base64Decodes(text),
            'Q' or 'q' => QDecodes(text),
            _ => false,
        };
        if (!decodes) return;
        if (!charset.Equals("utf-8", StringComparison.OrdinalIgnoreCase) && !charset.Equals("iso-8859-1", StringComparison.OrdinalIgnoreCase)
            && !charset.Equals("us-ascii", StringComparison.OrdinalIgnoreCase))
        {
            throw new Refused();
        }
    }

    // base64.StdEncoding.DecodeString: padded, a new line is skipped, trailing bits are not checked.
    private static bool Base64Decodes(string text)
    {
        var s = text.Replace("\r", "").Replace("\n", "");
        var body = s.TrimEnd('=');
        return s.Length % 4 == 0 && s.Length - body.Length <= 2 && body.All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '/');
    }

    private static bool QDecodes(string s)
    {
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (c == '=')
            {
                if (i + 2 >= s.Length || !char.IsAsciiHexDigit(s[i + 1]) || !char.IsAsciiHexDigit(s[i + 2])) return false;
                i += 2;
            }
            else if (!(c is >= ' ' and <= '~' || c is '\n' or '\r' or '\t'))
            {
                return false;
            }
        }
        return true;
    }

    private static bool IsAtext(char c, bool dot) => c switch
    {
        '.' => dot,
        '(' or ')' or '<' or '>' or '[' or ']' or ':' or ';' or '@' or '\\' or ',' or '"' => false,
        _ => IsVchar(c),
    };

    private static bool IsQtext(char c) => c is not ('\\' or '"') && IsVchar(c);

    private static bool IsDtext(char c) => c is not ('[' or ']' or '\\') && IsVchar(c);

    private static bool IsVchar(char c) => c is >= '!' and <= '~' || c >= 0x80;

    private static bool IsWsp(char c) => c is ' ' or '\t';
}
