using System.Globalization;
using System.Text;
using System.Numerics;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2;

/// <summary>
/// RFC 8785 JSON Canonicalization Scheme: a port of go-credential-sdk's <c>didv2/did/jsoncanonicalizer</c>
/// (the WebPKI.org reference), so the same inputs are accepted and rejected: the top level must be an object
/// or array, duplicate keys and a lone surrogate escape are errors, numbers go through float64 and the ES6
/// formatter. Errors are <see cref="InvalidOperationException"/>.
/// </summary>
public sealed class Rfc8785
{
    private const string AsciiEscapes = "\\\"bfnrt";
    private const string BinaryEscapes = "\\\"\b\f\n\r\t";
    // Go has no depth cap (its goroutine stack grows to 1 GB); Go documents nest at most 10000 deep. Input
    // deeper than ShallowDepth is parsed on a thread with DeepStackBytes of stack, which holds MaxDepth levels.
    // ponytail: past MaxDepth it is refused where Go would still canonicalize.
    private const int ShallowDepth = 256;
    private const int MaxDepth = 100_000;
    private const int DeepStackBytes = 256 * 1024 * 1024;

    private readonly byte[] _d;
    private int _i;

    private Rfc8785(byte[] data) => _d = data;

    public static byte[] Transform(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        return Transform(Encoding.UTF8.GetBytes(json));
    }

    /// <summary>As the string overload; UTF-8 inside strings is passed through unvalidated, as in Go.</summary>
    public static byte[] Transform(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var depth = MaxNesting(data);
        if (depth > MaxDepth) throw Fail("canonicalizer: nesting exceeds maximum depth");
        if (depth <= ShallowDepth) return new Rfc8785(data).Run();
        byte[]? result = null;
        Exception? error = null;
        var t = new Thread(() =>
        {
            try { result = new Rfc8785(data).Run(); }
            catch (Exception e) { error = e; }
        }, DeepStackBytes);
        t.Start();
        t.Join();
        if (error != null) throw error;
        return result!;
    }

    // Deepest bracket nesting outside strings; brackets in malformed input may over-count, which only
    // moves the parse to the big-stack thread.
    private static int MaxNesting(byte[] d)
    {
        int depth = 0, max = 0;
        var inString = false;
        for (var i = 0; i < d.Length; i++)
        {
            var c = d[i];
            if (inString)
            {
                if (c == '\\') i++;
                else if (c == '"') inString = false;
            }
            else if (c == '"') inString = true;
            else if (c is (byte)'[' or (byte)'{') max = Math.Max(max, ++depth);
            else if (c is (byte)']' or (byte)'}') depth--;
        }
        return max;
    }

    /// <summary>Why <paramref name="json"/> is no JSON object when it did not parse as one: too deep (Go accepts that), or not one.</summary>
    internal static string WhyNotAnObject(byte[] json) => MaxNesting(json) > Common.Util.GoShape.MaxDepth ? "nesting too deep" : "not a JSON object";

    private static InvalidOperationException Fail(string msg) => new(msg);

    private byte[] Run()
    {
        byte[] result;
        if (Peek() == '[')
        {
            Scan();
            result = Nested(ParseArray);
        }
        else
        {
            ScanFor('{');
            result = Nested(ParseObject);
        }
        for (; _i < _d.Length; _i++)
        {
            if (!IsWhiteSpace(_d[_i])) throw Fail("Improperly terminated JSON object");
        }
        return result;
    }

    private static bool IsWhiteSpace(int c) => c == 0x20 || c == 0x0a || c == 0x0d || c == 0x09;

    private int NextChar()
    {
        if (_i >= _d.Length) throw Fail("Unexpected EOF reached");
        int c = _d[_i++];
        if (c > 0x7f) throw Fail("Unexpected non-ASCII character");
        return c;
    }

    private int Scan()
    {
        while (true)
        {
            int c = NextChar();
            if (!IsWhiteSpace(c)) return c;
        }
    }

    private void ScanFor(char expected)
    {
        int c = Scan();
        if (c != expected) throw Fail($"Expected '{expected}' but got '{(char)c}'");
    }

    private int Peek()
    {
        int save = _i;
        int c = Scan();
        _i = save;
        return c;
    }

    private int UEscape()
    {
        int start = _i;
        for (int k = 0; k < 4; k++) NextChar();
        var hex = Encoding.ASCII.GetString(_d, start, 4);
        // Go strconv.ParseUint(hex, 16, 64): hex digits only, no sign, prefix or underscore.
        if (!hex.All(Uri.IsHexDigit)) throw Fail($"strconv.ParseUint: parsing {Quote(hex)}: invalid syntax");
        return int.Parse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
    }

    private byte[] ParseElement()
    {
        switch (Scan())
        {
            case '{': return Nested(ParseObject);
            case '"': return Decorate(ParseQuotedString());
            case '[': return Nested(ParseArray);
            default: return ParseSimpleType();
        }
    }

    private static byte[] Nested(Func<byte[]> parse) => parse();

    private byte[] ParseQuotedString()
    {
        var raw = new MemoryStream();
        while (true)
        {
            if (_i >= _d.Length) NextChar(); // EOF error
            int c = _d[_i++];
            if (c == '"') break;
            if (c < ' ') throw Fail("Unterminated string literal");
            if (c == '\\')
            {
                c = NextChar();
                if (c == 'u')
                {
                    int first = UEscape();
                    if (first >= 0xD800 && first <= 0xDFFF)
                    {
                        if (NextChar() != '\\' || NextChar() != 'u') throw Fail("Missing surrogate");
                        int second = UEscape();
                        if (first <= 0xDBFF && second >= 0xDC00 && second <= 0xDFFF)
                            WriteRune(raw, char.ConvertToUtf32((char)first, (char)second));
                        else
                            WriteRune(raw, 0xFFFD);
                    }
                    else WriteRune(raw, first);
                }
                else if (c == '/') raw.WriteByte((byte)'/');
                else
                {
                    int k = AsciiEscapes.IndexOf((char)c);
                    if (k < 0) throw Fail("Unexpected escape: \\" + (char)c);
                    raw.WriteByte((byte)BinaryEscapes[k]);
                }
            }
            else raw.WriteByte((byte)c);
        }
        return raw.ToArray();
    }

    private static void WriteRune(MemoryStream o, int cp)
    {
        var b = Encoding.UTF8.GetBytes(char.ConvertFromUtf32(cp));
        o.Write(b, 0, b.Length);
    }

    private static byte[] Decorate(byte[] raw)
    {
        var q = new MemoryStream(raw.Length + 2);
        q.WriteByte((byte)'"');
        foreach (var b in raw)
        {
            int k = BinaryEscapes.IndexOf((char)b);
            if (b < 0x80 && k >= 0)
            {
                q.WriteByte((byte)'\\');
                q.WriteByte((byte)AsciiEscapes[k]);
            }
            else if (b < 0x20)
            {
                var e = Encoding.ASCII.GetBytes($"\\u{b:x4}");
                q.Write(e, 0, e.Length);
            }
            else q.WriteByte(b);
        }
        q.WriteByte((byte)'"');
        return q.ToArray();
    }

    private byte[] ParseSimpleType()
    {
        _i--;
        var token = new StringBuilder();
        while (true)
        {
            int c = Peek();
            if (c == ',' || c == ']' || c == '}') break;
            c = NextChar();
            if (IsWhiteSpace(c)) break;
            token.Append((char)c);
        }
        if (token.Length == 0) throw Fail("Missing argument");
        var value = token.ToString();
        if (value is "true" or "false" or "null") return Encoding.ASCII.GetBytes(value);
        return Encoding.ASCII.GetBytes(NumberToJson(ParseFloat(value)));
    }

    private byte[] ParseArray()
    {
        var o = new MemoryStream();
        o.WriteByte((byte)'[');
        bool next = false;
        while (Peek() != ']')
        {
            if (next)
            {
                ScanFor(',');
                o.WriteByte((byte)',');
            }
            else next = true;
            var el = ParseElement();
            o.Write(el, 0, el.Length);
        }
        Scan();
        o.WriteByte((byte)']');
        return o.ToArray();
    }

    private byte[] ParseObject()
    {
        var members = new List<(byte[] Name, string Sort, byte[] Value)>();
        bool next = false;
        while (Peek() != '}')
        {
            if (next) ScanFor(',');
            next = true;
            ScanFor('"');
            var name = ParseQuotedString();
            // Sorted on UTF-16 code units, after Go's []rune conversion: each invalid byte is a U+FFFD of its own.
            var sort = SortKey(name);
            ScanFor(':');
            var value = ParseElement();
            int at = members.Count;
            for (int k = 0; k < members.Count; k++)
            {
                int cmp = string.CompareOrdinal(sort, members[k].Sort);
                if (cmp == 0) throw Fail("Duplicate key: " + members[k].Sort);
                if (cmp < 0) { at = k; break; }
            }
            members.Insert(at, (name, sort, value));
        }
        Scan();
        var o = new MemoryStream();
        o.WriteByte((byte)'{');
        for (int k = 0; k < members.Count; k++)
        {
            if (k > 0) o.WriteByte((byte)',');
            var n = Decorate(members[k].Name);
            o.Write(n, 0, n.Length);
            o.WriteByte((byte)':');
            o.Write(members[k].Value, 0, members[k].Value.Length);
        }
        o.WriteByte((byte)'}');
        return o.ToArray();
    }

    private static string SortKey(byte[] utf8)
    {
        var key = new StringBuilder(utf8.Length);
        for (var i = 0; i < utf8.Length;)
        {
            if (Rune.DecodeFromUtf8(utf8.AsSpan(i), out var rune, out var used) == System.Buffers.OperationStatus.Done)
            {
                key.Append(rune.ToString());
                i += used;
            }
            else
            {
                key.Append('\uFFFD');
                i++;
            }
        }
        return key.ToString();
    }

    // strconv.Quote of the ASCII text a canonicalizer error can carry.
    private static string Quote(string s)
    {
        var q = new StringBuilder("\"");
        foreach (var c in s)
        {
            q.Append(c switch
            {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\a' => "\\a",
                '\b' => "\\b",
                '\f' => "\\f",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                '\v' => "\\v",
                < ' ' or '\x7f' => $"\\x{(int)c:x2}",
                _ => c.ToString(),
            });
        }
        return q.Append('"').ToString();
    }

    /// <summary>
    /// Go strconv.ParseFloat(s, 64): decimal and hexadecimal floats (underscores as Go's syntax allows them),
    /// "inf", "infinity" and "nan". Errors carry Go's text, which json-gold writes into a literal.
    /// </summary>
    private static double ParseFloat(string s)
    {
        InvalidOperationException Bad(string why) => Fail($"strconv.ParseFloat: parsing {Quote(s)}: {why}");
        if (Special(s) is var (special, length))
        {
            return length == s.Length ? special : throw Bad("invalid syntax");
        }

        var i = 0;
        var negative = s.Length > 0 && s[0] == '-';
        if (s.Length > 0 && s[0] is '+' or '-') i++;
        var hex = i + 2 < s.Length && s[i] == '0' && char.ToLowerInvariant(s[i + 1]) == 'x';
        if (hex) i += 2;
        var mantissa = new StringBuilder();
        int dot = -1, digits = 0;
        var underscores = false;
        for (; i < s.Length; i++)
        {
            var c = s[i];
            if (c == '_') underscores = true;
            else if (c == '.' && dot < 0) dot = digits;
            else if (c is >= '0' and <= '9' || (hex && char.ToLowerInvariant(c) is >= 'a' and <= 'f'))
            {
                mantissa.Append(c);
                digits++;
            }
            else break;
        }
        if (digits == 0) throw Bad("invalid syntax");
        if (dot < 0) dot = digits;
        var exponent = 0;
        BigInteger e10 = 0;
        if (i < s.Length && char.ToLowerInvariant(s[i]) == (hex ? 'p' : 'e'))
        {
            i++;
            var esign = 1;
            if (i < s.Length && s[i] is '+' or '-')
            {
                esign = s[i] == '-' ? -1 : 1;
                i++;
            }
            if (i >= s.Length || s[i] < '0' || s[i] > '9') throw Bad("invalid syntax");
            for (; i < s.Length && (s[i] is >= '0' and <= '9' || s[i] == '_'); i++)
            {
                if (s[i] == '_') underscores = true;
                else if (exponent < 10000) exponent = exponent * 10 + (s[i] - '0');
            }
            exponent *= esign;
        }
        else if (hex) throw Bad("invalid syntax"); // a hexadecimal mantissa needs its p exponent
        if (underscores && !UnderscoreOk(s[..i]) || i != s.Length) throw Bad("invalid syntax");

        double value;
        var text = mantissa.ToString();
        if (!hex)
        {
            value = double.Parse(text.Insert(dot, ".") + "E" + exponent.ToString(CultureInfo.InvariantCulture),
                NumberStyles.Float, CultureInfo.InvariantCulture);
        }
        else
        {
            // mantissa x 2^(exponent - 4 x fraction digits), exactly, then one correct rounding.
            var m = BigInteger.Parse("0" + text, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            var shift = exponent - 4 * (digits - dot);
            value = m.IsZero ? 0
                : Math.Abs(shift) > 20000 ? (shift > 0 ? double.PositiveInfinity : 0)
                : m.GetBitLength() <= 53 ? Math.ScaleB((double)m, shift) // double.Parse of 700+ digits drops the smallest subnormal
                : shift >= 0 ? double.Parse((m << shift).ToString(), CultureInfo.InvariantCulture)
                : double.Parse((m * BigInteger.Pow(5, -shift)).ToString() + "E" + shift.ToString(CultureInfo.InvariantCulture),
                    NumberStyles.Float, CultureInfo.InvariantCulture);
        }
        if (double.IsInfinity(value)) throw Bad("value out of range");
        return negative ? -value : value;
    }

    // Go strconv special: an optionally signed "inf" or "infinity", or "nan"; how much of s it read.
    private static (double Value, int Length)? Special(string s)
    {
        if (s.Length == 0) return null;
        var signed = s[0] is '+' or '-';
        var rest = signed ? s[1..] : s;
        if (signed || s[0] is 'i' or 'I')
        {
            var n = CommonPrefixIgnoreCase(rest, "infinity");
            if (n is > 3 and < 8) n = 3;
            return n is 3 or 8 ? (s[0] == '-' ? double.NegativeInfinity : double.PositiveInfinity, (signed ? 1 : 0) + n) : null;
        }
        return s[0] is 'n' or 'N' && CommonPrefixIgnoreCase(s, "nan") == 3 ? (double.NaN, 3) : null;
    }

    private static int CommonPrefixIgnoreCase(string s, string prefix)
    {
        var n = 0;
        while (n < s.Length && n < prefix.Length && char.ToLowerInvariant(s[n]) == prefix[n]) n++;
        return n;
    }

    // Go strconv.underscoreOK: underscores only between digits, or after a base prefix.
    private static bool UnderscoreOk(string s)
    {
        var saw = '^';
        var i = 0;
        if (s.Length >= 1 && s[0] is '-' or '+') s = s[1..];
        var hex = false;
        if (s.Length >= 2 && s[0] == '0' && char.ToLowerInvariant(s[1]) is 'b' or 'o' or 'x')
        {
            i = 2;
            saw = '0';
            hex = char.ToLowerInvariant(s[1]) == 'x';
        }
        for (; i < s.Length; i++)
        {
            if (s[i] is >= '0' and <= '9' || (hex && char.ToLowerInvariant(s[i]) is >= 'a' and <= 'f'))
            {
                saw = '0';
                continue;
            }
            if (s[i] == '_')
            {
                if (saw != '0') return false;
                saw = '_';
                continue;
            }
            if (saw == '_') return false;
            saw = '!';
        }
        return saw != '_';
    }

    /// <summary>ES6 Number-to-string, as Go's NumberToJSON: shortest digits, 'f' form in [1e-6, 1e21).</summary>
    public static string NumberToJson(double v)
    {
        if (double.IsNaN(v) || double.IsInfinity(v))
        {
            // Go's math.NaN() is 0x7FF8000000000001; .NET's NaN has another sign and payload.
            var bits = double.IsNaN(v) ? 0x7FF8000000000001L : BitConverter.DoubleToInt64Bits(v);
            throw Fail("Invalid JSON number: " + bits.ToString("x", CultureInfo.InvariantCulture));
        }
        if (v == 0) return "0";
        var sign = v < 0 ? "-" : "";
        var a = Math.Abs(v);
        // "R" is the shortest round-trip form on .NET Core 3.0+, e.g. "0.1", "1E+21", "1.2345E-06".
        var r = a.ToString("R", CultureInfo.InvariantCulture);
        int exp10 = 0;
        int e = r.IndexOfAny(new[] { 'E', 'e' });
        if (e >= 0)
        {
            exp10 = int.Parse(r[(e + 1)..], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
            r = r[..e];
        }
        int dot = r.IndexOf('.');
        var digits = dot < 0 ? r : r.Remove(dot, 1);
        int dp = (dot < 0 ? r.Length : dot) + exp10; // value = 0.digits * 10^dp
        int lead = digits.Length - digits.TrimStart('0').Length;
        digits = digits.TrimStart('0');
        dp -= lead;
        digits = digits.TrimEnd('0');
        int nd = digits.Length;
        if (a < 1e21 && a >= 1e-6)
        {
            if (dp <= 0) return sign + "0." + new string('0', -dp) + digits;
            if (dp >= nd) return sign + digits + new string('0', dp - nd);
            return sign + digits[..dp] + "." + digits[dp..];
        }
        int x = dp - 1;
        var mant = nd == 1 ? digits : digits[0] + "." + digits[1..];
        return sign + mant + "e" + (x < 0 ? "-" : "+") + Math.Abs(x);
    }
}
