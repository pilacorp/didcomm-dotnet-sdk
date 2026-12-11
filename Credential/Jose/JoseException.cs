using System.Globalization;
using System.Text;

namespace Pila.CredentialSdk.DidComm.Credential.Jose;

/// <summary>The error classes of Go's jose packages, one per sentinel.</summary>
public enum JoseError
{
    // jose
    Malformed,
    InvalidArgument,
    UnsupportedAlg,
    UnsupportedKey,
    // jose/jws
    AlgNotAllowed,
    AlgKeyMismatch,
    BadSignature,
    BadKey,
    UnsupportedHeader,
    SignerFailed,
    SelfCheck,
    // jose/jwt
    Expired,
    NotYetValid,
    Audience,
    // jose/jwk
    BadJwk,
    // jose/sdjwt
    KbInvalid,
    KbAudience,
    KbNonce,
    KbSdHash,
}

/// <summary>
/// Every error of this namespace. One error can match several classes (KbInvalid plus its cause,
/// SignerFailed plus what the signer threw), so test with <see cref="Is"/>, most specific class first.
/// </summary>
public sealed class JoseException : Exception
{
    public JoseError Code { get; }

    public JoseException(JoseError code, string message, Exception? inner = null) : base($"jose: {code}: {message}", inner) => Code = code;

    /// <summary>Go errors.Is: true when this error or any it wraps has the class.</summary>
    public bool Is(JoseError code)
    {
        for (Exception? e = this; e != null; e = e.InnerException)
        {
            if (e is JoseException j && j.Code == code) return true;
        }
        return false;
    }

    /// <summary>A value taken from a received token, quoted and cut to 32 UTF-8 bytes at a rune boundary (Go errtext.Quote).</summary>
    internal static string Quote(string s)
    {
        var (bytes, length) = (0, 0);
        foreach (var rune in s.EnumerateRunes())
        {
            bytes += rune.Utf8SequenceLength;
            if (bytes > 32) return GoQuote(s[..length]) + "...";
            length += rune.Utf16SequenceLength;
        }
        return GoQuote(s);
    }

    /// <summary>Go strconv.Quote.</summary>
    internal static string GoQuote(string s)
    {
        var quoted = new StringBuilder("\"");
        foreach (var rune in s.EnumerateRunes())
        {
            var c = rune.Value;
            if (c is '"' or '\\') quoted.Append('\\').Append((char)c);
            // Go IsPrint: letters, marks, numbers, punctuation, symbols and the ASCII space.
            else if (c == ' ' || Rune.GetUnicodeCategory(rune) is <= UnicodeCategory.OtherNumber
                or >= UnicodeCategory.ConnectorPunctuation and <= UnicodeCategory.OtherSymbol) quoted.Append(rune.ToString());
            else if (c is >= 7 and <= 13) quoted.Append('\\').Append("abtnvfr"[c - 7]);
            else if (c < ' ' || c == 0x7f) quoted.Append($"\\x{c:x2}");
            else quoted.Append(c <= 0xffff ? $"\\u{c:x4}" : $"\\U{c:x8}");
        }
        return quoted.Append('"').ToString();
    }
}
