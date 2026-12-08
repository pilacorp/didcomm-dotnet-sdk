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

    /// <summary>A value taken from a received token, quoted and cut to 32 UTF-8 bytes at a rune boundary.</summary>
    internal static string Quote(string s)
    {
        var b = new StringBuilder("\"");
        var bytes = 0;
        foreach (var rune in s.EnumerateRunes())
        {
            bytes += rune.Utf8SequenceLength;
            if (bytes > 32) return b.Append("\"...").ToString();
            if (rune.Value is '"' or '\\') b.Append('\\').Append((char)rune.Value);
            else if (Rune.IsControl(rune) || (Rune.IsWhiteSpace(rune) && rune.Value != ' ')) b.Append($"\\u{rune.Value:x4}");
            else b.Append(rune.ToString());
        }
        return b.Append('"').ToString();
    }
}
