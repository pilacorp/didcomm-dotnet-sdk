using System.Globalization;

namespace Pila.CredentialSdk.DidComm.Credential.Jose;

/// <summary>NumericDate, exp, nbf and aud rules of Go's jose/jwt, over claims as <see cref="JoseJson"/> decodes them.</summary>
public static class Jwt
{
    // The seconds Go's time.Time computes; outside them Go refuses the value.
    private const double MinUnix = -9223372028741760000d;
    private const double MaxUnix = long.MaxValue - 62135596800L;

    /// <summary>
    /// A JsonNumber, double, int or long of seconds since 1970. A date .NET cannot hold but Go can is
    /// clamped to DateTimeOffset.MinValue or MaxValue, so far past and far future keep their meaning.
    /// </summary>
    public static DateTimeOffset NumericDate(object? value)
    {
        double f;
        switch (value)
        {
            case JsonNumber n:
                if (!double.TryParse(n.Value, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint | NumberStyles.AllowExponent, CultureInfo.InvariantCulture, out f))
                    throw Malformed("NumericDate: invalid syntax");
                break;
            case double d:
                f = d;
                break;
            case int i:
                f = i;
                break;
            case long l:
                f = l;
                break;
            default:
                throw Malformed("NumericDate is not a number");
        }
        if (double.IsNaN(f) || f < MinUnix || f >= MaxUnix) throw Malformed("NumericDate is out of range");
        var seconds = Math.Floor(f);
        if (seconds < DateTimeOffset.MinValue.ToUnixTimeSeconds()) return DateTimeOffset.MinValue;
        if (seconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds()) return DateTimeOffset.MaxValue;
        var ticks = (long)Math.Round((f - seconds) * 1e9, MidpointRounding.AwayFromZero) / 100;
        var date = DateTimeOffset.FromUnixTimeSeconds((long)seconds);
        return ticks > (DateTimeOffset.MaxValue - date).Ticks ? DateTimeOffset.MaxValue : date.AddTicks(ticks);
    }

    /// <summary>The date claim, null when absent; a present value that is not a NumericDate is Malformed.</summary>
    public static DateTimeOffset? DateClaim(IReadOnlyDictionary<string, object?> claims, string name) =>
        claims.TryGetValue(name, out var v) ? NumericDate(v) : null;

    /// <summary>Expired when now - skew &gt;= exp; NotYetValid when now + skew &lt; nbf. exp is checked first.</summary>
    public static void CheckExpNbf(IReadOnlyDictionary<string, object?> claims, DateTimeOffset now, TimeSpan skew = default)
    {
        if (skew < TimeSpan.Zero) throw new JoseException(JoseError.InvalidArgument, "negative skew");
        // Differences of two dates compared with skew: no sum can overflow.
        if (DateClaim(claims, "exp") is { } exp && now - exp >= skew)
            throw new JoseException(JoseError.Expired, $"expired at {exp:O}");
        if (DateClaim(claims, "nbf") is { } nbf && nbf - now > skew)
            throw new JoseException(JoseError.NotYetValid, $"valid from {nbf:O}");
    }

    /// <summary>No aud passes; otherwise it must be a string or array of strings listing <paramref name="audience"/>.</summary>
    public static void CheckAud(IReadOnlyDictionary<string, object?> claims, string audience)
    {
        if (!claims.TryGetValue("aud", out var value)) return;
        var list = value switch
        {
            string s => new List<object?> { s },
            List<object?> l => l,
            _ => throw Malformed("aud is not a string or an array of strings"),
        };
        if (list.Any(el => el is not string)) throw Malformed("aud holds a value that is not a string");
        if (string.IsNullOrEmpty(audience))
            throw new JoseException(JoseError.Audience, "aud is present and no audience was given to compare it with");
        if (!list.Any(el => string.Equals((string)el!, audience, StringComparison.Ordinal)))
            throw new JoseException(JoseError.Audience, "aud does not list this audience");
    }

    private static JoseException Malformed(string message) => new(JoseError.Malformed, message);
}
