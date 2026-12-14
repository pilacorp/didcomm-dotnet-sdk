using System.Globalization;
using System.Numerics;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Schema;

/// <summary>
/// A JSON number as gojsonschema holds it, a big.Rat: exact, whatever its size. The schema library reads numbers into
/// System.Decimal, which cannot hold most of what a float64 can (1e30, 5e-324) nor what a schema may say (1e400).
/// </summary>
internal readonly struct Rat : IComparable<Rat>
{
    public readonly BigInteger Numerator;
    public readonly BigInteger Denominator; // positive; the fraction is reduced

    private Rat(BigInteger numerator, BigInteger denominator)
    {
        var gcd = BigInteger.GreatestCommonDivisor(numerator, denominator);
        (Numerator, Denominator) = gcd.IsOne ? (numerator, denominator) : (numerator / gcd, denominator / gcd);
    }

    public bool IsInteger => Denominator.IsOne;

    public int CompareTo(Rat other) => (Numerator * other.Denominator).CompareTo(other.Numerator * Denominator);

    /// <summary>Quo(x, m).IsInt() of Go, for a positive m.</summary>
    public bool IsMultipleOf(Rat m) => (Numerator * m.Denominator % (Denominator * m.Numerator)).IsZero;

    public bool IsZero => Numerator.IsZero;

    /// <summary>
    /// big.Rat SetString of a JSON number. False where Go says no: the decimal exponent (the written one less the
    /// digits after the point) may not exceed 1e6 in size unless the number is zero.
    /// </summary>
    public static bool TryParse(string text, out Rat value)
    {
        value = default;
        var i = 0;
        var negative = text.StartsWith('-');
        if (negative) i++;
        var start = i;
        while (i < text.Length && char.IsAsciiDigit(text[i])) i++;
        var digits = text[start..i];
        var fraction = "";
        if (i < text.Length && text[i] == '.')
        {
            var from = ++i;
            while (i < text.Length && char.IsAsciiDigit(text[i])) i++;
            fraction = text[from..i];
        }
        BigInteger exponent = 0;
        if (i < text.Length && text[i] is 'e' or 'E')
        {
            if (!BigInteger.TryParse(text.AsSpan(i + 1), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out exponent)) return false;
            i = text.Length;
        }
        if (i != text.Length || digits.Length + fraction.Length == 0) return false;
        var mantissa = BigInteger.Parse(digits + fraction, CultureInfo.InvariantCulture);
        if (mantissa.IsZero)
        {
            value = new Rat(0, 1);
            return true;
        }
        var power = exponent - fraction.Length;
        if (BigInteger.Abs(power) > 1_000_000) return false;
        if (negative) mantissa = -mantissa;
        var scale = BigInteger.Pow(10, (int)BigInteger.Abs(power));
        value = power.Sign >= 0 ? new Rat(mantissa * scale, 1) : new Rat(mantissa, scale);
        return true;
    }

    /// <summary>
    /// Whether the schema library, which reads a number into System.Decimal, would see this number exactly as
    /// gojsonschema does: it fits the decimal's 96 bits and 28 places, it is not -0, and it is what its float64
    /// prints (Go compares an enum, const or unique entry as a float64).
    /// </summary>
    public static bool ReadsExactlyAsDecimal(string text)
    {
        // up to 15 digits: a decimal, and the float64 of the same text (the shortcut for nearly every number)
        if (text.Length <= 15 && text.All(c => char.IsAsciiDigit(c) || c is '.' or '-') && !(text[0] == '-' && text.All(c => c is '-' or '0' or '.')))
        {
            return true;
        }
        // nothing a decimal holds is written with 400 characters or an exponent of a thousand (no need to expand it)
        var exponent = text.IndexOfAny(['e', 'E']);
        if (text.Length > 400 || (exponent >= 0 && text.AsSpan(exponent + 1).TrimStart("+-").TrimStart('0').Length > 3)) return false;
        if (!TryParse(text, out var value)) return false;
        if (value.IsZero) return !text.StartsWith('-');
        var d = value.Denominator;
        var scale = 0;
        for (var two = 0; d.IsEven; two++, d /= 2) scale = Math.Max(scale, two + 1);
        var five = 0;
        for (; (d % 5).IsZero; d /= 5) scale = Math.Max(scale, ++five);
        if (!d.IsOne || scale > 28) return false;
        if (BigInteger.Abs(value.Numerator) * BigInteger.Pow(10, scale) / value.Denominator >= BigInteger.Pow(2, 96)) return false;
        var number = double.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture);
        return !double.IsInfinity(number) && TryParse(number.ToString("R", CultureInfo.InvariantCulture), out var printed) && printed.CompareTo(value) == 0;
    }
}
