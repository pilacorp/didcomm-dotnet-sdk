using System.Globalization;
using System.Text.RegularExpressions;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Util;

/// <summary>
/// Go's <c>time.Parse(time.RFC3339, s)</c> (checked against go1.26), culture-invariant: upper-case T and Z, a
/// "." or "," fraction of any length, a one-digit hour (month, day, minute and second need two), no leap
/// second, a zone offset up to 24:60 (hour 0-24, minute 0-60, applied arithmetically). The one RFC 3339 parser
/// of the SDK: <c>DateTime.Parse</c> with the current culture reads other shapes and other separators.
/// </summary>
public static class Rfc3339
{
    private static readonly Regex Shape = new(
        @"^(\d{4})-(\d{2})-(\d{2})T(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d+))?(?:Z|([+-])(\d{2}):(\d{2}))$",
        RegexOptions.CultureInvariant | RegexOptions.ECMAScript);

    public static bool TryParse(string? s, out DateTimeOffset value)
    {
        value = default;
        if (s is null)
        {
            return false;
        }
        var m = Shape.Match(s);
        if (!m.Success)
        {
            return false;
        }
        try
        {
            int I(int g) => int.Parse(m.Groups[g].Value, CultureInfo.InvariantCulture);
            long offset = 0;
            if (m.Groups[8].Success)
            {
                int oh = I(9), om = I(10);
                if (oh > 24 || om > 60)
                {
                    return false;
                }
                offset = (oh * 3600L + om * 60L) * (m.Groups[8].Value == "-" ? -1 : 1);
            }
            long fractionTicks = 0;
            if (m.Groups[7].Success)
            {
                var frac = (m.Groups[7].Value + "0000000").Substring(0, 7); // 100 ns ticks
                fractionTicks = long.Parse(frac, CultureInfo.InvariantCulture);
            }
            var local = new DateTime(I(1), I(2), I(3), I(4), I(5), I(6), DateTimeKind.Unspecified).AddTicks(fractionTicks);
            value = new DateTimeOffset(local, TimeSpan.Zero).AddSeconds(-offset);
            return true;
        }
        catch (ArgumentException) // day out of range, year underflow...
        {
            return false;
        }
    }

    public static DateTimeOffset Parse(string? s) =>
        TryParse(s, out var v) ? v : throw new FormatException($"not an RFC 3339 timestamp: '{s}'");
}
