using System.Globalization;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Util;

/// <summary>
/// Timestamps as Go reads and writes them: <see cref="Parse"/> accepts what <c>time.Parse(time.RFC3339, s)</c>
/// (and so <c>time.Time.UnmarshalJSON</c>) accepts, <see cref="Format"/> writes <c>time.RFC3339Nano</c> as
/// <c>time.Time.MarshalJSON</c> does. Culture and machine time zone play no part.
/// </summary>
public static class Rfc3339
{
    /// <summary>
    /// Parses like Go: uppercase T and Z, 4-digit year, 1- or 2-digit hour, seconds required, an optional
    /// '.' or ',' fraction of any length (digits past the 9th are dropped), offset ±hh:mm with hh ≤ 24 and
    /// mm ≤ 60. Throws <see cref="FormatException"/>. Compare results as instants; an offset beyond
    /// ±14:00, which DateTimeOffset cannot hold, comes back as the same instant in UTC. An instant outside years
    /// 1-9999 (Go reads year 0000) comes back as <see cref="DateTimeOffset.MinValue"/> or
    /// <see cref="DateTimeOffset.MaxValue"/>.
    /// </summary>
    public static DateTimeOffset Parse(string s)
    {
        var (wall, nanos, offsetMinutes, yearZero) = ParseParts(s);
        if (yearZero) return DateTimeOffset.MinValue;
        var utc = wall.Ticks + nanos / 100 - offsetMinutes * TimeSpan.TicksPerMinute;
        if (utc < DateTime.MinValue.Ticks) return DateTimeOffset.MinValue;
        if (utc > DateTime.MaxValue.Ticks) return DateTimeOffset.MaxValue;
        var local = utc + offsetMinutes * TimeSpan.TicksPerMinute;
        return Math.Abs(offsetMinutes) <= 14 * 60 && local >= DateTime.MinValue.Ticks && local <= DateTime.MaxValue.Ticks
            ? new DateTimeOffset(local, TimeSpan.FromMinutes(offsetMinutes))
            : new DateTimeOffset(utc, TimeSpan.Zero);
    }

    public static bool TryParse(string? s, out DateTimeOffset value)
    {
        try { value = Parse(s!); return true; }
        catch (FormatException) { value = default; return false; }
        catch (ArgumentNullException) { value = default; return false; }
    }

    /// <summary>Whether <paramref name="s"/> is Go's zero instant 0001-01-01T00:00:00Z (<c>time.Time.IsZero</c>), in any offset.</summary>
    internal static bool IsGoZero(string s)
    {
        var (wall, nanos, offsetMinutes, yearZero) = ParseParts(s);
        return !yearZero && nanos == 0 && wall.Ticks - offsetMinutes * TimeSpan.TicksPerMinute == 0;
    }

    /// <summary>Go's <c>json.Marshal</c> of the time <c>json.Unmarshal</c> reads from <paramref name="s"/>.</summary>
    public static string Normalize(string s)
    {
        var (wall, nanos, offsetMinutes, yearZero) = ParseParts(s);
        var text = FormatParts(wall, nanos, offsetMinutes);
        return yearZero ? "0000" + text[4..] : text;
    }

    /// <summary>Go's RFC3339Nano: trailing fraction zeros trimmed, "Z" for a zero offset, else the offset kept.</summary>
    public static string Format(DateTimeOffset t) =>
        FormatParts(t.DateTime, (int)(t.Ticks % TimeSpan.TicksPerSecond) * 100, (int)t.Offset.TotalMinutes);

    /// <summary>Go's <c>t.UTC().Format(time.RFC3339)</c>, as used in error messages.</summary>
    public static string FormatUtcSeconds(DateTimeOffset t) =>
        t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static string FormatParts(DateTime wall, int nanos, int offsetMinutes)
    {
        var s = wall.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture);
        if (nanos != 0) s += "." + nanos.ToString("D9", CultureInfo.InvariantCulture).TrimEnd('0');
        if (offsetMinutes == 0) return s + "Z";
        var a = Math.Abs(offsetMinutes);
        if (a / 60 >= 24) throw new FormatException("timezone hour outside of range [0,23]");
        return s + (offsetMinutes < 0 ? "-" : "+") + (a / 60).ToString("D2", CultureInfo.InvariantCulture)
               + ":" + (a % 60).ToString("D2", CultureInfo.InvariantCulture);
    }

    // Year 0000, which DateTime lacks, is read as year 0400 (the same calendar) and flagged.
    private static (DateTime Wall, int Nanos, int OffsetMinutes, bool YearZero) ParseParts(string s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var i = 0;
        bool Digit(int k) => k < s.Length && s[k] >= '0' && s[k] <= '9';
        int Num(int n)
        {
            var v = 0;
            for (var k = 0; k < n; k++, i++)
            {
                if (!Digit(i)) throw Bad(s);
                v = v * 10 + (s[i] - '0');
            }
            return v;
        }
        void Lit(char c)
        {
            if (i >= s.Length || s[i] != c) throw Bad(s);
            i++;
        }

        var year = Num(4);
        Lit('-');
        var month = Num(2);
        Lit('-');
        var day = Num(2);
        Lit('T');
        var hour = Num(Digit(i + 1) ? 2 : 1);
        Lit(':');
        var minute = Num(2);
        Lit(':');
        var second = Num(2);
        if (month is < 1 or > 12 || hour > 23 || minute > 59 || second > 59) throw Bad(s);

        var nanos = 0;
        if ((Peek(s, i) == '.' || Peek(s, i) == ',') && Digit(i + 1))
        {
            var start = ++i;
            while (Digit(i)) i++;
            nanos = int.Parse(s.Substring(start, Math.Min(i - start, 9)).PadRight(9, '0'), CultureInfo.InvariantCulture);
        }

        var offset = 0;
        if (Peek(s, i) == 'Z')
        {
            i++;
        }
        else
        {
            if (s.Length - i < 6 || s[i + 3] != ':') throw Bad(s);
            var sign = s[i++];
            var hh = Num(2);
            i++;
            var mm = Num(2);
            if (hh > 24 || mm > 60 || (sign != '+' && sign != '-')) throw Bad(s);
            offset = (hh * 60 + mm) * (sign == '-' ? -1 : 1);
        }
        if (i != s.Length) throw Bad(s);

        try
        {
            return (new DateTime(year == 0 ? 400 : year, month, day, hour, minute, second, DateTimeKind.Unspecified), nanos, offset, year == 0);
        }
        catch (ArgumentOutOfRangeException)
        {
            throw Bad(s);
        }
    }

    private static char Peek(string s, int i) => i < s.Length ? s[i] : '\0';

    private static FormatException Bad(string s) => new($"parsing time \"{s}\" as RFC 3339 failed");
}
