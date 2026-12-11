using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Jose;

/// <summary>
/// go_vectors.json was produced by running Go jose v1.14.1: for each input the error classes Go
/// returns and, on success, its result. Every accept/reject decision here is Go's.
/// </summary>
public class GoVectorTests
{
    internal static JsonElement Load(string? file = null, [CallerFilePath] string here = "")
    {
        file ??= Path.Combine(Path.GetDirectoryName(here)!, "go_vectors.json");
        using var doc = JsonDocument.Parse(File.ReadAllBytes(file));
        return doc.RootElement.Clone();
    }

    [Theory]
    [InlineData("json")]
    [InlineData("member")]
    [InlineData("segment")]
    [InlineData("date")]
    [InlineData("split")]
    [InlineData("header")]
    [InlineData("jwk")]
    [InlineData("parse")]
    [InlineData("recreate")]
    public void SameDecisionsAndResultsAsGo(string kind) => Check(Load(), kind);

    internal static void Check(JsonElement root, string kind)
    {
        var failures = new List<string>();
        var n = 0;
        foreach (var c in root.GetProperty("cases").EnumerateArray())
        {
            if (c.GetProperty("kind").GetString() != kind) continue;
            n++;
            var input = Convert.FromBase64String(c.GetProperty("in").GetString()!);
            var wantClass = c.GetProperty("class").GetString()!;
            var want = c.GetProperty("out").GetString()!;
            string got = "", gotClass = "";
            try
            {
                got = Run(kind, input);
            }
            catch (JoseException e)
            {
                gotClass = string.Join(",", Enum.GetValues<JoseError>().Where(e.Is).Select(x => x.ToString()).Order(StringComparer.Ordinal));
            }
            catch (Exception e)
            {
                gotClass = "CRASH " + e.GetType().Name;
            }
            wantClass = string.Join(",", wantClass.Split(',').Order(StringComparer.Ordinal));
            // A date outside .NET's range is clamped, so Go prints no value for it.
            if (gotClass != wantClass || (gotClass == "" && !(kind == "date" && want == "") && got != want))
                failures.Add($"{Encoding.UTF8.GetString(input.Take(120).ToArray())} => [{gotClass}] {got} ; Go [{wantClass}] {want}");
        }
        Assert.True(n > 0);
        Assert.True(failures.Count == 0, $"{failures.Count}/{n}\n" + string.Join("\n", failures.Take(15)));
    }

    private static string Run(string kind, byte[] input)
    {
        var text = Encoding.UTF8.GetString(input);
        static string Enc(object? v) => Encoding.UTF8.GetString(JoseJson.Encode(v));
        switch (kind)
        {
            case "json":
                return Enc(JoseJson.Decode(input));
            case "member":
                return JoseJson.DecodeStringMember(input, "iss") is { } m ? Enc(m) : "";
            case "segment":
                return Convert.ToBase64String(JoseJson.DecodeSegment(text));
            case "date":
                var d = Jwt.NumericDate(new JsonNumber(text));
                if (d.Year is <= 1 or >= 9999) return "";
                var ticks = d.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks;
                var seconds = d.ToUnixTimeSeconds();
                return $"{seconds}.{ticks - seconds * TimeSpan.TicksPerSecond:D7}";
            case "split":
                var (jwt, ds, kb) = SelectiveDisclosure.Split(text);
                return jwt + "|" + string.Join(",", ds) + "|" + kb;
            case "header":
                return Enc(Jws.UnverifiedHeader(text));
            case "jwk":
                return Enc(Jwk.FromPublicKey(Jwk.ToPublicKey(JoseJson.DecodeObject(input))));
            case "parse":
                var p = SelectiveDisclosure.ParseDisclosure(text);
                return Enc(new List<object?> { p.Salt, p.Name, p.Value, p.ArrayElement, p.Digest });
            case "recreate":
                var m2 = JoseJson.DecodeObject(input);
                var list = ((List<object?>)m2["disclosures"]!).Cast<string>().ToList();
                return Enc(SelectiveDisclosure.Recreate((Dictionary<string, object?>)m2["payload"]!, list).Claims);
            default:
                throw new ArgumentOutOfRangeException(nameof(kind));
        }
    }
}
