using System.Net;
using System.Security.Cryptography;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

/// <summary>
/// The issuer metadata and Type Metadata caches against traces Go v1.14.1 printed for the same scripts. The long
/// random scripts are pinned as the SHA-256 of one letter per call: h for a hit, m for a miss.
/// </summary>
public class GoHttpCacheTests
{
    private DateTimeOffset _now = Now;

    private static string Jwk1 => ToJson(Jwk.FromPublicKey(IssuerPublic))[1..^1];

    private static string Metadata(string iss, string kid) => $"{{\"issuer\":\"{iss}\",\"jwks\":{{\"keys\":[{{{Jwk1},\"kid\":\"{kid}\"}}]}}}}";

    private IssuerMetadataResolver Issuer(Stub stub) => new(new IssuerMetadataResolverOptions { HttpClient = stub.Client }) { Now = () => _now };

    private static async Task<string> Get(IssuerMetadataResolver resolver, Stub stub, string iss) =>
        $"{(await resolver.GetKeysAsync(iss)).Count}/{stub.Requests.Count}";

    private static string Iss_(int n) => $"https://i{n:00}.example";

    private static int Number(HttpRequestMessage r) => int.Parse(r.RequestUri!.Host[1..3]);

    private sealed class Rand(ulong x)
    {
        public int Next(int n) => (int)((x = unchecked(x * 6364136223846793005UL + 1442695040888963407UL)) >> 33) % n;
    }

    private static string Sha(StringBuilder s) => Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(s.ToString())));

    [Theory] // DC-178
    [InlineData("max-age=3600", null, null, 0, "3599000 3599999 3600000", "1/1 1/1 1/1 1/2")]
    [InlineData("max-age=3600", "10", null, 0, "3589999 3590000", "1/1 1/1 1/2")]
    [InlineData("max-age=100", null, null, 30, "99999 100000", "1/1 1/1 1/2")]
    [InlineData("max-age=100000", null, null, 0, "86399999 86400000", "1/1 1/1 1/2")]
    [InlineData("max-age=100", null, "max-age=50", 5, "54999 55000", "1/2 1/2 1/4")]
    [InlineData("max-age=100", null, "max-age=500", 5, "99999 100000", "1/2 1/2 1/4")]
    public async Task MetadataLifetime(string cacheControl, string? age, string? jwksCacheControl, int delay, string probes, string go)
    {
        const string iss = "https://a.example";
        var at = Now;
        var stub = new Stub(r =>
        {
            if (r.RequestUri!.AbsolutePath == "/jwks")
                return Response($"{{\"keys\":[{{{Jwk1}}}]}}", headers: [("Cache-Control", jwksCacheControl!)]);
            _now = at.AddSeconds(delay);
            var response = Response(jwksCacheControl != null ? $"{{\"issuer\":\"{iss}\",\"jwks_uri\":\"{iss}/jwks\"}}" : Metadata(iss, ""),
                headers: [("Cache-Control", cacheControl)]);
            if (age != null) response.Headers.TryAddWithoutValidation("Age", age);
            return response;
        });
        var resolver = Issuer(stub);
        var trace = new List<string> { await Get(resolver, stub, iss) };
        foreach (var ms in probes.Split(' ').Select(long.Parse))
        {
            _now = at = Now.AddMilliseconds(ms);
            trace.Add(await Get(resolver, stub, iss));
        }
        Assert.Equal(go, string.Join(" ", trace));
    }

    [Theory] // DC-182: 64 entries of exactly 64 KiB fill the 4 MiB; the kid of iss 1 is counted in UTF-8 bytes
    [InlineData(0, "1/64 1/64 1/64 1/64 1/64 1/65 1/66 1/67 1/67 1/67 1/68 1/69 1/69")]
    [InlineData(1, "1/64 1/64 1/64 1/65 1/66 1/67 1/67 1/67 1/67 1/68 1/69 1/69 1/69")]
    public async Task MetadataBudget(int over, string go)
    {
        var stub = new Stub(r =>
        {
            var n = Number(r);
            var size = 65536 - 222 - 250 - Iss_(n).Length + (n == 63 ? over : 0);
            var kid = n == 1 ? new string('é', size / 2) + new string('k', size % 2) : new string('k', size);
            return Response(Metadata(Iss_(n), kid), headers: [("Cache-Control", n == 0 ? "max-age=10" : "max-age=1000")]);
        });
        var resolver = Issuer(stub);
        for (var n = 0; n < 64; n++) await Get(resolver, stub, Iss_(n));
        var trace = new List<string>();
        foreach (var n in new[] { 0, 1, 62, 63, 63, 64, 64 }) trace.Add(await Get(resolver, stub, Iss_(n)));
        _now = Now.AddSeconds(10);
        foreach (var n in new[] { 64, 64, 63, 0, 0, 1 }) trace.Add(await Get(resolver, stub, Iss_(n)));
        Assert.Equal(go, string.Join(" ", trace));
    }

    [Theory] // DC-182
    [InlineData(1, "A0C177A8C3109A3EBD52019B6F4E499CB3CC70EFCD6E3FE4E8586F15EE2FD2AB")]
    [InlineData(2, "DD3E79B9849B129A58A8A71F44FA48BAF5362E46EA94BF5F8A7096F8103EC79F")]
    [InlineData(3, "474D7892DC227CDCF85530D5851477085F293EF0E26679E17512A0B6F39EA4F8")]
    [InlineData(4, "42AE2A4B373CAF03878292500AB7A447BF48F16E91D5EA9A2D46DE201CCE22A0")]
    public async Task MetadataRandomScript(ulong seed, string go)
    {
        var rnd = new Rand(seed);
        int maxAge = 0, size = 0;
        var stub = new Stub(r => Response(Metadata(Iss_(Number(r)), new string('k', size)), headers: [("Cache-Control", $"max-age={maxAge}")]));
        var resolver = Issuer(stub);
        var trace = new StringBuilder();
        for (var op = 0; op < 600; op++)
        {
            var n = rnd.Next(40);
            maxAge = rnd.Next(4) * 20;
            size = rnd.Next(8) * 7000;
            _now = _now.AddMilliseconds(1 + rnd.Next(500));
            var before = stub.Requests.Count;
            await resolver.GetKeysAsync(Iss_(n));
            trace.Append(stub.Requests.Count == before ? 'h' : 'm');
        }
        Assert.Equal(go, Sha(trace));
    }

    private static string Vct_(int n) => $"https://t.example/{n:00}";

    private static string Sri(byte[] doc) => "sha256-" + Convert.ToBase64String(SHA256.HashData(doc));

    private static Stub Publisher(Func<int, byte[]> document, Func<int, string> cacheControl) => new(r =>
    {
        var n = int.Parse(r.RequestUri!.AbsolutePath[1..]);
        return Response(document(n), headers: [("Cache-Control", cacheControl(n))]);
    });

    [Theory] // DC-342: 16 entries of exactly 256 KiB; 1, 2 and 4 are pinned by integrity, 3 expires early
    [InlineData(0, "1:16 16:16 17:17 1:18 2:19 4:20 5:20 3:20 18:21 18:21 3:22 3:22 19:23 4:24 1:25 2:26 5:26 16:26")]
    [InlineData(1, "1:17 16:17 17:18 1:18 2:19 4:20 5:20 3:20 18:21 18:21 3:22 3:22 19:23 4:24 1:25 2:26 5:26 16:26")]
    public async Task TypeBudget(int over, string go)
    {
        static bool Pinned(int n) => n is 1 or 2 or 4;
        byte[] Document(int n)
        {
            var size = 262144 - 200 - Vct_(n).Length - (Pinned(n) ? 51 : 0) + (n == 16 ? over : 0);
            return Enumerable.Repeat((byte)('a' + n % 26), size).ToArray();
        }
        var stub = Publisher(Document, n => n == 3 ? "max-age=10" : "max-age=1000");
        var resolver = new HttpTypeMetadataResolver(new() { HttpClient = stub.Client }) { Now = () => _now };
        var trace = new List<string>();
        async Task Ask(params int[] types)
        {
            foreach (var n in types)
            {
                _now = _now.AddMilliseconds(1);
                await resolver.GetMetadataAsync(new TypeMetadataRef(Vct_(n), Pinned(n) ? Sri(Document(n)) : ""));
                trace.Add($"{n}:{stub.Requests.Count}");
            }
        }
        await Ask(Enumerable.Range(1, 16).ToArray());
        trace.Clear();
        await Ask(1, 16, 17, 1, 2, 4, 5, 3);
        _now = _now.AddSeconds(10);
        await Ask(18, 18, 3, 3, 19, 4, 1, 2, 5, 16);
        Assert.Equal(go, string.Join(" ", trace));
    }

    [Theory] // DC-342
    [InlineData(1, "BCB7422E0F482675236B3E89E4D5FC9E1D93CACA261C92505683071C1AA1A9B1")]
    [InlineData(2, "869C54F629D66AC2C210991D4DF6FBEBB949EFE1B91A435C2694011179A754FA")]
    [InlineData(3, "2CB6050A5FB44DCC2FF4D4A15D17A9AFC4778CD3AF2F47EF504160072216BF96")]
    [InlineData(4, "2296D75F7B035426BF3215D92C57953C93BA8150BD1050908DD4A6419631C7AC")]
    public async Task TypeRandomScript(ulong seed, string go)
    {
        static byte[] Document(int n) => Enumerable.Repeat((byte)('a' + n % 26), 1000 + n * n * 160 % 250000).ToArray();
        var rnd = new Rand(seed);
        var maxAge = 0;
        var stub = Publisher(Document, _ => $"max-age={maxAge}");
        var resolver = new HttpTypeMetadataResolver(new() { HttpClient = stub.Client }) { Now = () => _now };
        var trace = new StringBuilder();
        for (var op = 0; op < 800; op++)
        {
            var n = rnd.Next(60);
            maxAge = rnd.Next(4) * 20;
            var kind = rnd.Next(3);
            _now = _now.AddMilliseconds(1 + rnd.Next(500));
            var integrity = n % 2 == 0 || kind == 1 ? Sri(Document(n)) : "";
            if (n % 7 == 0 && kind == 2) integrity = Sri("other"u8.ToArray()); // fails: never cached
            var before = stub.Requests.Count;
            await resolver.GetMetadataAsync(new TypeMetadataRef(Vct_(n), integrity));
            trace.Append(stub.Requests.Count == before ? 'h' : 'm');
        }
        Assert.Equal(go, Sha(trace));
    }
}
