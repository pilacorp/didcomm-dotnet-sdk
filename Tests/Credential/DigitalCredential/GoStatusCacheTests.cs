using System.Net;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

/// <summary>
/// Each expected string is the trace Go v1.14.1 printed for the same script (a test inside its statuslist package):
/// per call, the status or error, then the number of requests sent so far.
/// </summary>
public class GoStatusCacheTests
{
    private const long T = 1700000100;
    private const string Uri1 = "https://s.example/1";

    private DateTimeOffset _now = Now;

    private void At(long milliseconds) => _now = Now.AddMilliseconds(milliseconds);

    private static string List(int size, params (int At, int Value)[] marks)
    {
        var b = new byte[size];
        foreach (var (at, value) in marks) b[at] = (byte)value;
        return StatusList.FromBytes(b, 8).Encode();
    }

    private static string Token(string sub, long iat, string extra, string lst) => Shared.Token(
        $"{{\"sub\":\"{sub}\",\"iat\":{iat}{extra},\"status_list\":{{\"bits\":8,\"lst\":\"{lst}\"}}}}",
        header: "{\"alg\":\"ES256\",\"typ\":\"statuslist+jwt\",\"kid\":\"k1\"}").TrimEnd('~');

    private static Stub Serving(Func<string, (int Code, string Body)> serve) => new(r =>
    {
        var (code, body) = serve(r.RequestUri!.ToString());
        return Response(body, null, (HttpStatusCode)code);
    });

    private StatusChecker Checker(HttpMessageHandler handler, TimeSpan maxAge = default, TimeSpan skew = default) =>
        new(new() { Issuers = Issuers, HttpClient = new HttpClient(handler), MaxAge = maxAge, ClockSkew = skew }) { Now = () => _now };

    private static string Name(Exception e) => e switch
    {
        StatusListException s => s.Kind.ToString(),
        FetchException { StatusCode: { } code } => "Status" + code,
        JoseException j => j.Code.ToString(),
        OperationCanceledException => "Canceled",
        _ => "ERR " + e.Message,
    };

    private static async Task<string> Value(StatusChecker checker, string uri = Uri1, string iss = "i", int index = 0,
        CancellationToken cancellationToken = default)
    {
        try
        {
            return (await checker.GetStatusAsync(new StatusRef(uri, index), iss, cancellationToken)).ToString();
        }
        catch (Exception e)
        {
            return Name(e);
        }
    }

    private static async Task<string> Get(StatusChecker checker, Func<int> sent, string uri = Uri1, string iss = "i", int index = 0) =>
        $"{await Value(checker, uri, iss, index)}/{sent()}";

    [Fact] // DC-289
    public async Task CacheKey()
    {
        var stub = Serving(u => (200, Token(u, T, ",\"ttl\":100", List(4, (0, 1)))));
        var checker = Checker(stub);
        var trace = new List<string>();
        foreach (var (iss, uri) in new[]
        {
            ("https://a.example", Uri1), ("https://b.example", Uri1), ("https://a.example", Uri1), ("https://b.example", Uri1),
            ("https://a.example", Uri1 + "?x"), ("https://a.example/", Uri1), ("", Uri1), ("", Uri1),
        })
            trace.Add(await Get(checker, () => stub.Requests.Count, uri, iss));
        Assert.Equal("1/1 1/2 1/2 1/2 1/3 1/4 1/5 1/5", string.Join(" ", trace));
    }

    [Theory] // DC-290
    [InlineData(",\"ttl\":100", 0, "99999 100000 100001", "1/1 1/1 1/2 1/2")]
    [InlineData(",\"ttl\":1000,\"exp\":1700000150", 0, "49999 50000 50001", "1/1 1/1 1/2 1/3")]
    [InlineData(",\"ttl\":1000000000", 0, "86399999 86400000 86400001", "1/1 1/1 1/2 1/2")]
    [InlineData(",\"ttl\":0.5", 0, "499 500", "1/1 1/1 1/2")]
    [InlineData("", 0, "0 0", "1/1 1/2 1/3")]
    [InlineData(",\"ttl\":100", 30000, "99999 100000", "1/1 1/1 1/2")] // ttl counts from the request, not the answer
    [InlineData(",\"ttl\":1000,\"exp\":1700000100", 0, "0 0", "1/1 1/2 1/3")]
    public async Task CacheLifetime(string extra, int delay, string probes, string go)
    {
        long at = 0;
        var stub = Serving(u =>
        {
            At(at + delay);
            return (200, Token(u, T, extra, List(4, (0, 1))));
        });
        var checker = Checker(stub);
        var trace = new List<string> { await Get(checker, () => stub.Requests.Count) };
        foreach (var ms in probes.Split(' ').Select(long.Parse))
        {
            at = ms;
            At(ms);
            trace.Add(await Get(checker, () => stub.Requests.Count));
        }
        Assert.Equal(go, string.Join(" ", trace));
    }

    [Theory] // DC-280
    [InlineData(0, "159999 160000 160000 160001")]
    [InlineData(5, "104999 105000 105000 105001")]
    public async Task MaxAgeEndsTheCacheEntry(int skew, string probes)
    {
        var stub = Serving(u => (200, Token(u, T, ",\"ttl\":1000", List(4, (0, 1)))));
        var checker = Checker(stub, TimeSpan.FromSeconds(100), TimeSpan.FromSeconds(skew));
        var trace = new List<string> { await Get(checker, () => stub.Requests.Count) };
        foreach (var ms in probes.Split(' ').Select(long.Parse))
        {
            At(ms);
            trace.Add(await Get(checker, () => stub.Requests.Count));
        }
        Assert.Equal("1/1 1/1 1/2 1/3 TooOld/4", string.Join(" ", trace));
    }

    [Theory] // DC-281
    [InlineData(",\"exp\":1700000101", 0, 3600000, false, "Expired")]
    [InlineData(",\"exp\":1700000101", 0, 60999, false, "1")]
    [InlineData(",\"exp\":1700000101", 0, 61000, false, "Expired")]
    [InlineData("", 10, 3600000, false, "TooOld")]
    [InlineData("", 0, 0, true, "Canceled")]
    public async Task ExpiresWhileWaitingForADecodeSlot(string extra, int maxAge, int later, bool cancel, string go)
    {
        var stub = Serving(u => (200, Token(u, T, extra, List(4, (0, 1)))));
        var checker = Checker(stub, TimeSpan.FromSeconds(maxAge));
        for (var i = 0; i < 4; i++) Assert.True(checker.Decodes.Wait(0));
        Assert.Equal(0, checker.Decodes.CurrentCount);
        using var source = new CancellationTokenSource();
        var call = Value(checker, cancellationToken: source.Token);
        await Task.Delay(200);
        Assert.False(call.IsCompleted);
        Assert.Single(stub.Requests);
        At(later);
        if (cancel) source.Cancel();
        else checker.Decodes.Release();
        Assert.Equal(go, await call);
    }

    [Fact] // DC-292, DC-294
    public async Task GrownList()
    {
        int code = 200, size = 8, mark = 1;
        var iat = T - 10;
        var stub = Serving(u => (code, Token(u, iat, ",\"ttl\":1000", List(size, (0, mark), (size - 1, mark + 100)))));
        var checker = Checker(stub);
        var trace = new List<string>();
        async Task Ask(params int[] indexes)
        {
            foreach (var i in indexes) trace.Add(await Get(checker, () => stub.Requests.Count, index: i));
        }
        await Ask(0, 7, 20, 0);
        (size, mark, iat) = (32, 2, T - 5);
        await Ask(31, 0, 7);
        code = 500;
        await Ask(40, 0);
        (code, size, mark, iat) = (200, 64, 3, T - 8); // grown but older
        await Ask(63, 0, 31, 63);
        (size, mark, iat) = (64, 4, T - 5); // same iat: replaces
        await Ask(63, 0, 63, 64);
        Assert.Equal("1/1 101/1 IndexOutOfBounds/2 1/2 102/3 2/3 0/3 Status500/4 2/4 103/5 2/5 102/5 103/6 104/7 4/7 104/7 IndexOutOfBounds/8",
            string.Join(" ", trace));
    }

    private sealed class Gate : HttpMessageHandler
    {
        public readonly List<TaskCompletionSource<string>> Waiting = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var answer = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (Waiting) Waiting.Add(answer);
            var response = Response(await answer.Task, null);
            response.RequestMessage = request;
            return response;
        }
    }

    [Theory] // DC-294, DC-295: the first call is answered last. Version and size of each list.
    [InlineData(2, 8, false, 1, 8, true, 0, "1/2 2/2 2/2")]
    [InlineData(1, 8, true, 2, 8, false, 0, "2/2 2/2 2/2")]
    [InlineData(1, 32, true, 2, 8, false, 20, "2/2 0/2 2/2")]
    [InlineData(1, 8, false, 2, 8, false, 0, "2/2 2/2 2/2")]
    public async Task OutOfOrderFetches(int v1, int size1, bool older1, int v2, int size2, bool older2, int index, string go)
    {
        string Answer(int version, int size, bool older) =>
            Token(Uri1, older ? T - 10 : T, ",\"ttl\":100", List(size, (0, version), (size - 1, version + 100)));
        var gate = new Gate();
        var checker = Checker(gate);
        var first = Get(checker, () => gate.Waiting.Count, index: index);
        var second = Get(checker, () => gate.Waiting.Count);
        while (gate.Waiting.Count < 2) await Task.Delay(1);
        gate.Waiting[1].SetResult(Answer(v2, size2, older2));
        var b = await second;
        gate.Waiting[0].SetResult(Answer(v1, size1, older1));
        var a = await first;
        Assert.Equal(go, $"{b} {a} {await Get(checker, () => gate.Waiting.Count)}");
    }

    [Fact] // DC-293: the 32 MiB budget
    public async Task CacheBudget()
    {
        var lst = List(8 << 20, (0, 1));
        var stub = Serving(u => (200, Token(u, T, u.EndsWith("/1") ? ",\"ttl\":10" : ",\"ttl\":1000", lst)));
        var checker = Checker(stub);
        var trace = new List<string>();
        async Task Ask(params int[] lists)
        {
            foreach (var n in lists) trace.Add(await Get(checker, () => stub.Requests.Count, $"https://s.example/{n}"));
        }
        await Ask(1, 2, 3, 4, 1, 2, 3, 4);
        At(10000);
        await Ask(4, 4, 2, 3, 1, 1, 4);
        Assert.Equal("1/1 1/2 1/3 1/4 1/4 1/4 1/4 1/5 1/6 1/6 1/6 1/6 1/7 1/8 1/8", string.Join(" ", trace));
    }

    [Theory] // DC-293: an entry costs 256 + list + iss + uri, to the byte
    [InlineData(0, "1/1 1/2 1/2 1/2")]
    [InlineData(1, "1/1 1/2 1/2 1/3")]
    public async Task CacheEntryCost(int over, string go)
    {
        var lst = List((16 << 20) - 8192, (0, 1));
        var stub = Serving(u => (200, Token(u, T, ",\"ttl\":100", lst)));
        var checker = Checker(stub);
        var trace = new List<string>();
        foreach (var n in new[] { 1, 2, 1, 2 })
        {
            var uri = $"https://s.example/{n}";
            var iss = new string('i', 8192 - 256 - uri.Length + (n == 2 ? over : 0));
            trace.Add(await Get(checker, () => stub.Requests.Count, uri, iss));
        }
        Assert.Equal(go, string.Join(" ", trace));
    }
}
