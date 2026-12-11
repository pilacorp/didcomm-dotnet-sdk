#pragma warning disable CS0618 // the legacy view functions are under test too
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.VcContract;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.VcContract;

/// <summary>A local JSON-RPC node. <see cref="Reply"/> is the member(s) after "id" of the response.</summary>
internal sealed class RpcStub : IDisposable
{
    private readonly HttpListener _listener = new();
    public ConcurrentQueue<string> Requests { get; } = new();
    public string Reply { get; set; } = "\"result\":null";
    public int Status { get; set; } = 200;
    public string Url { get; }

    public RpcStub()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        Url = $"http://127.0.0.1:{port}/";
        _listener.Prefixes.Add(Url);
        _listener.Start();
        _ = ServeAsync();
    }

    private async Task ServeAsync()
    {
        while (_listener.IsListening)
        {
            try
            {
                var context = await _listener.GetContextAsync();
                using var reader = new StreamReader(context.Request.InputStream);
                Requests.Enqueue(await reader.ReadToEndAsync());
                var body = Encoding.UTF8.GetBytes($"{{\"jsonrpc\":\"2.0\",\"id\":1,{Reply}}}");
                context.Response.StatusCode = Status;
                await context.Response.OutputStream.WriteAsync(body);
                context.Response.Close();
            }
            catch (Exception e) when (e is HttpListenerException or ObjectDisposedException or InvalidOperationException)
            {
                return;
            }
        }
    }

    public void Dispose() => _listener.Close();
}

public class CredentialRegistryTests : IDisposable
{
    private const string Registry = "0x1111111111111111111111111111111111111111";
    private const string Legacy = "0x2222222222222222222222222222222222222222";
    private const string Attacker = "0xdead00000000000000000000000000000000beef";
    private const string Issuer = "0xabc0000000000000000000000000000000000001";
    private const string Other = "0xabc0000000000000000000000000000000000002";

    // Topic IDs printed by Go from the embedded ABI.
    private const string Single = "0x17a6e7936b0c10a9e6eab46ef19fb799895f36e5a478b4877166c7277a60b462";
    private const string Batch = "0x9c0087eb68509498a77940d44dc2c57719f324df124ff8333c035564ceacc4c8";
    private const string IssuerBatch = "0x7489d816cfad0b785f6ef0f1130ba60adaab7e9d258e779eb2cd7dd418b48253";
    private const string LegacySingle = "0x6359763dd97d67c7b79a119f0e38c8d995c8b2fd50f10d53b24d9949ca132fdb";
    private const string LegacyBatch = "0xdfca0e820844f18511e987f70077b11bc4543e954283a833a15d51abdbbc7cd0";

    private static readonly string Root = Word(0xbeef);
    private static readonly string Tx = Word(0xcd);
    private static readonly string FirstRoot = "0x01" + new string('0', 62);

    private readonly RpcStub _node = new();
    public void Dispose() => _node.Dispose();

    private static string Word(long n) => "0x" + n.ToString("x64");
    private static string W(string hex) => hex.Replace("0x", "").PadLeft(64, '0');
    private static byte[] Bytes(string hex) => Convert.FromHexString(hex.Replace("0x", ""));
    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    // Log data laid out as Go's abi.Arguments.Pack does: one offset per array, then length + words.
    private static string Pack(params string[][] arrays)
    {
        var head = new StringBuilder();
        var tail = new StringBuilder();
        var offset = arrays.Length * 32;
        foreach (var a in arrays)
        {
            head.Append(W(offset.ToString("x")));
            tail.Append(W(a.Length.ToString("x")));
            foreach (var item in a) tail.Append(W(item));
            offset += 32 + 32 * a.Length;
        }
        return "0x" + head + tail;
    }

    private static string Log(string emitter, string data, params string[] topics) => JsonSerializer.Serialize(new
    {
        address = emitter,
        topics = topics.Select(t => "0x" + W(t)).ToArray(),
        data,
        transactionHash = Tx,
    });

    /// <summary>The five event shapes, anchoring (issuer, root).</summary>
    private static string Shape(string shape, string emitter, string issuer, string root) => shape switch
    {
        "single" => Log(emitter, "0x", Single, issuer, root),
        "batch" => Log(emitter, Pack([Registry, issuer], [FirstRoot, root]), Batch),
        "issuer" => Log(emitter, Pack([FirstRoot, root]), IssuerBatch, issuer),
        "legacySingle" => Log(emitter, root, LegacySingle, issuer, "7"),
        "legacyBatch" => Log(emitter, Pack([Registry, issuer], ["7", "8"], [FirstRoot, root]), LegacyBatch),
        _ => throw new ArgumentException(shape),
    };

    private static string Receipt(string status, params string[] logs) =>
        $"\"result\":{{\"cumulativeGasUsed\":\"0x1\",\"logsBloom\":\"0x{new string('0', 512)}\"," +
        $"\"transactionHash\":\"{Tx}\",\"gasUsed\":\"0x1\",\"status\":\"{status}\",\"logs\":[{string.Join(",", logs)}]}}";

    private CredentialRegistry Client(string contract = Registry, params string[] alsoTrust) =>
        new(_node.Url, contract, alsoTrust);

    private Task<bool> Anchored(CredentialRegistry client, string issuer = Issuer, string? root = null) =>
        client.IsRootAnchoredAsync(Tx, issuer, Bytes(root ?? Root));

    private static async Task<CredentialRegistryError> ErrorOf(Func<Task> act) =>
        (await Assert.ThrowsAsync<CredentialRegistryException>(act)).Error;

    [Theory]
    [InlineData("single")]
    [InlineData("batch")]
    [InlineData("issuer")]
    [InlineData("legacySingle")]
    [InlineData("legacyBatch")]
    public async Task EveryEventShape(string shape)
    {
        using var client = Client();
        _node.Reply = Receipt("0x1", Shape(shape, Registry, Issuer, Root));
        Assert.True(await Anchored(client));                          // CT-019
        Assert.False(await Anchored(client, root: Word(0xabcd)));     // CT-020
        Assert.False(await Anchored(client, Other));                  // CT-021
        _node.Reply = Receipt("0x1", Shape(shape, Attacker, Issuer, Root));
        Assert.False(await Anchored(client));                         // CT-022
    }

    [Fact]
    public async Task TrustedSetAndPin()
    {
        using var client = Client(Registry, Legacy);
        _node.Reply = Receipt("0x1", Shape("single", Registry, Other, Root), Shape("batch", Legacy, Issuer, Root));
        Assert.True(await Anchored(client)); // CT-023, CT-024
        Assert.True(await client.IsRootAnchoredAtContractAsync(Tx, Issuer, Bytes(Root), Legacy));    // CT-025
        Assert.False(await client.IsRootAnchoredAtContractAsync(Tx, Issuer, Bytes(Root), Registry));
        Assert.Equal(CredentialRegistryError.UntrustedContract, // CT-026
            await ErrorOf(() => client.IsRootAnchoredAtContractAsync(Tx, Issuer, Bytes(Root), Attacker)));
    }

    [Fact]
    public async Task MalformedLogsAreSkipped()
    {
        using var client = Client();
        _node.Reply = Receipt("0x1",
            "null",                                                                 // CT-033
            Log(Registry, "0x"),                                                    // CT-027
            Log(Registry, "0x", Single, Issuer),                                    // CT-028
            Log(Registry, Pack([Root]), IssuerBatch),
            Log(Registry, Root, LegacySingle, Issuer),
            Log(Registry, "0x1234", Batch),                                         // CT-036 undecodable
            Log(Registry, Pack([Issuer], [Root, Root]), Batch),                     // CT-032
            Log(Registry, Pack([Issuer], ["7"], [Root, Root]), LegacyBatch));
        Assert.False(await Anchored(client));
    }

    [Fact]
    public void LogBuilderMatchesGoPacking()
    {
        // abi.Arguments.Pack output printed by Go for issuers {Registry, Issuer} and roots {FirstRoot, Root}.
        var issuers = W("2") + W(Registry) + W(Issuer);
        var roots = W("2") + W(FirstRoot) + W(Root);
        Assert.Equal("0x" + W("40") + W("a0") + issuers + roots, Pack([Registry, Issuer], [FirstRoot, Root]));
        Assert.Equal("0x" + W("60") + W("c0") + W("120") + issuers + W("2") + W("7") + W("8") + roots,
            Pack([Registry, Issuer], ["7", "8"], [FirstRoot, Root]));
        Assert.Equal("0x" + W("20") + roots, Pack([FirstRoot, Root]));
    }

    [Theory] // STATUS lines from a Go run against the same stub answers.
    [InlineData("0x1", "true")]
    [InlineData("0x0", "reverted")]
    [InlineData("0x2", "reverted")]
    [InlineData("", "reverted")]
    [InlineData("0x01", "error")]
    [InlineData("1", "error")]
    [InlineData("0x", "error")]
    public async Task ReceiptStatus(string status, string expected)
    {
        using var client = Client();
        _node.Reply = Receipt(status, Shape("single", Registry, Issuer, Root));
        if (expected == "true") Assert.True(await Anchored(client));
        else if (expected == "reverted")
            Assert.Equal(CredentialRegistryError.TxReverted, await ErrorOf(() => Anchored(client))); // CT-029
        else
            Assert.StartsWith("failed to get transaction receipt",
                (await Assert.ThrowsAsync<InvalidOperationException>(() => Anchored(client))).Message);
    }

    [Fact]
    public async Task ReceiptFailures()
    {
        using var client = Client();
        _node.Reply = "\"result\":null";
        Assert.Equal(CredentialRegistryError.TxNotFound, await ErrorOf(() => Anchored(client))); // CT-029
        Assert.Equal($"{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"{Tx}\"]}}",
            _node.Requests.Last());

        foreach (var reply in new[]
                 {
                     "\"nothing\":1",                                       // CT-031
                     "\"error\":{\"code\":-32000,\"message\":\"boom\"}",    // CT-036
                     "\"result\":{\"status\":\"0x1\",\"logs\":[]}",         // fields go-ethereum requires
                     Receipt("0x1", "{\"address\":\"0x11\",\"topics\":[],\"data\":\"0x\",\"transactionHash\":\"0x\"}"),
                 })
        {
            _node.Reply = reply;
            var e = await Assert.ThrowsAsync<InvalidOperationException>(() => Anchored(client));
            Assert.StartsWith("failed to get transaction receipt", e.Message);
        }

        _node.Status = 500;
        await Assert.ThrowsAsync<InvalidOperationException>(() => Anchored(client));
    }

    [Fact]
    public async Task ZeroRootIsNoWithoutAsking()
    {
        using var client = Client();
        Assert.False(await Anchored(client, root: Word(0))); // CT-034
        Assert.Empty(_node.Requests);                        // CT-035
    }

    [Fact]
    public async Task EmptyTrustedSetBelievesAnyoneAndOneAddressDoesNot()
    {
        _node.Reply = Receipt("0x1", Shape("single", Attacker, Issuer, Root));
        using var open = Client("");
        Assert.True(await Anchored(open));   // CT-005, CT-006
        using var closed = Client(Registry);
        Assert.False(await Anchored(closed)); // CT-007
    }

    [Fact]
    public async Task LogsOnlyClient()
    {
        using var client = Client("", Registry, Legacy); // CT-002
        _node.Reply = Receipt("0x1", Shape("batch", Registry, Issuer, Root));
        Assert.True(await Anchored(client)); // CT-003
        var request = new VerifyRequest { IssuerAddress = Issuer, Leaf = Root };
        foreach (var view in new Func<Task>[] // CT-004
                 {
                     () => client.VerifyVcHashOnChainAsync(request),
                     () => client.GetTreeRootAsync(Issuer, 7),
                     () => client.HasTreeAsync(Issuer, 7),
                 })
        {
            Assert.Equal(CredentialRegistryError.NoContractAddress, await ErrorOf(view));
        }
    }

    [Fact]
    public void ConstructorRefusals()
    {
        const string zero = "0x0000000000000000000000000000000000000000";
        string Message(Func<CredentialRegistry> make) => Assert.Throws<InvalidOperationException>(make).Message;

        Assert.Equal("RPC URL is required", Message(() => new CredentialRegistry(""))); // CT-001
        Assert.Contains("failed to connect", Message(() => new CredentialRegistry("localhost:8545")));
        Assert.Contains("zero address", Message(() => Client(zero)));                  // CT-008
        Assert.Contains("zero address", Message(() => Client(Registry, zero)));
        Assert.Contains("zero address", Message(() => Client("", zero)));
        Assert.Contains("zero address", Message(() => Client("", Registry, zero)));
        Assert.Contains("not a 20-byte hex address", Message(() => Client("0x12")));   // CT-009
        Assert.Contains("index 1", Message(() => Client("", Registry, "nope")));
        Assert.Contains("index 0", Message(() => Client(Registry, "")));
    }

    [Fact]
    public void RequestValidation()
    {
        var shortHash = "0x" + new string('a', 62);
        VerifyByTxRequest Valid() => new() { IssuerAddress = Issuer, Leaf = Root, TxHash = Tx };
        void Refused(Action<VerifyByTxRequest> mutate)
        {
            var request = Valid();
            mutate(request);
            Assert.Throws<InvalidOperationException>(request.Validate);
        }

        Valid().Validate();                                                     // CT-011
        Refused(r => r.IssuerAddress = "nope");
        Refused(r => r.TxHash = shortHash);
        Refused(r => r.TxHash = "");
        Refused(r => r.Leaf = shortHash);
        Refused(r => r.Leaf = "0X" + Root[2..]); // only a lowercase prefix is stripped, as Go
        Refused(r => r.Proof = [Root, "0x12"]);                                 // CT-012
        Refused(r => r.ContractAddress = "nope");
        new VerifyRequest { IssuerAddress = Issuer, Leaf = Root[2..] }.Validate(); // CT-010
        Assert.Throws<InvalidOperationException>(new VerifyRequest { IssuerAddress = "x", Leaf = Root }.Validate);
        Assert.Throws<InvalidOperationException>(new VerifyRequest { IssuerAddress = Issuer, Leaf = shortHash }.Validate);
    }

    [Fact]
    public async Task FoldProofVectors()
    {
        byte[] a = Fill(0x0a), b = Fill(0x0b), c = Fill(0x0c), d = Fill(0x0d);
        var ab = CredentialRegistry.FoldProof(a, [b]);
        var cd = CredentialRegistry.FoldProof(c, [d]);
        Assert.Equal("0d0f9871649057367c9802ed72c3863f53b2d28ae3d10ece2d4ef0d2f9213784", Hex(ab)); // CT-015
        Assert.Equal("a78da4b40ad7c76e57773b6c802b39256e94ebfa892b23611f791d93e762753f", Hex(cd));
        Assert.Equal(ab, CredentialRegistry.FoldProof(b, [a]));                                     // CT-014
        const string root = "94d1872730575cc36cfe8dc134c661933532c76cacf4512666feeb402206ca29";
        foreach (var (leaf, sibling, node) in new[] { (a, b, cd), (b, a, cd), (c, d, ab), (d, c, ab) })
        {
            Assert.Equal(root, Hex(CredentialRegistry.FoldProof(leaf, [sibling, node])));           // CT-016
        }
        Assert.NotEqual(root, Hex(CredentialRegistry.FoldProof(a, [c, cd])));
        Assert.NotEqual(root, Hex(CredentialRegistry.FoldProof(Fill(0x0e), [b, cd])));
        Assert.Equal(a, CredentialRegistry.FoldProof(a, []));                                       // CT-017
        Assert.Equal(root, Hex(CredentialRegistry.FoldProof(ab, [cd])));                            // CT-018

        // CT-013: bad hex of the right length passes Validate but not decoding.
        using var client = Client();
        var request = new VerifyByTxRequest { IssuerAddress = Issuer, Leaf = "0x" + new string('g', 64), TxHash = Tx };
        Assert.StartsWith("invalid leaf",
            (await Assert.ThrowsAsync<InvalidOperationException>(() => client.VerifyVcHashByTxAsync(request))).Message);
        static byte[] Fill(byte v) => Enumerable.Repeat(v, 32).ToArray();
    }

    [Fact]
    public async Task VerifyByTx()
    {
        string leaf = Word(0xa1), sibling = Word(0xb2);
        var root = "0x" + Hex(CredentialRegistry.FoldProof(Bytes(leaf), [Bytes(sibling)]));
        using var client = Client(Registry, Legacy);
        VerifyByTxRequest Request() => new() { IssuerAddress = Issuer, Leaf = leaf, Proof = [sibling], TxHash = Tx };
        async Task<bool> Verify(Action<VerifyByTxRequest>? mutate = null)
        {
            var request = Request();
            mutate?.Invoke(request);
            return await client.VerifyVcHashByTxAsync(request);
        }

        _node.Reply = Receipt("0x1", Shape("batch", Registry, Issuer, root));
        Assert.True(await Verify());                                              // CT-037
        Assert.False(await Verify(r => r.Proof = [Word(0xee)]));                  // CT-038
        Assert.False(await Verify(r => r.Leaf = Word(0xef)));
        Assert.False(await Verify(r => r.IssuerAddress = Other));
        Assert.True(await Verify(r => r.ContractAddress = Registry));             // CT-042
        Assert.False(await Verify(r => r.ContractAddress = Legacy));
        Assert.Equal(CredentialRegistryError.UntrustedContract,
            await ErrorOf(() => Verify(r => r.ContractAddress = Attacker)));
        Assert.True(await Verify(r => r.TreeIndex = 12345));                      // CT-044
        await Assert.ThrowsAsync<InvalidOperationException>(() => Verify(r => r.TxHash = "0x1")); // CT-043
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.VerifyVcHashByTxAsync(null!));

        foreach (var shape in new[] { "legacySingle", "legacyBatch" })            // CT-041
        {
            _node.Reply = Receipt("0x1", Shape(shape, Registry, Issuer, root));
            Assert.True(await Verify());
        }
        _node.Reply = Receipt("0x0");
        Assert.False(await Verify());                                             // CT-039
        _node.Reply = "\"result\":null";
        Assert.Equal(CredentialRegistryError.TxNotFound, await ErrorOf(() => Verify())); // CT-040
    }

    [Fact]
    public async Task LegacyAnchoredRoot()
    {
        using var client = Client();
        _node.Reply = Receipt("0x1", "null", Shape("legacyBatch", Registry, Issuer, Root)); // CT-047
        Assert.Equal(Bytes(Root), await client.GetAnchoredRootAsync(Tx, Issuer, 8));        // CT-045
        Assert.Equal(CredentialRegistryError.RootNotAnchored,
            await ErrorOf(() => client.GetAnchoredRootAsync(Tx, Issuer, 7)));
        foreach (var shape in new[] { "single", "batch", "issuer" })                        // CT-046
        {
            _node.Reply = Receipt("0x1", Shape(shape, Registry, Issuer, Root));
            Assert.Equal(CredentialRegistryError.RootNotAnchored,
                await ErrorOf(() => client.GetAnchoredRootAsync(Tx, Issuer, 7)));
        }
        _node.Reply = Receipt("0x0");
        Assert.Equal(CredentialRegistryError.TxReverted,
            await ErrorOf(() => client.GetAnchoredRootAsync(Tx, Issuer, 7)));
    }

    [Fact]
    public async Task ViewCalls() // CT-048, CT-049
    {
        using var client = Client();
        _node.Reply = $"\"result\":\"{Word(1)}\"";

        // Calldata captured from the Go client for the same arguments.
        var issuerWord = W(Issuer) + W("7");
        string Sent()
        {
            using var request = JsonDocument.Parse(_node.Requests.Last());
            Assert.Equal("eth_call", request.RootElement.GetProperty("method").GetString());
            var parameters = request.RootElement.GetProperty("params");
            Assert.Equal("latest", parameters[1].GetString());
            Assert.Equal(Registry, parameters[0].GetProperty("to").GetString());
            Assert.Equal("0x0000000000000000000000000000000000000000", parameters[0].GetProperty("from").GetString());
            return parameters[0].GetProperty("input").GetString()!;
        }

        Assert.True(await client.VerifyVcHashOnChainAsync(new VerifyRequest
        {
            IssuerAddress = Issuer, TreeIndex = 7, Leaf = Word(0xa1), Proof = [Word(0xb2), Word(0xc3)],
        }));
        Assert.Equal("0xed6cf0f3" + issuerWord + W("a1") + W("80") + W("2") + W("b2") + W("c3"), Sent());

        Assert.Equal(Bytes(Word(1)), await client.GetTreeRootAsync(Issuer, 7));
        Assert.Equal("0xf1a4d25c" + issuerWord, Sent());
        Assert.True(await client.HasTreeAsync(Issuer, 7));
        Assert.Equal("0x5e51777d" + issuerWord, Sent());

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.GetTreeRootAsync("nope", 7));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.HasTreeAsync("nope", 7));

        _node.Reply = $"\"result\":\"{Word(0)}\"";
        Assert.False(await client.HasTreeAsync(Issuer, 7));
        Assert.Equal(new byte[32], await client.GetTreeRootAsync(Issuer, 7));

        foreach (var reply in new[]
                 {
                     "\"result\":\"0x\"", $"\"result\":\"{Word(2)}\"", "\"error\":{\"code\":3,\"message\":\"reverted\"}",
                 })
        {
            _node.Reply = reply;
            var e = await Assert.ThrowsAsync<InvalidOperationException>(() => client.HasTreeAsync(Issuer, 7));
            Assert.StartsWith("treeExists call failed", e.Message);
        }
    }
}
