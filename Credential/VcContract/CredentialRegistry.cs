using System.Numerics;
using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;

namespace Pila.CredentialSdk.DidComm.Credential.VcContract;

/// <summary>
/// Read-only client for the Credential Registry contract (Go <c>credential/vccontract</c>): was a VC hash
/// anchored by this issuer? Needs no key and no gas.
/// <para>
/// WARNING: naming no address at all (neither <c>contractAddress</c> nor <c>alsoTrust</c>) disables the
/// emitter check. The event signatures are public, so anyone can then forge an anchoring that verifies as
/// true. Always name at least one deployment, and list every past one.
/// </para>
/// </summary>
public sealed class CredentialRegistry : IDisposable
{
    private static readonly string TreeRootAnchored = Topic("TreeRootAnchored(address,bytes32)");
    private static readonly string BatchRootsAnchored = Topic("BatchRootsAnchored(address[],bytes32[])");
    private static readonly string IssuerRootsAnchored = Topic("IssuerRootsAnchored(address,bytes32[])");
    private static readonly string TreeUpdated = Topic("TreeUpdated(address,uint256,bytes32)");
    private static readonly string BatchTreesUpdated = Topic("BatchTreesUpdated(address[],uint256[],bytes32[])");

    private readonly HttpClient _http;
    private readonly Uri _rpc;
    private readonly string? _contract;
    private readonly HashSet<string> _trusted = [];

    /// <param name="rpcUrl">http or https JSON-RPC endpoint.</param>
    /// <param name="contractAddress">Target of the legacy view calls, also trusted. "" when unused.</param>
    /// <param name="alsoTrust">Further emitters whose logs are believed; never called.</param>
    public CredentialRegistry(string rpcUrl, string contractAddress = "", params string[] alsoTrust)
    {
        if (string.IsNullOrEmpty(rpcUrl)) throw new InvalidOperationException("RPC URL is required");

        if (!string.IsNullOrEmpty(contractAddress))
        {
            _contract = ParseContractAddress(contractAddress, "invalid contract address");
            _trusted.Add(_contract);
        }
        for (var i = 0; i < (alsoTrust?.Length ?? 0); i++)
        {
            _trusted.Add(ParseContractAddress(alsoTrust![i], $"invalid contract address in alsoTrust at index {i}"));
        }

        if (!Uri.TryCreate(rpcUrl, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException($"failed to connect to RPC \"{rpcUrl}\": only http and https are supported");
        }
        _rpc = uri;
        _http = new HttpClient();
    }

    public void Dispose() => _http.Dispose();

    /// <summary>
    /// The root a leaf and its sibling path produce: keccak256 of each pair in ascending byte order, leaves
    /// unhashed. An inner node folds to the root too, so always compute the leaf from the VC yourself.
    /// </summary>
    public static byte[] FoldProof(byte[] leaf, IEnumerable<byte[]>? proof)
    {
        Require32(leaf, nameof(leaf));
        var computed = leaf.ToArray();
        foreach (var sibling in proof ?? [])
        {
            Require32(sibling, nameof(proof));
            computed = HashPair(computed, sibling);
        }
        return computed;
    }

    internal static byte[] HashPair(byte[] a, byte[] b) =>
        a.AsSpan().SequenceCompareTo(b) < 0 ? EthCrypto.Keccak256(a, b) : EthCrypto.Keccak256(b, a);

    /// <summary>
    /// The recommended check. False means the chain was asked and does not attest the leaf (including a
    /// reverted transaction); an exception means it could not be asked.
    /// </summary>
    public async Task<bool> VerifyVcHashByTxAsync(VerifyByTxRequest request, CancellationToken ct = default)
    {
        if (request == null) throw new InvalidOperationException("verify request is required");
        request.Validate();

        var (leaf, proof) = DecodeLeafAndProof(request);
        var txHash = Hash32(request.TxHash, "invalid tx hash");
        var root = FoldProof(leaf, proof);
        try
        {
            return string.IsNullOrEmpty(request.ContractAddress)
                ? await IsRootAnchoredCoreAsync(txHash, Hex.ToAddress(request.IssuerAddress), root, null, ct)
                : await IsRootAnchoredAtContractAsync(
                    Hex.ToHex(txHash), request.IssuerAddress, root, request.ContractAddress, ct);
        }
        catch (CredentialRegistryException e) when (e.Error == CredentialRegistryError.TxReverted)
        {
            return false;
        }
    }

    /// <summary>Whether <paramref name="txHash"/> records the issuer anchoring <paramref name="root"/>.</summary>
    public async Task<bool> IsRootAnchoredAsync(
        string txHash, string issuerAddress, byte[] root, CancellationToken ct = default)
    {
        Require32(root, nameof(root));
        return await IsRootAnchoredCoreAsync(
            Hash32(txHash, "invalid tx hash"), Address(issuerAddress, "issuer"), root, null, ct);
    }

    /// <summary><see cref="IsRootAnchoredAsync"/> restricted to one emitter, which must already be trusted.</summary>
    public async Task<bool> IsRootAnchoredAtContractAsync(
        string txHash, string issuerAddress, byte[] root, string contractAddress, CancellationToken ct = default)
    {
        var emitter = Address(contractAddress, "contract");
        if (!Trusts(emitter))
        {
            throw new CredentialRegistryException(CredentialRegistryError.UntrustedContract,
                $"contract address is not in this client's trusted set: {emitter}");
        }
        Require32(root, nameof(root));
        return await IsRootAnchoredCoreAsync(
            Hash32(txHash, "invalid tx hash"), Address(issuerAddress, "issuer"), root, emitter, ct);
    }

    [Obsolete("The current contract has no verifyVC; use VerifyVcHashByTxAsync.")]
    public async Task<bool> VerifyVcHashOnChainAsync(VerifyRequest request, CancellationToken ct = default)
    {
        RequireContract("verifyVC");
        if (request == null) throw new InvalidOperationException("verify request is required");
        request.Validate();
        var (leaf, proof) = DecodeLeafAndProof(request);

        var output = await EthCallAsync("verifyVC", AbiCodec.EncodeFunction(
            "verifyVC(address,uint256,bytes32,bytes32[])",
            AbiValue.Address(request.IssuerAddress),
            Uint256(request.TreeIndex),
            AbiValue.Bytes32(leaf),
            AbiValue.Bytes32Array(proof.Select(p => Hex.ToHex(p)))), ct);
        return Bool(output, "verifyVC");
    }

    /// <summary>Stored root of (issuer, tree index); all zero means no tree.</summary>
    [Obsolete("The current contract has no getTreeRoot; use IsRootAnchoredAsync.")]
    public async Task<byte[]> GetTreeRootAsync(string issuerAddress, ulong treeIndex, CancellationToken ct = default)
    {
        RequireContract("getTreeRoot");
        var output = await EthCallAsync("getTreeRoot", AbiCodec.EncodeFunction(
            "getTreeRoot(address,uint256)",
            AbiValue.Address(Address(issuerAddress, "issuer")), Uint256(treeIndex)), ct);
        return output[..32];
    }

    [Obsolete("The current contract has no treeExists; use IsRootAnchoredAsync.")]
    public async Task<bool> HasTreeAsync(string issuerAddress, ulong treeIndex, CancellationToken ct = default)
    {
        RequireContract("treeExists");
        var output = await EthCallAsync("treeExists", AbiCodec.EncodeFunction(
            "treeExists(address,uint256)",
            AbiValue.Address(Address(issuerAddress, "issuer")), Uint256(treeIndex)), ct);
        return Bool(output, "treeExists");
    }

    /// <summary>
    /// Reads the legacy BatchTreesUpdated event only, so "not anchored" is not a verdict for current anchorings.
    /// </summary>
    [Obsolete("Reads the legacy event only; use IsRootAnchoredAsync.")]
    public async Task<byte[]> GetAnchoredRootAsync(
        string txHash, string issuerAddress, ulong treeIndex, CancellationToken ct = default)
    {
        var tx = Hash32(txHash, "invalid tx hash");
        var issuer = Address(issuerAddress, "issuer");
        foreach (var log in await SuccessfulLogsAsync(tx, ct))
        {
            if (log == null || !Trusts(log.Address)) continue;
            if (log.Topics.Length == 0 || Hex.ToHex(log.Topics[0]) != BatchTreesUpdated) continue;

            var issuers = Words(log.Data, 0);
            var indices = Words(log.Data, 1);
            var roots = Words(log.Data, 2);
            if (issuers == null || indices == null || roots == null) continue;
            if (issuers.Length != indices.Length || issuers.Length != roots.Length) continue;

            for (var i = 0; i < issuers.Length; i++)
            {
                if (WordAddress(issuers[i]) == issuer && Uint(indices[i], 0) == treeIndex) return roots[i];
            }
        }
        throw new CredentialRegistryException(CredentialRegistryError.RootNotAnchored,
            "transaction did not anchor a root for this issuer and tree index");
    }

    private async Task<bool> IsRootAnchoredCoreAsync(
        byte[] txHash, string issuer, byte[] root, string? emitter, CancellationToken ct)
    {
        // The contract refuses an empty root, so no transaction can have anchored it: a verdict, not an error.
        if (root.All(b => b == 0)) return false;

        foreach (var log in await SuccessfulLogsAsync(txHash, ct))
        {
            if (log == null) continue;
            // The emitter is checked before anything is decoded.
            if (emitter != null ? log.Address != emitter : !Trusts(log.Address)) continue;
            if (log.Topics.Length != 0 && LogAnchors(log, issuer, root)) return true;
        }
        return false;
    }

    private static bool LogAnchors(Log log, string issuer, byte[] root)
    {
        var id = Hex.ToHex(log.Topics[0]);
        if (id == TreeRootAnchored)
        {
            return log.Topics.Length == 3 && WordAddress(log.Topics[1]) == issuer && Same(log.Topics[2], root);
        }
        if (id == BatchRootsAnchored)
        {
            return PairPresent(Words(log.Data, 0), Words(log.Data, 1), issuer, root);
        }
        if (id == IssuerRootsAnchored)
        {
            return log.Topics.Length == 2 && WordAddress(log.Topics[1]) == issuer &&
                   Words(log.Data, 0) is { } roots && roots.Any(r => Same(r, root));
        }
        if (id == TreeUpdated)
        {
            return log.Topics.Length == 3 && WordAddress(log.Topics[1]) == issuer &&
                   log.Data.Length >= 32 && Same(log.Data[..32], root);
        }
        if (id == BatchTreesUpdated)
        {
            // The index array must decode, but its length is not compared.
            return Words(log.Data, 1) != null && PairPresent(Words(log.Data, 0), Words(log.Data, 2), issuer, root);
        }
        return false;
    }

    // Unequal arrays are refused outright rather than matched on their common prefix.
    private static bool PairPresent(byte[][]? issuers, byte[][]? roots, string issuer, byte[] root)
    {
        if (issuers == null || roots == null || issuers.Length != roots.Length) return false;
        for (var i = 0; i < issuers.Length; i++)
        {
            if (WordAddress(issuers[i]) == issuer && Same(roots[i], root)) return true;
        }
        return false;
    }

    /// <summary>The ABI dynamic array whose offset sits in head slot <paramref name="slot"/>; null if malformed.</summary>
    private static byte[][]? Words(byte[] data, int slot)
    {
        var head = slot * 32;
        if (head + 32 > data.Length) return null;
        var start = Uint(data, head) + 32;
        if (start > data.Length) return null;
        var count = Uint(data, (int)start - 32);
        if (start + count * 32 > data.Length) return null;
        var words = new byte[(int)count][];
        for (var i = 0; i < words.Length; i++)
        {
            var at = (int)start + i * 32;
            words[i] = data[at..(at + 32)];
        }
        return words;
    }

    private static BigInteger Uint(byte[] data, int offset) =>
        new(data.AsSpan(offset, 32), isUnsigned: true, isBigEndian: true);

    // An address is the last 20 bytes of its 32-byte word.
    private static string WordAddress(byte[] word) => Hex.ToHex(word[12..]);

    private static bool Same(byte[] a, byte[] b) => a.AsSpan().SequenceEqual(b);

    private bool Trusts(string address) => _trusted.Count == 0 || _trusted.Contains(address);

    // ---- JSON-RPC ----

    private sealed record Log(string Address, byte[][] Topics, byte[] Data);

    private async Task<List<Log?>> SuccessfulLogsAsync(byte[] txHash, CancellationToken ct)
    {
        (bool Success, List<Log?> Logs)? receipt;
        try
        {
            var result = await RpcAsync("eth_getTransactionReceipt", [Hex.ToHex(txHash)], ct);
            receipt = result.ValueKind == JsonValueKind.Null ? null : ParseReceipt(result);
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            throw new InvalidOperationException($"failed to get transaction receipt: {e.Message}", e);
        }
        if (receipt is not { } found)
        {
            throw new CredentialRegistryException(CredentialRegistryError.TxNotFound, "transaction not found");
        }
        if (!found.Success)
        {
            throw new CredentialRegistryException(CredentialRegistryError.TxReverted, "transaction reverted");
        }
        return found.Logs;
    }

    // Refuses what go-ethereum's types.Receipt refuses to unmarshal, so a damaged answer is never a verdict.
    private static (bool, List<Log?>) ParseReceipt(JsonElement receipt)
    {
        foreach (var name in new[] { "cumulativeGasUsed", "logsBloom", "transactionHash", "gasUsed" })
        {
            Field(receipt, name);
        }

        var success = false;
        if (receipt.TryGetProperty("status", out var status) && status.ValueKind != JsonValueKind.Null)
        {
            var s = status.GetString()!;
            // hexutil.Uint64: "" is 0; otherwise 0x plus 1-16 digits without a leading zero.
            if (s.Length != 0 &&
                (s.Length is < 3 or > 18 || !s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ||
                 !s[2..].All(Uri.IsHexDigit) || (s.Length > 3 && s[2] == '0')))
            {
                throw new FormatException($"invalid receipt status: {s}");
            }
            success = s.Length == 3 && s[2] == '1';
        }

        var logs = new List<Log?>();
        foreach (var log in Field(receipt, "logs").EnumerateArray())
        {
            if (log.ValueKind == JsonValueKind.Null)
            {
                logs.Add(null);
                continue;
            }
            Field(log, "transactionHash");
            logs.Add(new Log(
                Hex.ToHex(Data(Field(log, "address"), 20)),
                Field(log, "topics").EnumerateArray().Select(t => Data(t, 32)).ToArray(),
                Data(Field(log, "data"))));
        }
        return (success, logs);
    }

    private static JsonElement Field(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null
            ? value
            : throw new FormatException($"missing required field '{name}'");

    /// <summary>go-ethereum hexutil bytes: a 0x-prefixed even-length string ("" is empty).</summary>
    private static byte[] Data(JsonElement value, int? length = null)
    {
        var s = value.GetString() ?? throw new FormatException("expected a hex string");
        if (s.Length != 0 && !s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            throw new FormatException("hex string without 0x prefix");
        }
        var bytes = s.Length == 0 ? [] : Convert.FromHexString(s.AsSpan(2));
        if (length != null && bytes.Length != length) throw new FormatException($"expected {length} bytes");
        return bytes;
    }

    private async Task<byte[]> EthCallAsync(string function, byte[] input, CancellationToken ct)
    {
        try
        {
            var call = new Dictionary<string, string>
            {
                ["from"] = "0x0000000000000000000000000000000000000000",
                ["to"] = _contract!,
                ["input"] = Hex.ToHex(input),
            };
            var output = Data(await RpcAsync("eth_call", [call, "latest"], ct));
            if (output.Length == 0 || output.Length % 32 != 0)
            {
                throw new FormatException($"improperly formatted output of {output.Length} bytes");
            }
            return output;
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            throw new InvalidOperationException($"{function} call failed: {e.Message}", e);
        }
    }

    private async Task<JsonElement> RpcAsync(string method, object[] parameters, CancellationToken ct)
    {
        var body = JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 1, method, @params = parameters });
        using var content = new StringContent(body, Encoding.UTF8, "application/json");
        using var response = await _http.PostAsync(_rpc, content, ct);
        response.EnsureSuccessStatusCode();
        using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
        var reply = document.RootElement;
        if (reply.TryGetProperty("error", out var error) && error.ValueKind != JsonValueKind.Null)
        {
            throw new InvalidOperationException(error.GetRawText());
        }
        return reply.TryGetProperty("result", out var result)
            ? result.Clone()
            : throw new InvalidOperationException("JSON-RPC response has no result");
    }

    // ---- input helpers ----

    private void RequireContract(string function)
    {
        if (_contract == null)
        {
            throw new CredentialRegistryException(CredentialRegistryError.NoContractAddress,
                $"no contract address configured: {function} is a call on the contract that keeps roots in storage");
        }
    }

    private static string ParseContractAddress(string value, string what)
    {
        if (!Hex.IsAddress(value))
        {
            throw new InvalidOperationException($"{what}: \"{value}\" is not a 20-byte hex address");
        }
        var address = Hex.ToAddress(value);
        return address.AsSpan(2).Trim('0').IsEmpty
            ? throw new InvalidOperationException($"{what}: the zero address names no deployment")
            : address;
    }

    private static string Address(string value, string what) =>
        Hex.IsAddress(value)
            ? Hex.ToAddress(value)
            : throw new InvalidOperationException($"invalid {what} address: \"{value}\"");

    private static byte[] Hash32(string value, string what)
    {
        byte[] bytes;
        try
        {
            bytes = Hex.Decode(value ?? "");
        }
        catch (FormatException e)
        {
            throw new InvalidOperationException($"{what}: invalid hex: {e.Message}", e);
        }
        return bytes.Length == 32
            ? bytes
            : throw new InvalidOperationException($"{what}: length must be 32 bytes, got {bytes.Length}");
    }

    private static (byte[] Leaf, byte[][] Proof) DecodeLeafAndProof(VerifyRequest request) =>
        (Hash32(request.Leaf, "invalid leaf"),
            (request.Proof ?? []).Select((p, i) => Hash32(p, $"proof element {i}")).ToArray());

    private static void Require32(byte[] value, string name)
    {
        if (value is not { Length: 32 }) throw new InvalidOperationException($"{name}: length must be 32 bytes");
    }

    private static AbiValue Uint256(ulong value) => new(false, AbiCodec.PadUint(value));

    private static bool Bool(byte[] output, string function) =>
        output.AsSpan(0, 31).IndexOfAnyExcept((byte)0) < 0 && output[31] <= 1
            ? output[31] == 1
            : throw new InvalidOperationException($"{function} call failed: improperly encoded boolean value");

    private static string Topic(string signature) => EthCrypto.Keccak256Hex(Encoding.UTF8.GetBytes(signature));
}
