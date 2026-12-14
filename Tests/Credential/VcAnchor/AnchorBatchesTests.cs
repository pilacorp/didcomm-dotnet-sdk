using Newtonsoft.Json;
using Pila.CredentialSdk.DidComm.Credential.VcAnchor;
using Pila.CredentialSdk.DidComm.Credential.VcContract;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.VcAnchor;

public class AnchorBatchesTests
{
    private static string H(int n) => "0x" + n.ToString("x64");

    private static Batch Build(int n) => AnchorBatches.BuildBatch(new BatchInput
    {
        IssuerDid = "did:example:issuer",
        ExternalTreeId = "tree-1",
        VcHashes = Enumerable.Range(1, n).Select(H).ToArray(),
    });

    [Theory] // roots and digests printed by Go for hashes 1..n
    [InlineData(1, "0000000000000000000000000000000000000000000000000000000000000001",
        "b10e2d527612073b26eecdfd717e6a320cf44b4afac2b0732d9fcbe2b7fa0cf6")]
    [InlineData(2, "e90b7bceb6e7df5418fb78d8ee546e97c83a08bbccc01a0644d599ccd2a7c2e0",
        "e90b7bceb6e7df5418fb78d8ee546e97c83a08bbccc01a0644d599ccd2a7c2e0")]
    [InlineData(3, "065199af802af0eb8e82c6d4d7f13466a3678f1cfe3c735a7682cc2feb11791c",
        "6e0c627900b24bd432fe7b1f713f1b0744091a646a9fe4a65a18dfed21f2949c")]
    [InlineData(4, "0c48ddc2b8d6d066c52fc608d4d0254f418bea6cd8424fe95390ac87323f9c9f",
        "392791df626408017a264f53fde61065d5a93a32b60171df9d8a46afdf82992d")]
    [InlineData(5, "9b4c27c1b2281aa6ceb806b0c37589d75a1c433399433f136e5af3a6c890435b",
        "5917e5a395fb9b454434de59651d36822a9e29c5ec57474df3e67937b969460c")]
    [InlineData(7, "19956dc4fe07588796db88a77e243a622af9e3ce6ea3ae23f3e3b9c6f5394840",
        "dc0f375e737e67a9da47e3f3d3caafe3435f5bcf1bb0980453eedbd45cd33547")]
    [InlineData(10000, "f5e995809acc60807be99bbe1c61057be80fbfe105c9218e9ff8f0d5ee13780d",
        "98a37e2f4415b05fd6729bb1772323cd0bcd54d084ccf5fc9f320c1c4823e874")]
    public void GoRootsAndDigests(int n, string root, string digest)
    {
        var batch = Build(n);
        Assert.Equal("0x" + root, batch.Root);          // AN-009
        Assert.Equal("0x" + digest, batch.LeavesDigest); // AN-010
        Assert.Equal(n, batch.LeafCount);                // AN-004 (10000 accepted)
        Assert.Equal(AnchorBatches.HashSchemeKeccak256SortedPairsNoLeafHashV1, batch.HashScheme);
    }

    [Fact]
    public void GoWireFormat()
    {
        var batch = Build(5);
        Assert.Equal(
            "{\"issuer_did\":\"did:example:issuer\",\"external_tree_id\":\"tree-1\"," +
            "\"root\":\"0x9b4c27c1b2281aa6ceb806b0c37589d75a1c433399433f136e5af3a6c890435b\",\"leaf_count\":5," +
            "\"hash_scheme\":\"keccak256-sorted-pairs-no-leaf-hash-v1\"," +
            "\"leaves_digest\":\"0x5917e5a395fb9b454434de59651d36822a9e29c5ec57474df3e67937b969460c\"}",
            JsonConvert.SerializeObject(batch));

        // Receipt for the odd last leaf: its first sibling is itself.
        const string receipt =
            "{\"issuer_did\":\"did:example:issuer\",\"external_tree_id\":\"tree-1\"," +
            "\"vc_hash\":\"0x0000000000000000000000000000000000000000000000000000000000000005\",\"leaf_index\":4," +
            "\"leaf_count\":5,\"root\":\"0x9b4c27c1b2281aa6ceb806b0c37589d75a1c433399433f136e5af3a6c890435b\"," +
            "\"proof\":[\"0x0000000000000000000000000000000000000000000000000000000000000005\"," +
            "\"0x458b30c2d72bfd2c6317304a4594ecbafe5f729d3111b65fdc3a33bd48e5432d\"," +
            "\"0x0c48ddc2b8d6d066c52fc608d4d0254f418bea6cd8424fe95390ac87323f9c9f\"]," +
            "\"hash_scheme\":\"keccak256-sorted-pairs-no-leaf-hash-v1\"}";
        Assert.Equal(receipt, JsonConvert.SerializeObject(batch.Receipt(H(5))));
        Assert.True(AnchorBatches.VerifyReceiptLocal(
            JsonConvert.DeserializeObject<Receipt>(receipt)!, batch.Root, 5));
        Assert.Contains("\"tx_hash\":\"0xtx\",\"hash_scheme\"",
            JsonConvert.SerializeObject(batch.Receipt(H(1), "0xtx")));
        Assert.Contains("\"proof\":[],", JsonConvert.SerializeObject(Build(1).Receipt(H(1))));

        var stored = new StoredBatch
        {
            IssuerDid = "d", ExternalTreeId = "t", Root = "r", LeafCount = 1, HashScheme = "s", LeavesDigest = "x",
            OrderedVcHashes = ["a"], Status = "created",
        };
        const string prefix =
            "{\"issuer_did\":\"d\",\"external_tree_id\":\"t\",\"root\":\"r\",\"leaf_count\":1,\"hash_scheme\":\"s\"," +
            "\"leaves_digest\":\"x\",\"ordered_vc_hashes\":[\"a\"],";
        Assert.Equal(prefix + "\"status\":\"created\",\"created_at_unix\":0,\"last_modified_unix\":0}",
            JsonConvert.SerializeObject(stored));
        Assert.Equal(
            prefix + "\"tx_hash\":\"0xab\",\"status\":\"anchored\",\"anchored_at_unix\":5,\"created_at_unix\":1," +
            "\"last_modified_unix\":2}",
            JsonConvert.SerializeObject(stored with
            {
                TxHash = "0xab", Status = "anchored", AnchoredAtUnix = 5, CreatedAtUnix = 1, LastModifiedUnix = 2,
            }));

        // A batch restored from JSON has no leaves.
        var restored = JsonConvert.DeserializeObject<Batch>(JsonConvert.SerializeObject(batch))!;
        Assert.Contains("not in batch", Assert.Throws<InvalidOperationException>(() => restored.Receipt(H(1))).Message);
    }

    [Fact]
    public void EveryLeafOfEveryShapeVerifies() // AN-011, AN-012, and CT fold compatibility
    {
        for (var n = 1; n <= 40; n++)
        {
            var batch = Build(n);
            var want = (int)Math.Ceiling(Math.Log2(n));
            for (var i = 0; i < n; i++)
            {
                var receipt = batch.Receipt(H(i + 1));
                Assert.Equal(want, receipt.Proof.Count);
                Assert.Equal(i, receipt.LeafIndex);
                Assert.Equal(n, receipt.LeafCount);
                Assert.True(AnchorBatches.VerifyReceiptLocal(receipt, batch.Root, n));
                var folded = CredentialRegistry.FoldProof(
                    Convert.FromHexString(receipt.VcHash[2..]),
                    receipt.Proof.Select(p => Convert.FromHexString(p[2..])));
                Assert.Equal(batch.Root[2..], Convert.ToHexString(folded).ToLowerInvariant());
            }
        }
    }

    [Fact]
    public void BuildRefusals()
    {
        string Refused(string issuer, string tree, params string[] hashes) =>
            Assert.Throws<InvalidOperationException>(() => AnchorBatches.BuildBatch(
                new BatchInput { IssuerDid = issuer, ExternalTreeId = tree, VcHashes = hashes })).Message;

        Assert.Equal("issuer_did is required", Refused("", "t", H(1)));       // AN-005
        Assert.Equal("external_tree_id is required", Refused("d", "", H(1)));
        Assert.Equal("vc_hashes is required", Refused("d", "t"));
        Assert.Contains("duplicate vc_hash", Refused("d", "t", H(1), H(1)[2..])); // AN-003
        Assert.Contains("invalid 32-byte hash", Refused("d", "t", "0x" + new string('z', 64))); // AN-007
        Assert.Contains("got 31 bytes", Refused("d", "t", new string('a', 62)));
        Assert.Contains("invalid 32-byte hash", Refused("d", "t", "0x0x" + new string('a', 64)));
        Assert.Contains("too many vc_hashes", Refused("d", "t", Enumerable.Range(1, 10001).Select(H).ToArray()));

        var upper = "  0X" + new string('A', 64) + "\n"; // AN-006
        var batch = AnchorBatches.BuildBatch(new BatchInput { IssuerDid = "d", ExternalTreeId = "t", VcHashes = [upper] });
        Assert.Equal("0x" + new string('a', 64), batch.Root);
        Assert.Equal(batch.Root, batch.Receipt(upper).VcHash);
        Assert.Contains("not in batch", Assert.Throws<InvalidOperationException>(() => batch.Receipt(H(1))).Message); // AN-008
    }

    [Fact]
    public void ReceiptFromThirdLeaf() // AN-001, AN-002
    {
        var batch = Build(4);
        Assert.Matches("^0x[0-9a-f]{64}$", batch.Root);
        var receipt = batch.Receipt(H(3));
        Assert.Equal((2, 2), (receipt.LeafIndex, receipt.Proof.Count));
        Assert.True(AnchorBatches.VerifyReceiptLocal(receipt, batch.Root, 4));
    }

    [Fact]
    public void ForgedReceiptsAreRefused()
    {
        var batch = Build(4);
        var receipt = batch.Receipt(H(1));
        bool Verify(Receipt r, int count = 4) => AnchorBatches.VerifyReceiptLocal(r, batch.Root, count);

        Assert.False(Verify(receipt with { VcHash = H(9) })); // AN-013
        var inner = "0x" + Convert.ToHexString(CredentialRegistry.FoldProof(
            Convert.FromHexString(H(1)[2..]), [Convert.FromHexString(H(2)[2..])])).ToLowerInvariant();
        var forged = receipt with { VcHash = inner, Proof = [receipt.Proof[1]] };
        Assert.False(Verify(forged));                              // AN-014
        Assert.False(Verify(forged with { LeafCount = 2 }));       // AN-015
        Assert.Throws<InvalidOperationException>(() => Verify(receipt, 0)); // AN-016
        Assert.Throws<InvalidOperationException>(() => Verify(receipt, -1));
        Assert.False(Verify(receipt with { LeafCount = 0 }));      // AN-017
        var foreign = Build(3).Receipt(H(1));
        Assert.False(Verify(foreign));                             // AN-018
        Assert.False(Verify(foreign with { Root = batch.Root }));  // AN-019
        Assert.Contains("unsupported hash_scheme", Assert.Throws<InvalidOperationException>( // AN-020
            () => Verify(receipt with { HashScheme = "other" })).Message);

        // AN-021
        Assert.Throws<InvalidOperationException>(() => Verify(receipt with { VcHash = "zz" }));
        Assert.Throws<InvalidOperationException>(() => Verify(receipt with { Root = "zz" }));
        Assert.Contains("invalid anchored root", Assert.Throws<InvalidOperationException>(
            () => AnchorBatches.VerifyReceiptLocal(receipt, "zz", 4)).Message);
        Assert.Contains("invalid proof[1]", Assert.Throws<InvalidOperationException>(
            () => Verify(receipt with { Proof = [receipt.Proof[0], "zz"] })).Message);
        Assert.False(Verify(receipt with { Proof = ["zz"] }));          // length is checked first
        Assert.False(Verify(receipt with { LeafCount = 3, Proof = ["zz", "zz"] }));
    }

    // Go has no receipt parser: a receipt is read by encoding/json through its tags. Expected values printed by Go's
    // json.Unmarshal into vcanchor.Receipt.
    [Fact]
    public void ReceiptJsonIsReadAsGoReadsIt()
    {
        var full = Receipt.FromJson("""{"issuer_did":"d","external_tree_id":"t","vc_hash":"0xab","leaf_index":2,"leaf_count":4,"root":"0xr","proof":["0x1","0x2"],"tx_hash":"0xtx","hash_scheme":"s"}""");
        Assert.Equal("""{"issuer_did":"d","external_tree_id":"t","vc_hash":"0xab","leaf_index":2,"leaf_count":4,"root":"0xr","proof":["0x1","0x2"],"tx_hash":"0xtx","hash_scheme":"s"}""",
            JsonConvert.SerializeObject(full));
        var receipt = Build(4).Receipt(H(3), "0xtx");
        Assert.Equal(JsonConvert.SerializeObject(receipt), JsonConvert.SerializeObject(Receipt.FromJson(JsonConvert.SerializeObject(receipt))));

        var mixed = Receipt.FromJson("""{"ISSUER_DID":"d","Leaf_Count":4,"Proof":["x"]}"""); // names in any case
        Assert.Equal(("d", 4, "x"), (mixed.IssuerDid, mixed.LeafCount, mixed.Proof[0]));
        var nulls = Receipt.FromJson("""{"leaf_count":null,"vc_hash":null,"proof":null,"issuer_did":"keep","issuer_did":null}""");
        Assert.Equal(("keep", 0, "", 0), (nulls.IssuerDid, nulls.LeafCount, nulls.VcHash, nulls.Proof.Count)); // null leaves it
        Assert.Equal(2, Receipt.FromJson("""{"leaf_count":1,"leaf_count":2}""").LeafCount); // the last wins
        Assert.Equal(["b", "c"], Receipt.FromJson("""{"proof":["a"],"proof":["b","c"]}""").Proof);
        Assert.Equal(["", "a"], Receipt.FromJson("""{"proof":[null,"a"]}""").Proof);
        Assert.Equal(-3, Receipt.FromJson("""{"leaf_index":-3}""").LeafIndex);
        Assert.Equal("s", Receipt.FromJson("""{"extra":{"a":1},"hash_scheme":"s"}""").HashScheme); // unknown members skipped
        Assert.Equal("�x", Receipt.FromJson("""{"vc_hash":"\ud800x"}""").VcHash);
        Assert.Equal("", Receipt.FromJson("null").HashScheme); // json.Unmarshal of null changes nothing

        // What Go refuses, and Newtonsoft coerces or reads as it likes.
        foreach (var bad in new[]
        {
            """{"leaf_count":"5"}""", """{"leaf_count":5.0}""", """{"leaf_count":1e2}""", """{"leaf_count":true}""",
            """{"vc_hash":5}""", """{"proof":"x"}""", "[]", "\"x\"", "{} x", "",
        })
        {
            Assert.ThrowsAny<System.Text.Json.JsonException>(() => Receipt.FromJson(bad));
        }
        // Go's int has 64 bits and accepts this; Receipt.LeafCount has 32.
        Assert.ThrowsAny<System.Text.Json.JsonException>(() => Receipt.FromJson("""{"leaf_count":2147483648}"""));
    }

    private sealed class MemoryStore : IBatchStore
    {
        public readonly Dictionary<(string, string), StoredBatch> Batches = [];
        public int Marks;

        public Task SaveBatchAsync(StoredBatch batch, CancellationToken ct = default)
        {
            var key = (batch.IssuerDid, batch.ExternalTreeId);
            if (Batches.TryGetValue(key, out var old))
            {
                return AnchorBatches.SameBatchContent(old, batch)
                    ? Task.CompletedTask
                    : Task.FromException(new BatchConflictException());
            }
            Batches[key] = batch;
            return Task.CompletedTask;
        }

        public Task<StoredBatch?> GetBatchAsync(string issuerDid, string externalTreeId, CancellationToken ct = default) =>
            Task.FromResult(Batches.GetValueOrDefault((issuerDid, externalTreeId)));

        public Task MarkAnchoredAsync(string issuerDid, string externalTreeId, string txHash, CancellationToken ct = default)
        {
            Marks++;
            Batches[(issuerDid, externalTreeId)] =
                Batches[(issuerDid, externalTreeId)] with { TxHash = txHash, Status = "anchored" };
            return Task.CompletedTask;
        }
    }

    private static BatchInput Input(params int[] n) =>
        new() { IssuerDid = "d", ExternalTreeId = "t", VcHashes = n.Select(H).ToArray() };

    [Fact]
    public async Task ManagerLifecycle()
    {
        var store = new MemoryStore();
        var manager = new BatchManager(store);
        var batch = await manager.CreateBatchAsync(Input(1, 2));
        Assert.Equal("created", store.Batches[("d", "t")].Status);            // AN-028
        Assert.Equal([H(1), H(2)], store.Batches[("d", "t")].OrderedVcHashes);
        await manager.ValidateStoredBatchAsync("d", "t");
        Assert.Contains("not anchored", (await Assert.ThrowsAsync<InvalidOperationException>( // AN-023
            () => manager.GenerateReceiptAsync("d", "t", H(1)))).Message);
        await Assert.ThrowsAsync<InvalidOperationException>(() => manager.MarkAnchoredAsync("d", "t", "")); // AN-024
        await manager.CreateBatchAsync(Input(1, 2));                                              // AN-027
        await Assert.ThrowsAsync<BatchConflictException>(() => manager.CreateBatchAsync(Input(2, 1, 3))); // AN-025

        await manager.MarkAnchoredAsync("d", "t", "0xtx");
        var receipt = await manager.GenerateReceiptAsync("d", "t", H(2));                          // AN-022
        Assert.Equal("0xtx", receipt.TxHash);
        Assert.True(AnchorBatches.VerifyReceiptLocal(receipt, batch.Root, batch.LeafCount));
        var stored = (await store.GetBatchAsync("d", "t"))!;
        Assert.Equal((batch.Root, "0xtx"), (stored.Root, stored.TxHash));                          // AN-026
    }

    [Fact]
    public async Task ManagerRefusals()
    {
        Assert.Throws<InvalidOperationException>(() => new BatchManager(null!)); // AN-029
        var store = new MemoryStore();
        var manager = new BatchManager(store);
        await Assert.ThrowsAsync<BatchNotFoundException>(() => manager.GenerateReceiptAsync("d", "t", H(1))); // AN-030
        await Assert.ThrowsAsync<BatchNotFoundException>(() => manager.ValidateStoredBatchAsync("d", "t"));
        await Assert.ThrowsAsync<BatchNotFoundException>(() => manager.MarkAnchoredAsync("d", "t", "0xtx")); // AN-031
        Assert.Equal(0, store.Marks);

        await manager.CreateBatchAsync(Input(1, 2));
        var good = store.Batches[("d", "t")] with { TxHash = "0xtx" };
        foreach (var (field, bad) in new (string, StoredBatch)[] // AN-032
                 {
                     ("root", good with { Root = H(1) }),
                     ("leaf_count", good with { LeafCount = 3 }),
                     ("hash_scheme", good with { HashScheme = "x" }),
                     ("leaves_digest", good with { OrderedVcHashes = [H(2), H(1)] }), // same root, reordered
                 })
        {
            store.Batches[("d", "t")] = bad;
            foreach (var act in new Func<Task>[]
                     {
                         () => manager.ValidateStoredBatchAsync("d", "t"),
                         () => manager.GenerateReceiptAsync("d", "t", H(1)),
                     })
            {
                Assert.Contains($"stored batch {field} mismatch",
                    (await Assert.ThrowsAsync<InvalidOperationException>(act)).Message);
            }
        }

        // AN-033
        Assert.True(AnchorBatches.SameBatchContent(good, good with { TxHash = "y", Status = "z", OrderedVcHashes = [] }));
        foreach (var other in new[]
                 {
                     good with { IssuerDid = "e" }, good with { ExternalTreeId = "u" }, good with { Root = "r" },
                     good with { LeafCount = 9 }, good with { HashScheme = "h" }, good with { LeavesDigest = "g" },
                 })
        {
            Assert.False(AnchorBatches.SameBatchContent(good, other));
        }
    }
}
