using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Compression;
using Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Tests.Credential.Common.VerificationMethod;
using Xunit;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

public class StatusGzipProofParityTests
{
    [Fact]
    public void Gzip_ReadsGoOutput()
    {
        Assert.Equal("hello status list", Encoding.UTF8.GetString(Gzip.DecompressFromBase64Url(SdJwtParityTests.Fixture("gzipB64Url").GetString()!)));
        Assert.Equal("hello status list", Encoding.UTF8.GetString(Gzip.DecompressFromBase64(SdJwtParityTests.Fixture("gzipB64").GetString()!)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("hello")]
    [InlineData("xin chào, 世界")]
    [InlineData("{\"a\":[1,2,3]}")]
    public void Gzip_RoundTrip(string text)
    {
        var data = Encoding.UTF8.GetBytes(text);
        Assert.Equal(data, Gzip.Decompress(Gzip.Compress(data)));
        Assert.Equal(data, Gzip.DecompressFromBase64(Gzip.CompressToBase64(data)));
        var url = Gzip.CompressToBase64Url(data);
        Assert.DoesNotContain('=', url);
        Assert.Equal(data, Gzip.DecompressFromBase64Url(url));
    }

    [Fact]
    public void Gzip_LargeAndMultiMember()
    {
        var data = new byte[1 << 20];
        new Random(1).NextBytes(data);
        Assert.Equal(data, Gzip.Decompress(Gzip.Compress(data)));
        byte[] two = [.. Gzip.Compress("ab"u8.ToArray()), .. Gzip.Compress("cd"u8.ToArray())];
        Assert.Equal("abcd"u8.ToArray(), Gzip.Decompress(two));
    }

    [Fact]
    public void Gzip_RejectsEmptyTruncatedAndForeignInput()
    {
        var good = Gzip.Compress(Encoding.UTF8.GetBytes(new string('a', 500) + "tail"));
        foreach (var bad in new[] { Array.Empty<byte>(), good[..1], good[..10], good[..^9], good[..^4], good[..^1], "not gzip at all, no"u8.ToArray() })
        {
            Assert.Throws<InvalidDataException>(() => Gzip.Decompress(bad));
        }
        Assert.Throws<InvalidDataException>(() => Gzip.DecompressFromBase64(""));
        Assert.Throws<FormatException>(() => Gzip.DecompressFromBase64("!!!!"));
        Assert.Throws<FormatException>(() => Gzip.DecompressFromBase64("H4sI AAAA"));
        Assert.Throws<InvalidDataException>(() => Gzip.DecompressFromBase64(Convert.ToBase64String("not gzip at all, no"u8.ToArray())));
        Assert.Throws<InvalidDataException>(() => Gzip.Decompress(good, maxBytes: 10));
    }

    private static StatusListCredentialSubject Subject(string purpose, string list) => new() { StatusPurpose = purpose, EncodedList = list };

    [Fact]
    public void StatusList_BitsAndBounds()
    {
        var one = StatusListClient.EncodeList([0x01]);
        Assert.True(StatusListClient.IsRevoked(0, Subject("revocation", one)));
        Assert.False(StatusListClient.IsRevoked(1, Subject("revocation", one)));
        Assert.False(StatusListClient.IsRevoked(0, Subject("suspension", "!! never decoded")));
        foreach (var position in new[] { -1, 8, int.MaxValue })
        {
            Assert.Throws<InvalidOperationException>(() => StatusListClient.IsRevoked(position, Subject("revocation", one)));
        }
        foreach (var bad in new[] { "!!", "AAAA", "" })
        {
            Assert.Throws<InvalidOperationException>(() => StatusListClient.IsRevoked(0, Subject("revocation", bad)));
        }
    }

    [Fact]
    public void StatusList_Fetch()
    {
        var body = "{\"data\":{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"id\":\"u\",\"issuer\":\"did:i\"," +
                   "\"type\":[\"VerifiableCredential\"],\"proof\":{},\"validFrom\":\"2024-01-01T00:00:00Z\"," +
                   "\"credentialSubject\":{\"statusPurpose\":\"revocation\",\"encodedList\":\"" + StatusListClient.EncodeList([0x02]) + "\"}}}";
        using var ok = new HttpStub(200, body);
        var client = new StatusListClient(allowPrivateHosts: true);
        Assert.True(client.FetchAndCheckRevocation(ok.Url, 1));
        Assert.Equal("2024-01-01T00:00:00Z", client.FetchStatusListCredential(ok.Url).Data.ValidFrom);

        Assert.Throws<InvalidOperationException>(() => client.FetchStatusListCredential(""));
        foreach (var (status, text) in new[] { (201, body), (500, body), (200, "nope"), (200, "{\"data\":{\"type\":\"x\"}}") })
        {
            using var stub = new HttpStub(status, text);
            Assert.ThrowsAny<Exception>(() => client.FetchStatusListCredential(stub.Url));
        }
        Assert.ThrowsAny<Exception>(() => client.FetchStatusListCredential("http://127.0.0.1:1/x"));
        // an injected HttpClient is the one used
        using var http = new HttpClient { BaseAddress = new Uri(ok.Url) };
        Assert.True(new StatusListClient(true, http).FetchAndCheckRevocation(ok.Url, 1));
    }

    private static Dictionary<string, object> Map(string json) => JsonSerializer.Deserialize<Dictionary<string, object>>(json)!;

    private static void SameJson(string want, object? got) => Assert.True(
        System.Text.Json.Nodes.JsonNode.DeepEquals(System.Text.Json.Nodes.JsonNode.Parse(want), System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(got))),
        JsonSerializer.Serialize(got));

    [Fact]
    public void Proof_AllDataIntegrityProperties()
    {
        var p = Proof.FromMap(Map("{\"id\":\"urn:p1\",\"type\":\"DataIntegrityProof\",\"created\":\"c\",\"expires\":\"e\",\"verificationMethod\":\"vm\"," +
                                  "\"proofPurpose\":\"assertionMethod\",\"cryptosuite\":\"s\",\"challenge\":\"c1\",\"domain\":\"d\",\"nonce\":\"n\"," +
                                  "\"previousProof\":\"urn:p0\",\"proofValue\":\"zabc\",\"jws\":\"a..b\"}"));
        Assert.Null(p.Extra);
        Assert.Equal(["urn:p1", "d", "n", "e", "a..b"], new[] { p.Id, p.Domain, p.Nonce, p.Expires, p.Jws });
        Assert.Equal(["urn:p0"], p.PreviousProof);
        Assert.Equal(13, p.ToMap().Count);
    }

    [Fact]
    public void Proof_NamesMatchInAnyCase() => SameJson(
        // printed by Go's ProofFromMap(...).ToMap()
        "{\"TYPE\":5,\"created\":\"c\",\"domain\":\"a\",\"previousProof\":\"p\",\"proofValue\":\"z\",\"verificationMethod\":\"v\"}",
        Proof.FromMap(Map("{\"PROOFVALUE\":\"z\",\"Domain\":[\"a\"],\"TYPE\":5,\"Created\":\"c\",\"verificationmethod\":\"v\",\"PreviousProof\":\"p\"}")).ToMap());

    [Theory]
    [InlineData("{\"type\":\"t\",\"domain\":[\"a\",\"b\"],\"previousProof\":[\"p0\",\"p1\"],\"customTerm\":{\"n\":[\"x\",1]}}")]
    [InlineData("{\"type\":\"t\",\"previousProof\":{\"id\":\"urn:prev\"},\"proofValue\":\"z\"}")]
    [InlineData("{\"type\":\"x\",\"domain\":\"\",\"created\":5,\"challenge\":[\"c\"],\"unknown\":null}")]
    public void Proof_RoundTripsWhatItRead(string json) => SameJson(json, Proof.FromMap(Map(json)).ToMap());

    [Fact]
    public void Proof_SetsNullsAndPrecedence()
    {
        SameJson("{\"type\":\"t\",\"domain\":\"a\"}", Proof.FromMap(Map("{\"type\":\"t\",\"domain\":[\"a\"],\"previousProof\":null}")).ToMap());
        Assert.Equal(["a", "b"], Proof.FromMap(Map("{\"domain\":[\"a\",\"b\"]}")).Domains());
        Assert.Equal(["a"], Proof.FromMap(Map("{\"domain\":\"a\"}")).Domains());
        Assert.Empty(new Proof().Domains());

        var p = Proof.FromMap(Map("{\"challenge\":\"old\"}"));
        p.Challenge = "new";
        p.Extra = new() { ["challenge"] = "stale" };
        Assert.Equal("new", p.ToMap()["challenge"]);

        SameJson("{\"type\":\"t\"}", new Proof { Type = "t", Signature = [1, 2, 3] }.ToMap());
        Assert.Null(Proof.SerializeProofs([]));
        SameJson("{\"type\":\"t\"}", Proof.SerializeProofs([new Proof { Type = "t" }]));
        SameJson("[{\"type\":\"t\"},{\"type\":\"u\"}]", Proof.SerializeProofs([new Proof { Type = "t" }, new Proof { Type = "u" }]));
    }

    [Fact]
    public void Select_MissingNameIsNull()
    {
        var got = U.Select(new() { ["a"] = 1 }, "a", "b");
        Assert.Equal(2, got.Count);
        Assert.Null(got["b"]);
    }
}
