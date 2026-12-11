using System.Text.Json;
using System.Text.Json.Nodes;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>Expected outputs come from Go v1.14.1 dto.ProofFromMap(m).ToMap().</summary>
public class ProofMapGoVectorTests
{
    [Theory]
    [InlineData("""{"Type":"x","domain":"","created":5,"challenge":["c"],"unknown":null}""", """{"challenge":["c"],"created":5,"domain":"","type":"x","unknown":null}""")]
    [InlineData("""{"id":""}""", """{}""")]
    [InlineData("""{"id":null}""", """{}""")]
    [InlineData("""{"id":5}""", """{"id":5}""")]
    [InlineData("""{"type":""}""", """{}""")]
    [InlineData("""{"domain":""}""", """{"domain":""}""")]
    [InlineData("""{"domain":null}""", """{}""")]
    [InlineData("""{"domain":[]}""", """{}""")]
    [InlineData("""{"domain":["a"]}""", """{"domain":"a"}""")]
    [InlineData("""{"domain":["a","b"]}""", """{"domain":["a","b"]}""")]
    [InlineData("""{"domain":[""]}""", """{"domain":""}""")]
    [InlineData("""{"domain":["a",null]}""", """{"domain":["a",""]}""")]
    [InlineData("""{"domain":[1]}""", """{"domain":[1]}""")]
    [InlineData("""{"previousProof":""}""", """{"previousProof":""}""")]
    [InlineData("""{"previousProof":[]}""", """{}""")]
    [InlineData("""{"previousProof":["x","y"]}""", """{"previousProof":["x","y"]}""")]
    [InlineData("""{"previousProof":{"a":1}}""", """{"previousProof":{"a":1}}""")]
    [InlineData("""{"Type":"t"}""", """{"type":"t"}""")]
    [InlineData("""{"signature":"x"}""", """{"signature":"x"}""")]
    [InlineData("""{"disclosures":["a"]}""", """{"disclosures":["a"]}""")]
    [InlineData("""{"expires":"e","nonce":"n","foo":{"b":null}}""", """{"expires":"e","foo":{"b":null},"nonce":"n"}""")]
    public void RoundTripsLikeGo(string input, string expected)
    {
        var map = JsonSerializer.Deserialize<Dictionary<string, object>>(input)!;
        var got = JsonSerializer.Serialize(Proof.FromMap(map).ToMap());
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(expected), JsonNode.Parse(got)), $"{input} -> {got}");
    }

    [Fact]
    public void TypedMembersSetByACallerAreWritten()
    {
        // These are hashed with the proof; one left out of ToMap would go unsigned.
        var map = new Proof { Id = "i", Expires = "e", Nonce = "n", PreviousProof = ["p"] }.ToMap();
        Assert.Equal(["expires", "id", "nonce", "previousProof"], map.Keys.Order(StringComparer.Ordinal));
    }
}
