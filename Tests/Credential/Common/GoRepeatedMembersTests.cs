using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

/// <summary>DID documents and JWEs with repeated members or oversized numbers, read as Go v1.14.1 reads them.</summary>
public class GoRepeatedMembersTests
{
    // want: what Go's DIDDocument holds (printed by Go), without its null and empty members; null where Go fails.
    [Theory]
    [InlineData("{\"id\":\"a\",\"id\":null}", "{\"id\":\"a\"}")]
    [InlineData("{\"@context\":[\"a\",\"b\"],\"@context\":[\"c\",null]}", "{\"@context\":[\"c\",\"b\"]}")]
    [InlineData("{\"verificationMethod\":[{\"id\":\"1\",\"type\":\"T\"}],\"verificationMethod\":[{\"type\":\"U\"}]}",
        "{\"verificationMethod\":[{\"id\":\"1\",\"type\":\"U\"}]}")]
    [InlineData("{\"verificationMethod\":[{\"publicKeyJwk\":{\"kty\":\"EC\",\"x\":\"1\"},\"publicKeyJwk\":{\"y\":\"2\"}}]}",
        "{\"verificationMethod\":[{\"publicKeyJwk\":{\"kty\":\"EC\",\"x\":\"1\",\"y\":\"2\"}}]}")]
    [InlineData("{\"didDocumentMetadata\":{\"a\":1},\"didDocumentMetadata\":{\"b\":2}}", "{\"didDocumentMetadata\":{\"a\":1,\"b\":2}}")]
    [InlineData("{\"didDocumentMetadata\":{\"a\":[{\"x\":1,\"x\":{\"y\":3,\"y\":4}}]}}", "{\"didDocumentMetadata\":{\"a\":[{\"x\":{\"y\":4}}]}}")]
    [InlineData("{\"didDocumentMetadata\":{\"a\":1E400}}", null)]
    [InlineData("{\"didDocumentMetadata\":{\"a\":{\"b\":[1E400]},\"a\":1}}", null)]
    [InlineData("{\"unknown\":1E400,\"id\":\"a\"}", "{\"id\":\"a\"}")]
    [InlineData("{\"verificationMethod\":[{\"revoked\":\"x\",\"revoked\":null}]}", null)]
    [InlineData("{\"id\":1,\"id\":\"a\"}", null)]
    public void DidDocuments(string json, string? want)
    {
        Func<string, DidDocument> common = DidDocument.Parse;
        foreach (var parse in new[] { common, DidV2Document.ParseDidDocumentJson })
        {
            if (want == null)
            {
                var error = Record.Exception(() => parse(json));
                Assert.True(error is JsonException or FormatException or InvalidOperationException, error?.ToString() ?? "accepted");
                continue;
            }
            var doc = parse(json);
            // a didv2 document keeps a JWK as raw JSON, which only its own writer emits
            var got = Pruned(System.Text.Json.Nodes.JsonNode.Parse(parse == common
                ? JsonSerializer.Serialize(doc) : DidV2Document.ToJson(doc)));
            Assert.True(System.Text.Json.Nodes.JsonNode.DeepEquals(System.Text.Json.Nodes.JsonNode.Parse(want), got), got!.ToJsonString());
        }
    }

    private static System.Text.Json.Nodes.JsonNode? Pruned(System.Text.Json.Nodes.JsonNode? node) => node switch
    {
        System.Text.Json.Nodes.JsonObject o => new System.Text.Json.Nodes.JsonObject(o
            .Select(p => KeyValuePair.Create(p.Key, Pruned(p.Value)))
            .Where(p => p.Value is not null && p.Value.ToJsonString() is not ("\"\"" or "[]" or "{}"))),
        System.Text.Json.Nodes.JsonArray a => new System.Text.Json.Nodes.JsonArray(a.Select(Pruned).ToArray()),
        _ => node?.DeepClone(),
    };

    [Theory]
    [InlineData(",\"iv\":null,\"TAG\":null}")]
    [InlineData(",\"Ciphertext\":null}")]
    public void Jwe_ANullLeavesTheEarlierValue(string extra)
    {
        var key = new byte[32];
        var jwe = Encryptor.Encrypt(key, "hello").TrimEnd().TrimEnd('}') + extra;
        Assert.Equal("hello", Decryptor.DecryptJwe(jwe, key));
    }
}
