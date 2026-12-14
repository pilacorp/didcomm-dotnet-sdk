using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// go-proofs.json was produced by go-credential-sdk v1.14.1: documents it signed (and verified) with every
/// suite, their digests, and its decisions on the legacy canonicalizer and suite-context cases.
/// </summary>
internal static class GoProofFixtures
{
    public const string Issuer = "did:example:issuer";
    public const string P256Hex = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
    public const string SecpHex = "e2c5bc4d2a1b3f6d8a9e0c7b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f";

    public static readonly JsonElement Root = JsonDocument.Parse(File.ReadAllText(
        Path.Combine(AppContext.BaseDirectory, "Credential", "Common", "Proofs", "go-proofs.json"))).RootElement;

    // The shipped Jwk has no RSA members yet; the verifier reads n and e from whatever Jwk carries them.
#pragma warning disable CS0109
    private sealed class RsaJwk : Jwk
    {
        [JsonPropertyName("n")] public new string? N { get; set; }
        [JsonPropertyName("e")] public new string? E { get; set; }
    }
#pragma warning restore CS0109

    public static DidDocument DidDocument()
    {
        var doc = Root.GetProperty("didDocument").Deserialize<DidDocument>(
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        var rsa = doc.VerificationMethod.Single(v => v.Id == Issuer + "#rsa");
        rsa.PublicKeyJwk = new RsaJwk
        {
            Kty = "RSA",
            N = Root.GetProperty("rsaN").GetString(),
            E = Root.GetProperty("rsaE").GetString(),
        };
        return doc;
    }

    public static IDidDocumentResolver Resolver() => new MemoryDidDocumentResolver(DidDocument());

    public static JsonElement Signed(string name) => Root.GetProperty("signed").GetProperty(name);

    public static JsonMap Map(string name) => Parse(Signed(name).GetProperty("doc").GetRawText());

    public static JsonMap Parse(string json) => JsonSerializer.Deserialize<JsonMap>(json)!;

    public static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    public static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);
}
