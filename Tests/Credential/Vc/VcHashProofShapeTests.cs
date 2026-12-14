using System.Text;
using Xunit;
using Parser = Pila.CredentialSdk.DidComm.Credential.Vc.Credential;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>Hash() for any shape of "proof"; the expected digests and refusals were printed by Go v1.14.1.</summary>
public class VcHashProofShapeTests
{
    private const string Head = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://www.w3.org/ns/credentials/examples/v2\"],\"id\":\"urn:uuid:1\",\"type\":[\"VerifiableCredential\"],\"issuer\":\"did:ex:iss\",\"credentialSubject\":{\"id\":\"did:ex:s\"},";

    [Theory]
    [InlineData("5", null)]
    [InlineData("true", null)]
    [InlineData("false", null)]
    [InlineData("\"str\"", "6486d376c1443b66bcaf9581ba4060b236ca7e5bd0c62ebff21f021d6820c4ea")]
    [InlineData("[]", "5fe891224471a35f7a17c7159e2f63cf731f991b37598857e39a86856e603e43")]
    [InlineData("[5]", null)]
    [InlineData("[\"x\"]", "6486d376c1443b66bcaf9581ba4060b236ca7e5bd0c62ebff21f021d6820c4ea")]
    [InlineData("[null]", "5fe891224471a35f7a17c7159e2f63cf731f991b37598857e39a86856e603e43")]
    [InlineData("[{},5]", null)]
    [InlineData("{\"type\":\"X\"}", "e844ab864f2b75485739dc96841dcc3748066b1f496bd606a71bd609cebd8cc1")]
    [InlineData("{\"proofValue\":5}", "db1d5f6810a861cc2a374174cc1a264fd6b21dbcadac278325b146845014435b")]
    public void Hash(string proof, string? go)
    {
        var credential = Parser.ParseCredential(Encoding.UTF8.GetBytes(Head + "\"proof\":" + proof + "}"));
        if (go == null) Assert.ThrowsAny<InvalidOperationException>(() => credential.Hash());
        else Assert.Equal(go, credential.Hash());
    }
}
