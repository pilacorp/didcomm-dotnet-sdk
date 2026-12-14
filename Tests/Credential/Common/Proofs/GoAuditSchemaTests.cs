using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Schema;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>Decisions of gojsonschema 1.2.0, which go-credential-sdk validates credentialSchema with.</summary>
public class GoAuditSchemaTests
{
    [Theory]
    [InlineData("""{"format":"email"}""", "5", false)]
    [InlineData("""{"format":"email"}""", "true", true)]
    [InlineData("""{"format":"email"}""", "\"Bob <a@b.com>\"", true)]
    [InlineData("""{"format":"email"}""", "\"a b@c.com\"", false)]
    [InlineData("""{"format":"uri"}""", "\"/a/b\"", false)]
    [InlineData("""{"format":"ipv4"}""", "\"1\"", false)]
    [InlineData("""{"format":"date-time"}""", "\"2020-01-01\"", true)]
    [InlineData("""{"format":"duration"}""", "\"abc\"", true)]
    [InlineData("""{"format":"uri-reference"}""", "\"a/%zz\"", false)]
    [InlineData("""{"exclusiveMinimum":true}""", "5", false)]
    [InlineData("""{"multipleOf":0}""", "\"a\"", false)]
    [InlineData("""{"type":["null","null"]}""", "null", false)]
    [InlineData("""{"minimum":2}""", "1e308", true)]
    [InlineData("""{"minimum":2}""", "1e-308", false)]
    [InlineData("""{"maximum":1e400}""", "1e308", true)]
    public void Decision_MatchesGo(string keyword, string value, bool accepted)
    {
        var schema = "{\"properties\":{\"credentialSubject\":{\"properties\":{\"v\":" + keyword + "}}}}";
        var credential = JsonSerializer.Deserialize<Dictionary<string, object>>(
            """{"@context":"x","type":"T","issuer":"did:x:y","credentialSchema":{"id":"urn:s"},"credentialSubject":{"v":""" + value + "}}")!;

        var error = Record.Exception(() => CredentialSchemaValidator.Validate(credential, _ => Encoding.UTF8.GetBytes(schema)));

        // 1e308 and 1e400 are beyond the library's decimal (see Rat): decided exactly, as Go does.
        Assert.True(accepted ? error == null : error is InvalidOperationException, error?.ToString() ?? "accepted");
    }
}
