using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Schema;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// go-schema-email-cases.json: 1028 strings (addresses with comments, groups, quoted parts, domain literals,
/// RFC 2047 words, and random mixes of those) run through gojsonschema v1.2.0 format "email", which is Go
/// net/mail ParseAddress; "valid" is what it said.
/// </summary>
public class SchemaEmailGoTests
{
    private sealed record Case(string value, bool valid);

    [Theory]
    [InlineData("email")]
    [InlineData("idn-email")]
    public void Format_MatchesGoNetMail(string format)
    {
        var cases = JsonSerializer.Deserialize<List<Case>>(
            File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-schema-email-cases.json")))!;
        Assert.True(cases.Count > 1000);
        var schema = Encoding.UTF8.GetBytes("{\"properties\":{\"a\":{\"format\":\"" + format + "\"}}}");
        var wrong = new List<string>();
        foreach (var c in cases)
        {
            var credential = JsonSerializer.Deserialize<Dictionary<string, object>>(
                """{"@context":["c"],"type":["T"],"issuer":"i","credentialSubject":{"id":"s"},"credentialSchema":{"id":"x"}}""")!;
            credential["a"] = c.value;
            var valid = Record.Exception(() => CredentialSchemaValidator.Validate(credential, _ => schema)) == null;
            if (valid != c.valid) wrong.Add($"{JsonSerializer.Serialize(c.value)}: Go {c.valid}, .NET {valid}");
        }
        Assert.True(wrong.Count == 0, $"{wrong.Count} differ:\n" + string.Join("\n", wrong.Take(40)));
    }

    [Theory]
    [InlineData("a@b.c (a comment)", true)]
    [InlineData("Group: a@b.c;", true)]
    [InlineData("Group: a@b.c, d@e.f;", false)]
    [InlineData("Group:;", false)]
    [InlineData("a@b.c (=?koi8-r?q?x?=)", false)]
    public void CommentsAndGroups_AreAcceptedOrRefusedAsGoDoes(string address, bool valid) =>
        Assert.Equal(valid, NetMailAccepts(address));

    private static bool NetMailAccepts(string address)
    {
        var credential = JsonSerializer.Deserialize<Dictionary<string, object>>(
            """{"@context":["c"],"type":["T"],"issuer":"i","credentialSubject":{"id":"s"},"credentialSchema":{"id":"x"}}""")!;
        credential["a"] = address;
        return Record.Exception(() => CredentialSchemaValidator.Validate(credential,
            _ => """{"properties":{"a":{"format":"email"}}}"""u8.ToArray())) == null;
    }
}
