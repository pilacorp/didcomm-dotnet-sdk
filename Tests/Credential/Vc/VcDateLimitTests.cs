using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Xunit;
using Parser = Pila.CredentialSdk.DidComm.Credential.Vc.Credential;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>validFrom / validUntil at the limits of the calendar; the decisions were printed by Go v1.14.1.</summary>
public class VcDateLimitTests
{
    [Theory]
    [InlineData("0000-01-01T00:00:00Z", true, false)]
    [InlineData("0000-02-29T00:00:00Z", true, false)]
    [InlineData("0000-02-30T00:00:00Z", false, false)]
    [InlineData("0001-01-01T00:00:00+01:00", true, false)]
    [InlineData("0000-12-31T23:59:59-23:00", true, false)]
    [InlineData("9999-12-31T23:59:59-23:00", false, true)]
    [InlineData("9999-12-31T23:59:59.999999999-24:00", false, true)]
    [InlineData("0001-01-01T00:00:00+24:00", true, false)]
    public void ValidityPeriod(string time, bool asValidFrom, bool asValidUntil)
    {
        foreach (var (field, ok) in new[] { ("validFrom", asValidFrom), ("validUntil", asValidUntil) })
        {
            var json = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"type\":[\"VerifiableCredential\"],\"issuer\":\"did:ex:iss\","
                + "\"credentialSubject\":{\"id\":\"did:ex:s\"},\"" + field + "\":\"" + time + "\",\"proof\":{\"type\":\"X\"}}";
            Assert.Equal(ok, Record.Exception(() => Parser.ParseCredential(Encoding.UTF8.GetBytes(json), CredentialOpts.WithCheckExpiration())) == null);
        }
    }
}
