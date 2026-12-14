using Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.CredentialStatus;

/// <summary>Response bodies decoded as Go v1.14.1 decodes them: the expected results were printed by Go.</summary>
public class StatusListResponseTests
{
    // gzip of 0x02 and of 0x00
    private const string Set = "H4sIAAAAAAAA_2MCAKGODDwBAAAA";
    private const string Clear = "H4sIAAAAAAAA_2MAAI3vAtIBAAAA";
    private const string Subject = "{\"statusPurpose\":\"revocation\",\"encodedList\":\"" + Set + "\"}";
    private const string Data = "{\"credentialSubject\":" + Subject + "}";

    [Theory]
    [InlineData("{}", "false")]
    [InlineData("null", "false")]
    [InlineData("{\"data\":null}", "false")]
    [InlineData("{\"data\":{}}", "false")]
    [InlineData("{\"data\":\"\"}", "ERR")]
    [InlineData("{\"data\":[]}", "ERR")]
    [InlineData("[]", "ERR")]
    [InlineData("{} x", "ERR")]
    [InlineData("\ufeff{}", "ERR")] // a byte order mark
    [InlineData("{\"DATA\":" + Data + "}", "true")]
    [InlineData("{\"data\":" + Data + ",\"data\":null}", "true")]
    [InlineData("{\"data\":" + Data + ",\"data\":{}}", "true")]
    [InlineData("{\"data\":" + Data + ",\"data\":{\"credentialSubject\":{\"encodedList\":\"" + Clear + "\"}}}", "false")]
    [InlineData("{\"data\":{\"credentialSubject\":" + Subject + ",\"CredentialSubject\":{\"encodedList\":null}}}", "true")]
    [InlineData("{\"data\":\"\",\"data\":" + Data + "}", "ERR")]
    [InlineData("{\"data\":{\"credentialSubject\":{\"statusPurpose\":1}}}", "ERR")]
    [InlineData("{\"data\":{\"credentialSubject\":" + Subject + ",\"@context\":\"x\"}}", "ERR")]
    [InlineData("{\"data\":{\"credentialSubject\":" + Subject + ",\"@context\":[\"a\",null],\"type\":null,\"id\":null}}", "true")]
    [InlineData("{\"data\":{\"credentialSubject\":" + Subject + ",\"proof\":{\"n\":1E400}}}", "ERR")]
    [InlineData("{\"data\":{\"credentialSubject\":" + Subject + ",\"extra\":1E400}}", "true")]
    [InlineData("{\"data\":{\"credentialSubject\":" + Subject + ",\"id\":\"\\ud800\",\"proof\":{\"a\":{\"b\":1,\"b\":2}}}}", "true")]
    public void Decodes(string body, string want)
    {
        string got;
        try
        {
            got = new StatusListClient(_ => body).FetchAndCheckRevocation("u", 1).ToString().ToLowerInvariant();
        }
        catch (Exception e) when (e is System.Text.Json.JsonException or InvalidOperationException)
        {
            got = "ERR";
        }
        Assert.Equal(want, got);
    }
}
