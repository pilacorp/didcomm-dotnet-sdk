using System.Text;
using Xunit;
using Parser = Pila.CredentialSdk.DidComm.Credential.Vc.Credential;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

public class JwtNestingTests
{
    private static string Token(string payload) =>
        string.Join('.', Enc("{\"alg\":\"ES256K\",\"typ\":\"JWT\"}"), Enc(payload), "c2ln");

    private static string Enc(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // Go accepts any depth; .NET stops at 256 (stack safety, GO-PARITY) and says why, not "not a JSON object".
    [Theory]
    [InlineData(60, null)]
    [InlineData(250, null)]
    [InlineData(300, "nesting too deep")]
    [InlineData(2000, "nesting too deep")]
    public void JwtPayload_Depth(int depth, string? refusal)
    {
        var payload = "{\"a\":" + new string('[', depth) + new string(']', depth) + "}";
        var error = Assert.ThrowsAny<Exception>(() => Parser.ParseCredential(Encoding.UTF8.GetBytes(Token(payload))));
        // Too deep or not, this payload is no credential: only the reason for the refusal differs.
        Assert.Equal(refusal != null, error.Message.Contains("nesting too deep"));
        Assert.DoesNotContain("not a JSON object", refusal == null ? "" : error.Message);
    }

    [Fact]
    public void NotAnObject_StaysNotAnObject()
    {
        var error = Assert.ThrowsAny<Exception>(() => Parser.ParseCredential(Encoding.UTF8.GetBytes(Token("[1]"))));
        Assert.Contains("not a JSON object", error.Message);
    }
}
