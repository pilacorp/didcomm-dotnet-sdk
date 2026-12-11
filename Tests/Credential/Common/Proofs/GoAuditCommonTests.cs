using System.Security.Cryptography;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Jwt;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Xunit;
using static Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

public class GoAuditCommonTests
{
    private const string Did = "did:example:issuer";

    private static string Token(string payload)
    {
        var input = Base64UrlEncode(Encoding.UTF8.GetBytes($$"""{"alg":"ES256K","kid":"{{Did}}#k","typ":"vc+jwt"}"""))
            + "." + Base64UrlEncode(Encoding.UTF8.GetBytes(payload));
        var signature = EcdsaSigner.Sign(SHA256.HashData(Encoding.UTF8.GetBytes(input)), GoProofFixtures.SecpHex);
        return input + "." + Base64UrlEncode(signature[..64]);
    }

    private static StaticDidResolver Resolver()
    {
        var secp = GoProofFixtures.DidDocument().VerificationMethod.Single(v => v.Id.EndsWith("#secp"));
        return new StaticDidResolver(VerificationMethodBuilder.NewDidDocument(Did,
            VerificationMethodBuilder.NewSecp256k1Vm(Did, "k", secp.PublicKeyHex!)));
    }

    // Go decodes JSON numbers into float64 and fails on one that does not fit.
    [Theory]
    [InlineData("""{"issuer":"did:example:issuer","n":1e999}""")]
    [InlineData("""{"issuer":"did:example:issuer","n":[{"m":-1e999}]}""")]
    public void Jwt_NumberOutOfRange_IsRejectedAsByGo(string payload)
    {
        JwtVerifier.Verify(Token($$"""{"issuer":"{{Did}}","n":1}"""), Resolver());
        var error = Assert.Throws<InvalidOperationException>(() => JwtVerifier.Verify(Token(payload), Resolver()));
        Assert.Contains("out of range", error.Message);
    }

    // Go VerifyKeyPairFromHex takes bare hex only.
    [Fact]
    public void KeyPairFromHex_RefusesAPrefix()
    {
        var publicKey = Resolver().ResolveDocument(Did).VerificationMethod[0].PublicKeyHex![2..];
        Assert.True(EcdsaKeyVerifier.VerifyKeyPairFromHex(GoProofFixtures.SecpHex, publicKey));
        Assert.Throws<InvalidOperationException>(() => EcdsaKeyVerifier.VerifyKeyPairFromHex("0x" + GoProofFixtures.SecpHex, publicKey));
        Assert.Throws<InvalidOperationException>(() => EcdsaKeyVerifier.VerifyKeyPairFromHex(GoProofFixtures.SecpHex, "0x" + publicKey));
    }
}
