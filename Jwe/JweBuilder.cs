using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Jwe;

public static class JweBuilder
{
    // Go marshals the header from a map, so its keys are sorted: these exact bytes.
    private const string Header = """{"alg":"ECDH-ES","crv":"secp256k1","enc":"A256GCM","typ":"application/didcomm-encrypted+json"}""";

    /// <summary>Go's <c>json.MarshalIndent</c> of the envelope: 2 spaces, "\n" on every platform.</summary>
    public static string BuildJwe(byte[] iv, byte[] ciphertext, byte[] tag) =>
        "{\n" +
        $"  \"protected\": \"{Util.Base64UrlEncode(Encoding.UTF8.GetBytes(Header))}\",\n" +
        $"  \"iv\": \"{Util.Base64UrlEncode(iv)}\",\n" +
        $"  \"ciphertext\": \"{Util.Base64UrlEncode(ciphertext)}\",\n" +
        $"  \"tag\": \"{Util.Base64UrlEncode(tag)}\"\n" +
        "}";
}
