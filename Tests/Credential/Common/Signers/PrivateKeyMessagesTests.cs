using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.DidV1;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.SubDid;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Signers;

/// <summary>
/// A private key must never reach an exception message (a log of the exception would store it). Go's
/// hex.DecodeString says only "encoding/hex: odd length hex string" and "invalid byte: U+0067 'g'", never the input.
/// </summary>
public class PrivateKeyMessagesTests
{
    private const string Body = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"; // 64 digits

    public static TheoryData<string> BadKeys => new()
    {
        Body[1..],                   // 63 digits: a leading zero nibble dropped, odd length
        "0x" + Body[1..],
        Body[..62] + "zz",           // not hex
        Body + "00",                 // 33 bytes
        Body[..62],                  // 31 bytes
        new string('0', 64),         // zero
        new string('f', 64),         // not below the group order
    };

    private static readonly Action<string>[] Entry =
    [
        key => _ = new DefaultProvider(key),
        key => _ = P256Provider.FromHex(key),
        key => _ = new DefaultDidSigner(key),
        key => _ = SubDidKey.DeriveSubDidKey(key, "sub-1"),
        key => EcdsaSigner.Sign(new byte[32], key),
        key => P256Signer.Sign(new byte[32], key),
        key => P256Signer.PublicFromPrivate(key),
        key => EthereumDidRegistry.ParsePrivateKey(key),
        key => Hex.Decode(key),
    ];

    [Theory]
    [MemberData(nameof(BadKeys))]
    public void NoEntryPointPutsTheKeyInAnException(string key)
    {
        var secret = key.StartsWith("0x") ? key[2..] : key;
        foreach (var entry in Entry)
        {
            var thrown = Record.Exception(() => entry(key));
            // Whatever the verdict for this key, a refusal must not repeat any 8 digits of it.
            if (thrown == null) continue;
            var text = thrown.ToString();
            for (var i = 0; i + 8 <= secret.Length; i += 4) Assert.DoesNotContain(secret.Substring(i, 8), text);
        }
    }

    [Fact]
    public void OddLengthHex_SaysSoWithoutTheValue() =>
        Assert.Equal("odd length hex string", Assert.Throws<FormatException>(() => Hex.Decode(Body[1..])).Message);
}
