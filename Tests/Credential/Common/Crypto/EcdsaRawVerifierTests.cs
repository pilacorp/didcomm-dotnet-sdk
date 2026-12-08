using System;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Crypto;

public class EcdsaRawVerifierTests
{
    // Same known-good vector as EcdsaVerifierTests: secp256k1 key, 65-byte r||s||v
    // signature (trailing recovery byte 0x00) over a 32-byte digest.
    private const string PublicKeyHex = "02b35b116329ad5ce292030a63deac8a75428d0029325500aac957bfdb63273746";
    private const string SignatureHexRsv = "a7a970560732bf2e2cb4a02b4a566e12adc658e57aac871f1399c2d4532f2d0037186ae3173990a3d98dec31e518e03efb1e7ea438d919babc9974356def26d000";
    private static readonly byte[] Digest = Convert.FromHexString("68adb8f4bbb2a88c65d57b9aa40f66871fe89a3315a98d6d65d2a298988f1f5c");

    [Fact]
    public void Verify_Accepts64ByteAnd65ByteSignatures_LikeGoVerifyEcdsa()
    {
        var pub = EcdsaRawVerifier.PublicKeyFromHex(PublicKeyHex, "secp256k1");
        var sig65 = Convert.FromHexString(SignatureHexRsv);
        var sig64 = sig65[..64];

        Assert.Equal(65, sig65.Length);
        // Go crypto.VerifyECDSA drops the trailing recovery byte on a 65-byte signature.
        Assert.True(EcdsaRawVerifier.Verify(pub, Digest, sig65));
        Assert.True(EcdsaRawVerifier.Verify(pub, Digest, sig64));
    }

    [Fact]
    public void Verify_RejectsOtherLengthsAndTampered()
    {
        var pub = EcdsaRawVerifier.PublicKeyFromHex(PublicKeyHex, "secp256k1");
        var sig65 = Convert.FromHexString(SignatureHexRsv);

        Assert.False(EcdsaRawVerifier.Verify(pub, Digest, sig65[..63]));            // too short
        Assert.False(EcdsaRawVerifier.Verify(pub, Digest, new byte[66]));           // too long
        var tampered = sig65[..64];
        tampered[0] ^= 0xFF;
        Assert.False(EcdsaRawVerifier.Verify(pub, Digest, tampered));               // wrong r
    }
}
