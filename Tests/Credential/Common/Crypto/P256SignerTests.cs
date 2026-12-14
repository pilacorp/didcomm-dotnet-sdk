using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Crypto;

public class P256SignerTests
{
    private const string Priv = "11112222333344445555666677778888999900001111222233334444555566aa";

    // Go p256_provider.go always returns low-S; the non-JWT callers (JsonMap ecdsa-rdfc-2019,
    // EcdsaSd base signature, JwtPresentation) sign through P256Signer.Sign without a later
    // normalize, so the signer itself must fold s to the low half of the order.
    [Fact]
    public void Sign_AlwaysLowS()
    {
        var halfN = SecNamedCurves.GetByName("secp256r1").N.ShiftRight(1);
        // ECDSA nonces are random: repeat so a missing low-S fold shows (high-S ~50% of the time).
        for (var i = 0; i < 32; i++)
        {
            var digest = SHA256.HashData(BitConverter.GetBytes(i));
            var sig = P256Signer.Sign(digest, Priv);
            Assert.Equal(64, sig.Length);
            var s = new BigInteger(1, sig, 32, 32);
            Assert.True(s.CompareTo(halfN) <= 0, "signature is not low-S");
        }
    }
}
