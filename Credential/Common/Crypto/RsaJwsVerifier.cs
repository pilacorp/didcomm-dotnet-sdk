using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Crypto;

/// <summary>RSA JWS verification for JsonWebSignature2020 (Go crypto.VerifyRSAJWS): RS* and PS*.</summary>
public static class RsaJwsVerifier
{
    /// <summary>Builds the key from JWK members n and e, then verifies. Throws on any failure.</summary>
    public static void VerifyJwk(string alg, string kty, string? n, string? e, byte[] signingInput, byte[] signature)
    {
        if (kty != "RSA")
        {
            throw new InvalidOperationException($"parse RSA jwk: unsupported key type: {kty}");
        }
        if (string.IsNullOrEmpty(n) || string.IsNullOrEmpty(e))
        {
            throw new InvalidOperationException("parse RSA jwk: RSA jwk missing n or e");
        }
        var key = new RsaKeyParameters(false, new BigInteger(1, JwsDetached.DecodeSegment(n)),
            new BigInteger(1, JwsDetached.DecodeSegment(e)));
        Verify(alg, key, signingInput, signature);
    }

    /// <summary>Throws unless <paramref name="signature"/> is valid. PSS accepts any salt length, as Go does.</summary>
    public static void Verify(string alg, RsaKeyParameters key, byte[] signingInput, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(key);
        Func<IDigest> digest = alg switch
        {
            "RS256" or "PS256" => () => new Sha256Digest(),
            "RS384" or "PS384" => () => new Sha384Digest(),
            "RS512" or "PS512" => () => new Sha512Digest(),
            _ => throw new NotSupportedException($"unsupported JWS alg: {alg}"),
        };
        // Go crypto/rsa key limits: at least 1024 bits, odd modulus, odd exponent in [3, 2^31).
        var n = key.Modulus;
        var e = key.Exponent;
        if (n.BitLength < 1024 || !n.TestBit(0) || !e.TestBit(0) || e.BitLength is < 2 or > 31)
        {
            throw new InvalidOperationException("crypto/rsa: unusable public key");
        }
        if (signature.Length != (n.BitLength + 7) / 8 || new BigInteger(1, signature).CompareTo(n) >= 0)
        {
            throw new InvalidOperationException("crypto/rsa: verification error");
        }

        ISigner verifier;
        if (alg[0] == 'R')
        {
            verifier = new RsaDigestSigner(digest());
        }
        else
        {
            var saltLength = PssSaltLength(key, signature, digest());
            verifier = new PssSigner(new RsaBlindedEngine(), digest(), saltLength);
        }
        verifier.Init(false, key);
        verifier.BlockUpdate(signingInput, 0, signingInput.Length);
        if (!verifier.VerifySignature(signature))
        {
            throw new InvalidOperationException("crypto/rsa: verification error");
        }
    }

    // BouncyCastle needs the salt length up front, and Go signs with the largest one. Read it from the encoded
    // message (RFC 8017 9.1.2): DB = zeros || 0x01 || salt. The verifier then checks the whole encoding.
    private static int PssSaltLength(RsaKeyParameters key, byte[] signature, IDigest digest)
    {
        var emBits = key.Modulus.BitLength - 1;
        var emLength = (emBits + 7) / 8;
        var h = digest.GetDigestSize();
        var raw = new BigInteger(1, signature).ModPow(key.Exponent, key.Modulus).ToByteArrayUnsigned();
        var dbLength = emLength - h - 1;
        if (raw.Length > emLength || dbLength < 1)
        {
            throw new InvalidOperationException("crypto/rsa: verification error");
        }
        var em = new byte[emLength];
        raw.CopyTo(em, emLength - raw.Length);

        var block = new byte[h];
        var db = em[..dbLength];
        for (uint counter = 0, done = 0; done < dbLength; counter++)
        {
            digest.BlockUpdate(em, dbLength, h);
            digest.BlockUpdate([(byte)(counter >> 24), (byte)(counter >> 16), (byte)(counter >> 8), (byte)counter], 0, 4);
            digest.DoFinal(block, 0);
            for (var i = 0; i < h && done < dbLength; i++, done++)
            {
                db[done] ^= block[i];
            }
        }
        db[0] &= (byte)(0xff >> (8 * emLength - emBits));

        var separator = Array.FindIndex(db, b => b != 0);
        if (separator < 0 || db[separator] != 1)
        {
            throw new InvalidOperationException("crypto/rsa: verification error");
        }
        return dbLength - separator - 1;
    }
}
