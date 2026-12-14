using System.Security.Cryptography;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Signers;

// Port of Go credential/common/signer. Implement ISignerProvider to keep a key in an HSM or KMS.

/// <summary>
/// Signs a digest the SDK computed and returns the raw signature. The input is already hashed: do not hash it again.
/// </summary>
public interface ISignerProvider
{
    byte[] Sign(byte[] digest);
}

/// <summary>Lets a signer declare its JOSE algorithm (used by JsonWebSignature2020).</summary>
public interface IAlgorithmProvider
{
    string Algorithm { get; }
}

public static class SignerProvider
{
    /// <summary>The provider's JOSE algorithm, "RS256" when it declares none.</summary>
    public static string AlgorithmOf(ISignerProvider provider) => (provider as IAlgorithmProvider)?.Algorithm ?? "RS256";
}

/// <summary>secp256k1 key in memory. Returns the 65-byte r||s||v (v = 0 or 1) go-ethereum returns.</summary>
public sealed class DefaultProvider : ISignerProvider
{
    private readonly byte[] _key;

    /// <param name="privateKeyHex">32-byte scalar in hex, "0x" optional.</param>
    public DefaultProvider(string privateKeyHex)
    {
        var key = Hex.Decode(privateKeyHex);
        var d = new BigInteger(1, key);
        if (key.Length != 32 || d.SignValue == 0 || d.CompareTo(SecNamedCurves.GetByName("secp256k1").N) >= 0)
        {
            throw new ArgumentException("invalid secp256k1 private key: need a 32-byte scalar in [1, n-1]");
        }
        _key = key;
    }

    public byte[] Sign(byte[] digest)
    {
        if (digest.Length != 32)
        {
            throw new ArgumentException($"hash payload must be 32 bytes, got {digest.Length}");
        }
        var signature = EthCrypto.SignDigest(digest, _key);
        signature[64] -= 27; // Ethereum's 27/28 back to the raw recovery id
        return signature;
    }
}

/// <summary>P-256 signer: a 32-byte digest in, 64-byte r||s out.</summary>
public sealed class P256Provider : ISignerProvider, IAlgorithmProvider
{
    private readonly Func<byte[], byte[]> _sign;

    /// <summary>The public key, or null for a callback provider.</summary>
    public ECPublicKeyParameters? PublicKey { get; }

    public string Algorithm => "ES256";

    /// <summary>Signs with <paramref name="key"/>, which may be hardware backed: only its public half is exported.</summary>
    public P256Provider(ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var p = key.ExportParameters(false);
        if (p.Curve.Oid?.Value != "1.2.840.10045.3.1.7" && p.Curve.Oid?.FriendlyName is not ("nistP256" or "ECDSA_P256"))
        {
            throw new ArgumentException("private key is not P-256");
        }
        var order = VerificationMethodMaterial.Domain("P-256").N;
        PublicKey = VerificationMethodMaterial.EcPublicKey("P-256", p.Q.X!, p.Q.Y!);
        _sign = digest =>
        {
            var signature = key.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            var s = NormalizeLowS(order, new BigInteger(1, signature, 32, 32)).ToByteArrayUnsigned();
            Array.Clear(signature, 32, 32);
            s.CopyTo(signature, 64 - s.Length);
            return signature;
        };
    }

    private P256Provider(Func<byte[], byte[]> sign, ECPublicKeyParameters? publicKey)
    {
        _sign = sign;
        PublicKey = publicKey;
    }

    /// <summary>From the private scalar in hex ("0x" optional, leading zero bytes may be left out).</summary>
    public static P256Provider FromHex(string privateKeyHex)
    {
        var key = Hex.Decode(privateKeyHex);
        var d = new BigInteger(1, key);
        if (key.Length is 0 or > 32 || d.SignValue == 0 || d.CompareTo(VerificationMethodMaterial.Domain("P-256").N) >= 0)
        {
            throw new ArgumentException("invalid p256 private key");
        }
        var hex = Convert.ToHexString(Hex.Pad32(key));
        return new P256Provider(digest => P256Signer.Sign(digest, hex), P256Signer.PublicFromPrivate(hex));
    }

    /// <summary>
    /// Delegates to <paramref name="sign"/>, which must return 64-byte r||s. Its output is passed through unchanged.
    /// </summary>
    public static P256Provider FromFunc(Func<byte[], byte[]> sign) =>
        new(sign ?? throw new ArgumentNullException(nameof(sign)), null);

    public byte[] Sign(byte[] digest)
    {
        if (digest.Length != 32)
        {
            throw new ArgumentException($"hash payload must be 32 bytes, got {digest.Length}");
        }
        return _sign(digest);
    }

    /// <summary>s when s &lt;= n/2, else n - s, for verifiers that refuse high-S.</summary>
    public static BigInteger NormalizeLowS(BigInteger order, BigInteger s) =>
        s.CompareTo(order.ShiftRight(1)) > 0 ? order.Subtract(s) : s;
}

/// <summary>RSA signer (RS256/384/512, PS256/384/512) over a digest the SDK already hashed with the matching SHA.</summary>
public sealed class RsaProvider : ISignerProvider, IAlgorithmProvider
{
    private readonly Func<byte[], byte[]> _sign;

    public string Algorithm { get; }

    /// <summary>
    /// In-memory key. PS* needs an exportable key (see <see cref="SignPss"/>); for an HSM use the callback constructor.
    /// </summary>
    public RsaProvider(RSA key, string? algorithm = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        Algorithm = string.IsNullOrEmpty(algorithm) ? "RS256" : algorithm;
        _sign = digest => SignDigest(key, Algorithm, digest);
    }

    public RsaProvider(Func<byte[], byte[]> sign, string? algorithm)
    {
        _sign = sign ?? throw new ArgumentNullException(nameof(sign));
        Algorithm = string.IsNullOrEmpty(algorithm) ? "RS256" : algorithm;
    }

    public byte[] Sign(byte[] digest) => _sign(digest);

    private static byte[] SignDigest(RSA key, string algorithm, byte[] digest) => algorithm switch
    {
        "RS256" => key.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        "RS384" => key.SignHash(digest, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
        "RS512" => key.SignHash(digest, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
        "PS256" => SignPss(key, new Sha256Digest(), new Sha256Digest(), digest),
        "PS384" => SignPss(key, new Sha384Digest(), new Sha384Digest(), digest),
        "PS512" => SignPss(key, new Sha512Digest(), new Sha512Digest(), digest),
        _ => throw new NotSupportedException($"unsupported JWS alg: {algorithm}")
    };

    // Go's rsa.SignPSS with nil options uses the longest salt that fits; .NET's Pss padding fixes it to the hash size.
    private static byte[] SignPss(RSA key, Org.BouncyCastle.Crypto.IDigest content, Org.BouncyCastle.Crypto.IDigest mgf, byte[] digest)
    {
        var size = content.GetDigestSize();
        if (digest.Length != size)
        {
            throw new ArgumentException($"digest must be {size} bytes, got {digest.Length}");
        }
        var saltLength = (key.KeySize + 6) / 8 - 2 - size;
        var signer = PssSigner.CreateRawSigner(new RsaBlindedEngine(), content, mgf, saltLength, PssSigner.TrailerImplicit);
        signer.Init(true, DotNetUtilities.GetRsaKeyPair(key.ExportParameters(true)).Private);
        signer.BlockUpdate(digest, 0, digest.Length);
        return signer.GenerateSignature();
    }
}
