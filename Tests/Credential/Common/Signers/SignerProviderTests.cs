using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Jwt;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Xunit;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Signers;

public class SignerProviderTests
{
    internal const string SecpKey = "11112222333344445555666677778888999900001111222233334444555566aa";
    internal const string P256Key = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";

    private static byte[] Hash(string s) => SHA256.HashData(Encoding.UTF8.GetBytes(s));

    // Expected values are go signer.DefaultProvider output (go-ethereum, deterministic).
    [Theory]
    [InlineData("hello", "f1aab7fe5860c77da48fa1f02eb643d00c0b1f58b279027a4baaff923ecc2abb13af075b05d65591413a18bbc9baa06257d68977c5bd358761ae0c3dc08e2d5001")]
    [InlineData("world", "eafa35c7ab04b941d2bacd547b75657b0ca02f714d0b9fb2b136fc407b9a28a779589986deeb587229f9580a18bb6ac33ecf5a3d785ea4bb7b8ef9e4e792587500")]
    [InlineData("abc", "82885f0b513341576e40405d22b94fefaa35e516d3c752f2d7eae09a1cd7085d22ca343df5d38d2641abfeae33b1846518ad5f63d6ac09af5b0582dffda335ae01")]
    [InlineData("d4", "6196287c747462cc8fa2c436ed19fa6db109eb73fe3e5767038518873296cf56761b9940b9ae1b7097e69eeda64f8208ce650920074c487b5426eeadc5f6b76301")]
    [InlineData("e5", "de50cb8dc686f344764939e99967f64efa009a0680e02232b104142be184920d6b0c9a4b87357da7bea24ea624575daf07043ce6e0aeb1729c627a89163fa91100")]
    public void Default_SignsTheSameBytesAsGo(string message, string want)
    {
        var sig = new DefaultProvider("0x" + SecpKey).Sign(Hash(message));
        Assert.Equal(want, Convert.ToHexString(sig).ToLowerInvariant());
        Assert.Equal(sig, new DefaultProvider(SecpKey).Sign(Hash(message))); // CM-097: 0x optional
    }

    [Theory]
    [InlineData("")]
    [InlineData("zz")]
    [InlineData("0X11112222333344445555666677778888999900001111222233334444555566aa")]
    [InlineData("11")]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")]
    public void Default_RefusesBadKeys(string hex) => Assert.ThrowsAny<Exception>(() => new DefaultProvider(hex));

    [Fact]
    public void Default_RefusesAShortDigest_AndDeclaresNoAlgorithm()
    {
        var p = new DefaultProvider(SecpKey);
        Assert.Throws<ArgumentException>(() => p.Sign(new byte[31]));
        Assert.Equal("RS256", SignerProvider.AlgorithmOf(p));
    }

    private static void AssertLowSAndVerifies(byte[] sig, byte[] digest)
    {
        Assert.Equal(64, sig.Length);
        var n = VerificationMethodMaterial.Domain("P-256").N;
        Assert.True(new BigInteger(1, sig, 32, 32).CompareTo(n.ShiftRight(1)) <= 0);
        Assert.True(EcdsaRawVerifier.Verify(P256Signer.PublicFromPrivate(P256Key), digest, sig));
    }

    [Fact]
    public void P256_FromHexAndFromKeyObject_AreLowSAndVerify()
    {
        var pub = P256Signer.PublicFromPrivate(P256Key).Q.GetEncoded(false);
        using var key = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = Convert.FromHexString(P256Key),
            Q = new ECPoint { X = pub[1..33], Y = pub[33..] }
        });
        foreach (var provider in new[] { P256Provider.FromHex("0x" + P256Key), new P256Provider(key) })
        {
            Assert.Equal("ES256", SignerProvider.AlgorithmOf(provider));
            Assert.Equal(pub, provider.PublicKey!.Q.GetEncoded(false));
            for (var i = 0; i < 32; i++) AssertLowSAndVerifies(provider.Sign(Hash("m" + i)), Hash("m" + i));
        }
    }

    [Fact]
    public void P256_ShortScalarIsPadded_BadKeysRefused()
    {
        Assert.Equal(
            P256Provider.FromHex("01").PublicKey!.Q.GetEncoded(false),
            VerificationMethodMaterial.Domain("P-256").G.GetEncoded(false));
        foreach (var bad in new[] { "", "xx", "00", "00" + P256Key, "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551" })
        {
            Assert.ThrowsAny<Exception>(() => P256Provider.FromHex(bad));
        }
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Throws<ArgumentException>(() => new P256Provider(p384));
        Assert.Throws<ArgumentNullException>(() => new P256Provider((ECDsa)null!));
    }

    [Fact]
    public void P256_Callback_PassesOutputThrough()
    {
        var raw = new byte[] { 1, 2, 3 };
        var p = P256Provider.FromFunc(_ => raw);
        Assert.Same(raw, p.Sign(new byte[32]));
        Assert.Null(p.PublicKey);
        Assert.Throws<ArgumentException>(() => p.Sign(new byte[20]));
        Assert.Throws<ArgumentNullException>(() => P256Provider.FromFunc(null!));
    }

    [Fact]
    public void NormalizeLowS_MatchesGoTable()
    {
        var n = VerificationMethodMaterial.Domain("P-256").N;
        var half = n.ShiftRight(1);
        Assert.Equal(BigInteger.One, P256Provider.NormalizeLowS(n, BigInteger.One));
        Assert.Equal(half, P256Provider.NormalizeLowS(n, half));
        Assert.Equal(n.Subtract(half.Add(BigInteger.One)), P256Provider.NormalizeLowS(n, half.Add(BigInteger.One)));
        Assert.Equal(BigInteger.One, P256Provider.NormalizeLowS(n, n.Subtract(BigInteger.One)));
    }

    [Theory]
    [InlineData("RS256", 32)]
    [InlineData("RS384", 48)]
    [InlineData("RS512", 64)]
    [InlineData("PS256", 32)]
    [InlineData("PS384", 48)]
    [InlineData("PS512", 64)]
    public void Rsa_SignsThePreHashedDigest(string alg, int size)
    {
        using var rsa = RSA.Create(2048);
        var digest = RandomNumberGenerator.GetBytes(size);
        var provider = new RsaProvider(rsa, alg);
        var sig = provider.Sign(digest);
        Assert.Equal(alg, SignerProvider.AlgorithmOf(provider));
        var hash = size == 32 ? HashAlgorithmName.SHA256 : size == 48 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA512;
        if (alg.StartsWith('R'))
        {
            Assert.True(rsa.VerifyHash(digest, sig, hash, RSASignaturePadding.Pkcs1));
            return;
        }
        // Go's default PSS salt: the longest that fits.
        Org.BouncyCastle.Crypto.IDigest d1 = size == 32 ? new Sha256Digest() : size == 48 ? new Sha384Digest() : new Sha512Digest();
        Org.BouncyCastle.Crypto.IDigest d2 = size == 32 ? new Sha256Digest() : size == 48 ? new Sha384Digest() : new Sha512Digest();
        var verifier = PssSigner.CreateRawSigner(new RsaBlindedEngine(), d1, d2, 256 - 2 - size, PssSigner.TrailerImplicit);
        verifier.Init(false, DotNetUtilities.GetRsaPublicKey(rsa.ExportParameters(false)));
        verifier.BlockUpdate(digest, 0, digest.Length);
        Assert.True(verifier.VerifySignature(sig));
    }

    [Fact]
    public void Rsa_DefaultAndErrors()
    {
        using var rsa = RSA.Create(2048);
        Assert.Equal("RS256", new RsaProvider(rsa).Algorithm);
        Assert.Equal("RS256", new RsaProvider(d => d, null).Algorithm);
        var unknown = new RsaProvider(rsa, "HS256"); // refused at sign time, not here
        Assert.Throws<NotSupportedException>(() => unknown.Sign(new byte[32]));
        Assert.Throws<ArgumentNullException>(() => new RsaProvider((RSA)null!));
        Assert.Throws<ArgumentNullException>(() => new RsaProvider((Func<byte[], byte[]>)null!, "RS256"));
    }

    private sealed class Fixed(byte[] output) : ISignerProvider
    {
        public byte[] Sign(byte[] digest) => output;
    }

    [Fact]
    public void JwtSignString_TrimsTheRecoveryByte()
    {
        var sig65 = new DefaultProvider(SecpKey).Sign(Hash("a.b"));
        var want = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlEncode(sig65[..64]);
        Assert.Equal(want, JwtSigner.SignString("a.b", new Fixed(sig65)));
        Assert.Equal(want, JwtSigner.SignString("a.b", new Fixed(sig65[..64])));
        Assert.Throws<ArgumentNullException>(() => JwtSigner.SignString("a.b", null!));
        Assert.Throws<InvalidOperationException>(() =>
            JwtSigner.SignString("a.b", P256Provider.FromFunc(_ => throw new InvalidOperationException("hsm down"))));
    }

    [Fact]
    public void SigningKey_Accept()
    {
        var secp = new DefaultProvider(SecpKey);
        var pub = new Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters(
            "EC",
            VerificationMethodMaterial.Domain("secp256k1").G.Multiply(new BigInteger(SecpKey, 16)).Normalize(),
            VerificationMethodMaterial.Domain("secp256k1"));
        var key = new SigningKey { Id = "did:ex:a#key-1", Alg = "ES256K", PublicKey = pub };
        var sig = secp.Sign(Hash("a.b"));
        Assert.Equal(86, key.Accept("a.b", sig).Length);        // r||s||v trimmed
        Assert.Equal(86, key.Accept("a.b", sig[..64]).Length);
        var other = Assert.Throws<InvalidOperationException>(() => key.Accept("a.c", sig));
        Assert.Contains("does not verify against verification method", other.Message);
        foreach (var n in new[] { 32, 63, 72, 256 })
        {
            var ex = Assert.Throws<InvalidOperationException>(() => key.Accept("a.b", new byte[n]));
            Assert.Contains($"got {n} bytes", ex.Message);
        }
        Assert.Equal(86, new SigningKey().Accept("other", sig).Length); // parsed token: shape only
    }
}
