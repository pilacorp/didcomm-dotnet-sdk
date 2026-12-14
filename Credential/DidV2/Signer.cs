using Org.BouncyCastle.Asn1.Sec;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2;

public interface IDidSigner
{
    /// <summary>Signs a 32-byte digest as is and returns r(32) ‖ s(32) ‖ v(1), v 0/1.</summary>
    byte[] Sign(byte[] digest32);
    string GetAddress();
}

public sealed class DefaultDidSigner : IDidSigner
{
    internal readonly byte[] PrivateKeyBytes;

    /// <summary>A 32-byte secp256k1 key in hex ("0x" optional), 0 &lt; d &lt; n.</summary>
    public DefaultDidSigner(string privateKeyHex)
    {
        PrivateKeyBytes = Hex.Decode(privateKeyHex);
        if (PrivateKeyBytes.Length != 32)
        {
            throw new ArgumentException("private key must be 32 bytes");
        }
        var d = new Org.BouncyCastle.Math.BigInteger(1, PrivateKeyBytes);
        if (d.SignValue == 0 || d.CompareTo(SecNamedCurves.GetByName("secp256k1").N) >= 0)
        {
            throw new ArgumentException("private key is out of range");
        }
    }

    public byte[] Sign(byte[] digest32)
    {
        var sig = EthCrypto.SignDigest(digest32, PrivateKeyBytes); // v 27/28
        sig[64] -= 27;
        return sig;
    }

    public string GetAddress() => EthCrypto.AddressFromPrivateKey(PrivateKeyBytes);
}
