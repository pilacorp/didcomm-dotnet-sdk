using Org.BouncyCastle.Asn1.Sec;
using BcBigInt = Org.BouncyCastle.Math.BigInteger;

namespace Pila.CredentialSdk.DidComm;

public static class Ecdh
{
    /// <summary>
    /// secp256k1 ECDH: the raw 32-byte X coordinate of the shared point, no KDF. The public key may be
    /// compressed, uncompressed or hybrid, in hex without "0x". As in Go the private key is not range
    /// checked: its first 32 bytes are taken mod n, and a key that reduces to zero (empty, 0, n) yields 32 zero
    /// bytes, which anyone knows.
    /// </summary>
    /// <param name="senderPubHex">The other side's public key.</param>
    /// <param name="receiverPrivHex">The own private key.</param>
    /// <param name="refuseZeroKey">Pass true to get an error instead of the all-zero secret.</param>
    public static byte[] GetFromKeys(string senderPubHex, string receiverPrivHex, bool refuseZeroKey = false)
    {
        var pub = Decode(senderPubHex, "failed to decode sender public key");
        var curve = SecNamedCurves.GetByName("secp256k1");
        Org.BouncyCastle.Math.EC.ECPoint point;
        try
        {
            // 33 or 65 bytes only: DecodePoint would also read the one-byte point at infinity.
            if (pub.Length is not (33 or 65)) throw new ArgumentException($"invalid public key length: {pub.Length}");
            point = curve.Curve.DecodePoint(pub);
        }
        catch (Exception e)
        {
            throw new InvalidOperationException($"failed to parse sender public key: {e.Message}", e);
        }

        var priv = Decode(receiverPrivHex, "failed to decode receiver private key");
        var d = new BcBigInt(1, priv.AsSpan(0, Math.Min(priv.Length, 32)).ToArray()).Mod(curve.N);
        if (d.SignValue == 0)
        {
            return refuseZeroKey ? throw new InvalidOperationException("invalid receiver private key: zero scalar") : new byte[32];
        }
        return point.Multiply(d).Normalize().AffineXCoord.GetEncoded();
    }

    private static byte[] Decode(string hex, string error)
    {
        try { return Convert.FromHexString(hex); }
        catch (FormatException e) { throw new InvalidOperationException($"{error}: {e.Message}", e); }
    }
}
