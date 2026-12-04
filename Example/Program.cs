using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Pila.CredentialSdk.DidComm;

// DIDComm round trip with secp256k1 keys generated at run time: never ship a private key in source.
var (senderPriv, senderPub) = NewSecp256k1KeyPair();
var (receiverPriv, receiverPub) = NewSecp256k1KeyPair();

// Both sides derive the same shared key from their own private key and the other side's public key.
var senderKey = Ecdh.GetFromKeys(receiverPub, senderPriv);
var receiverKey = Ecdh.GetFromKeys(senderPub, receiverPriv);

var jwe = Encryptor.Encrypt(senderKey, "{\"type\":\"VerifiablePresentation\"}");
Console.WriteLine($"JWE: {jwe}");
Console.WriteLine($"Decrypted: {Decryptor.DecryptJwe(jwe, receiverKey)}");

// A decrypted VP is untrusted until its proof verifies: use JsonPresentation.Verify (see README).

static (string PrivHex, string PubHex) NewSecp256k1KeyPair()
{
    var curve = SecNamedCurves.GetByName("secp256k1");
    var gen = new ECKeyPairGenerator();
    gen.Init(new ECKeyGenerationParameters(new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H), new SecureRandom()));
    var pair = gen.GenerateKeyPair();
    var priv = Org.BouncyCastle.Utilities.BigIntegers.AsUnsignedByteArray(32, ((ECPrivateKeyParameters)pair.Private).D);
    var pub = ((ECPublicKeyParameters)pair.Public).Q.GetEncoded(compressed: true);
    return (Convert.ToHexString(priv), Convert.ToHexString(pub));
}
