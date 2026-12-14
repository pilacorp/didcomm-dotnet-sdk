using System.Collections.Concurrent;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

/// <summary>In-memory resolver over a set of DID documents, keyed by id. Thread safe, no I/O.</summary>
public sealed class StaticDidResolver : IDidDocumentResolver
{
    private readonly ConcurrentDictionary<string, DidDocument> _docs = new(StringComparer.Ordinal);

    public StaticDidResolver(params DidDocument?[] docs)
    {
        foreach (var doc in docs) Add(doc);
    }

    /// <summary>Adds or replaces a document; null or id-less documents are ignored.</summary>
    public void Add(DidDocument? doc)
    {
        if (!string.IsNullOrEmpty(doc?.Id)) _docs[doc.Id] = doc;
    }

    public DidDocument ResolveDocument(string did) =>
        _docs.TryGetValue(did, out var doc)
            ? doc
            : throw new InvalidOperationException($"static resolver: unknown did \"{did}\"");
}

/// <summary>Builders for the documents and verification methods Go's static_resolver.go builds.</summary>
public static class VerificationMethodBuilder
{
    /// <summary>A document listing every method under both assertionMethod and authentication.</summary>
    public static DidDocument NewDidDocument(string did, params VerificationMethodEntry[] vms) => new()
    {
        Id = did,
        VerificationMethod = vms.ToList(),
        AssertionMethod = vms.Select(vm => vm.Id).ToList(),
        Authentication = vms.Select(vm => vm.Id).ToList()
    };

    public static VerificationMethodEntry NewSecp256k1Vm(string did, string fragment, string publicKeyHex) =>
        new()
        {
            Id = did + "#" + fragment,
            Type = "EcdsaSecp256k1VerificationKey2019",
            Controller = did,
            PublicKeyHex = publicKeyHex
        };

    public static VerificationMethodEntry NewRsaVm(string did, string fragment, RSA publicKey)
    {
        var p = publicKey.ExportParameters(false);
        return JsonWebKey(did, fragment, new Jwk
        {
            Kty = "RSA",
            N = U.Base64UrlEncode(p.Modulus!.SkipWhile(b => b == 0).ToArray()),
            E = U.Base64UrlEncode(p.Exponent!.SkipWhile(b => b == 0).ToArray())
        });
    }

    public static VerificationMethodEntry NewP256Vm(string did, string fragment, ECPublicKeyParameters publicKey)
    {
        RequireP256(publicKey);
        var point = publicKey.Q.Normalize().GetEncoded(false); // 04 || X(32) || Y(32)
        return JsonWebKey(did, fragment, new Jwk
        {
            Kty = "EC",
            Crv = "P-256",
            X = U.Base64UrlEncode(point[1..33]),
            Y = U.Base64UrlEncode(point[33..])
        });
    }

    public static VerificationMethodEntry NewP256MultikeyVm(string did, string fragment, ECPublicKeyParameters publicKey)
    {
        RequireP256(publicKey);
        return new VerificationMethodEntry
        {
            Id = did + "#" + fragment,
            Type = "Multikey",
            Controller = did,
            PublicKeyMultibase = Multikey.Encode(publicKey)
        };
    }

    private static VerificationMethodEntry JsonWebKey(string did, string fragment, Jwk jwk) =>
        new() { Id = did + "#" + fragment, Type = "JsonWebKey2020", Controller = did, PublicKeyJwk = jwk };

    private static void RequireP256(ECPublicKeyParameters publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        if (!Multikey.IsCurve(publicKey, "P-256")) throw new ArgumentException("a P-256 key is required");
    }
}
