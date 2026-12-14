using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>DID documents with several, revoked, RSA and unknown keys, plus token and contents builders.</summary>
internal static class VcFixture
{
    public const string V2 = "https://www.w3.org/ns/credentials/v2";
    public const string Examples = "https://www.w3.org/ns/credentials/examples/v2";
    public const string V1 = "https://www.w3.org/2018/credentials/v1";

    public const string Issuer = "did:example:multi"; // key-1 secp256k1, key-2 P-256
    public const string Other = "did:example:other"; // key-1 P-256, other scalar
    public const string Revoked = "did:example:revoked"; // key-1 P-256 active, key-2 P-256 revoked
    public const string Rsa = "did:example:rsa";
    public const string Odd = "did:example:odd";
    public const string Multi = "did:example:multikey";

    public const string OtherHex = "6f2e3a8c1b9d4e7f0a1c2b3d4e5f60718293a4b5c6d7e8f90112233445566778";

    public static ISignerProvider P256 => Go.Signer("p256");
    public static ISignerProvider K1 => Go.Signer("k1");
    public static ISignerProvider Wrong => P256Provider.FromHex(OtherHex);

    private static readonly RSA RsaKey = RSA.Create(2048);

    public static IDidDocumentResolver Resolver { get; } = Build();

    public static CredentialOpt WithResolver => CredentialOpts.WithResolver(Resolver);

    private static IDidDocumentResolver Build()
    {
        var p256 = P256Provider.FromHex(Go.P256Hex).PublicKey!;
        var k1 = Go.Resolver.ResolveDocument(Go.K1Did).VerificationMethod![0].PublicKeyHex!;
        var revoked = VerificationMethodBuilder.NewP256Vm(Revoked, "key-2", p256);
        revoked.Revoked = "2020-01-01T00:00:00Z";
        return new StaticDidResolver(
            Go.Resolver.ResolveDocument(Go.P256Did),
            Go.Resolver.ResolveDocument(Go.K1Did),
            VerificationMethodBuilder.NewDidDocument(Issuer,
                VerificationMethodBuilder.NewSecp256k1Vm(Issuer, "key-1", k1),
                VerificationMethodBuilder.NewP256Vm(Issuer, "key-2", p256)),
            VerificationMethodBuilder.NewDidDocument(Other,
                VerificationMethodBuilder.NewP256Vm(Other, "key-1", P256Provider.FromHex(OtherHex).PublicKey!)),
            VerificationMethodBuilder.NewDidDocument(Revoked,
                VerificationMethodBuilder.NewP256Vm(Revoked, "key-1", p256), revoked),
            VerificationMethodBuilder.NewDidDocument(Rsa, VerificationMethodBuilder.NewRsaVm(Rsa, "key-1", RsaKey)),
            VerificationMethodBuilder.NewDidDocument(Odd,
                new VerificationMethodEntry { Id = Odd + "#key-1", Type = "Unknown" }),
            VerificationMethodBuilder.NewDidDocument(Multi,
                VerificationMethodBuilder.NewP256MultikeyVm(Multi, "key-1", p256)));
    }

    public static CredentialContents Contents(string issuer = Go.P256Did) => new()
    {
        Context = [V2, Examples],
        Id = "urn:uuid:1",
        Issuer = issuer,
        Types = ["VerifiableCredential"],
        Subject = [new Subject { Id = "did:example:subject", CustomFields = new() { ["name"] = "Alice", ["age"] = 30 } }],
    };

    public static JsonCredential SignedJson(CredentialContents? contents = null, ISignerProvider? signer = null)
    {
        var c = JsonCredential.NewJsonCredential(contents ?? Contents());
        c.AddProofByProvider(signer ?? P256, WithResolver);
        return c;
    }

    public static JwtCredential SignedJwt(CredentialContents? contents = null, ISignerProvider? signer = null)
    {
        var c = JwtCredential.NewJwtCredential(contents ?? Contents(), WithResolver);
        c.AddProofByProvider(signer ?? P256);
        return c;
    }

    public static JoseCredential SignedJose(CredentialContents? contents = null, ISignerProvider? signer = null,
        params CredentialOpt[] opts)
    {
        var c = JoseCredential.NewJoseCredential(contents ?? Contents(), [WithResolver, .. opts]);
        c.AddProofByProvider(signer ?? P256);
        return c;
    }

    public static string Segment(object value) => U.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(value));

    /// <summary>A token over any header and payload, signed with the P-256 fixture key.</summary>
    public static string Token(string typ, object payload, string kid = Go.P256Did + "#key-1",
        ISignerProvider? signer = null, string alg = "ES256")
    {
        var input = Segment(new { alg, kid, typ }) + "." + Segment(payload);
        var signature = (signer ?? P256).Sign(SHA256.HashData(Encoding.ASCII.GetBytes(input)));
        return input + "." + U.Base64UrlEncode(signature.Length == 65 ? signature[..64] : signature);
    }

    public static Dictionary<string, object?> Document(string issuer = Go.P256Did) => new()
    {
        ["@context"] = new[] { V2 },
        ["type"] = new[] { "VerifiableCredential" },
        ["issuer"] = issuer,
        ["credentialSubject"] = new Dictionary<string, object?> { ["id"] = "did:example:subject" },
    };

    public static JsonCredential ParseJson(object document) =>
        JsonCredential.ParseJsonCredential(JsonSerializer.SerializeToUtf8Bytes(document));

    /// <summary>An offline status list whose bit <paramref name="revoked"/> is set.</summary>
    public static CredentialOpt StatusList(int revoked, string purpose = "revocation")
    {
        var bits = new byte[16];
        bits[revoked / 8] |= (byte)(1 << (revoked % 8));
        var body = JsonSerializer.Serialize(new
        {
            data = new
            {
                credentialSubject = new { statusPurpose = purpose, encodedList = StatusListClient.EncodeList(bits) },
            },
        });
        return CredentialOpts.WithStatusListClient(new StatusListClient(_ => body));
    }

    public static void Rejects(Action action, string message)
    {
        var e = Xunit.Record.Exception(action);
        Xunit.Assert.NotNull(e);
        Xunit.Assert.Contains(message, e!.Message, StringComparison.OrdinalIgnoreCase);
    }
}
