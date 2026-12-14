using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>
/// The keys, DID documents and contents of the Go generator that produced Interop/Fixtures/go_vc.json
/// (go-credential-sdk v1.14.1), plus access to its outputs.
/// </summary>
internal static class GoVcInterop
{
    public const string P256Hex = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
    public const string K1Hex = "11112222333344445555666677778888999900001111222233334444555566aa";
    public const string P256Did = "did:example:p256";
    public const string K1Did = "did:example:k1";

    private static readonly JsonDocument Fixtures = JsonDocument.Parse(
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Interop", "Fixtures", "go_vc.json")));

    public static IDidDocumentResolver Resolver { get; } = new StaticDidResolver(
        VerificationMethodBuilder.NewDidDocument(P256Did, VerificationMethodBuilder.NewP256Vm(
            P256Did, "key-1", P256Provider.FromHex(P256Hex).PublicKey!)),
        VerificationMethodBuilder.NewDidDocument(K1Did, VerificationMethodBuilder.NewSecp256k1Vm(
            K1Did, "key-1", Convert.ToHexString(
                Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp256k1").G
                    .Multiply(new Org.BouncyCastle.Math.BigInteger(K1Hex, 16)).Normalize().GetEncoded(false))
                .ToLowerInvariant())));

    public static ISignerProvider Signer(string curve) =>
        curve == "p256" ? P256Provider.FromHex(P256Hex) : new DefaultProvider(K1Hex);

    public static string Did(string curve) => curve == "p256" ? P256Did : K1Did;

    public static JsonElement Item(string name) => Fixtures.RootElement.GetProperty(name);

    /// <summary>The serialized artifact as the bytes a receiver gets: the token, or the JSON object.</summary>
    public static byte[] Raw(string name)
    {
        var value = Item(name).GetProperty("value");
        return Encoding.UTF8.GetBytes(value.ValueKind == JsonValueKind.String ? value.GetString()! : value.GetRawText());
    }

    public static string Text(string name) => Encoding.UTF8.GetString(Raw(name));

    public static string Contents(string name) => Item(name).GetProperty("contents").GetString()!;

    public static string Hash(string name) => Item(name).GetProperty("hash").GetString()!;

    public static CredentialContents NewContents(string issuer) => new()
    {
        Context = ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"],
        Id = "urn:uuid:interop-1",
        Issuer = issuer,
        Types = ["VerifiableCredential", "ExampleDegreeCredential"],
        ValidFrom = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        ValidUntil = new DateTime(2036, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        Subject =
        [
            new Subject
            {
                Id = "did:example:subject",
                CustomFields = new Dictionary<string, object>
                {
                    ["name"] = "Alice <&> é \u2028 \"q\"", ["age"] = 30, ["score"] = 1.5, ["big"] = 100000000,
                    ["ok"] = true, ["emails"] = new[] { "a@example.com", "b@example.com" },
                    ["degree"] = new Dictionary<string, object> { ["type"] = "BachelorDegree", ["name"] = "BSc" },
                },
            },
        ],
        TermsOfUse = [new TermsOfUse { Type = "ExamplePolicy" }],
    };
}
