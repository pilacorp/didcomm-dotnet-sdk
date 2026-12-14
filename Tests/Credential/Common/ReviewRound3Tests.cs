using Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

/// <summary>Review round 3 (PR #6 comments on the ecdsa-sd, compression, dto and crypto slice); expected values come from Go main.</summary>
public class ReviewRound3Tests
{
    // Go encoding/json folds U+017F to s and U+212A to k when it matches a member name to a struct field (probe: govec-rv-ecdsa/fold).
    [Theory]
    [InlineData("statusPurpose", "statusPurpose", true)]
    [InlineData("STATUSPURPOSE", "statusPurpose", true)]
    [InlineData("ſtatusPurpose", "statusPurpose", true)]
    [InlineData("Keyk", "keyk", true)]
    [InlineData("keyK", "keyk", true)]
    [InlineData("plaın", "plain", false)]
    [InlineData("PLAİN", "plain", false)]
    [InlineData("ＰLAIN", "plain", false)]
    [InlineData("statusPurpos", "statusPurpose", false)]
    public void EqualFold_IsEncodingJsonFold(string member, string field, bool expected) =>
        Assert.Equal(expected, GoShape.EqualFold(member, field));

    [Fact]
    public void StatusList_MemberWithLongS_IsReadAsRevocation_LikeGo()
    {
        var list = StatusListClient.EncodeList([0x01]);
        var body = "{\"data\":{\"credentialSubject\":{\"ſtatusPurpose\":\"revocation\",\"encodedList\":\"" + list + "\"}}}";
        var data = new StatusListClient(_ => body).FetchStatusListCredential("https://x.example/l").Data;
        Assert.True(StatusListClient.IsRevoked(0, data.CredentialSubject));
        // the response's own "data" member matches in any case
        var kelvin = "{\"DATA\":{\"credentialSubject\":{\"statusPurpose\":\"revocation\",\"encodedList\":\"" + list + "\"}}}";
        Assert.True(new StatusListClient(_ => kelvin) { RequireData = true }.FetchStatusListCredential("https://x.example/l").Data.CredentialSubject.StatusPurpose == "revocation");
    }

    [Fact]
    public void Proof_MemberWithLongS_FillsTheTypedMember_LikeGo()
    {
        var proof = Proof.FromMap(new Dictionary<string, object> { ["proofPurpoſe"] = "assertionMethod" });
        Assert.Equal("assertionMethod", proof.ProofPurpose);
        Assert.Null(proof.Extra);
    }

    // Go signer/p256_provider.go: strings.TrimPrefix(privHex, "0x"), so "0X..." is not hex and fails.
    [Fact]
    public void P256Signer_StripsOnlyLowercase0x()
    {
        const string priv = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
        var digest = new byte[32];
        Assert.Equal(P256Signer.PublicFromPrivate(priv).Q, P256Signer.PublicFromPrivate("0x" + priv).Q);
        Assert.Equal(64, P256Signer.Sign(digest, "0x" + priv).Length);
        Assert.Throws<FormatException>(() => P256Signer.Sign(digest, "0X" + priv));
        Assert.Throws<FormatException>(() => P256Signer.PublicFromPrivate("0X" + priv));
    }

    // Go json.Unmarshal reads every number as float64 and json.Marshal writes it back (probe: govec-rv-ecdsa/num).
    [Fact]
    public void ParsedCredential_NumbersAreGoFloat64()
    {
        const string doc = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"type\":[\"VerifiableCredential\"],\"issuer\":\"did:example:i\",\"credentialSubject\":{\"id\":\"did:example:s\",\"neg\":-0,\"negf\":-0.0,\"negE\":-0e5,\"big\":18446744073709551615,\"p\":9007199254740993,\"i64\":9223372036854775807,\"minI\":-9223372036854775808,\"x\":1e3,\"e\":1E21,\"e20\":1e20,\"small\":1e-7,\"f\":0.1,\"m\":-5}}";
        const string go = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"credentialSubject\":{\"big\":18446744073709552000,\"e\":1e+21,\"e20\":100000000000000000000,\"f\":0.1,\"i64\":9223372036854776000,\"id\":\"did:example:s\",\"m\":-5,\"minI\":-9223372036854776000,\"neg\":-0,\"negE\":-0,\"negf\":-0,\"p\":9007199254740992,\"small\":1e-7,\"x\":1000},\"issuer\":\"did:example:i\",\"type\":[\"VerifiableCredential\"]}";
        var vc = JsonCredential.ParseJsonCredential(System.Text.Encoding.UTF8.GetBytes(doc));
        Assert.Equal(go, System.Text.Encoding.UTF8.GetString(vc.GetContents()));
    }

    // A Go caller's uint64 and int64 stay exact in contents (Go json.Marshal of the typed value).
    [Fact]
    public void ContentsBuiltFromIntegers_StayExact()
    {
        var contents = new CredentialContents
        {
            Context = new List<object> { "https://www.w3.org/ns/credentials/v2" },
            Types = ["VerifiableCredential"],
            Issuer = "did:example:i",
            Subject = [new Subject { Id = "did:example:s", CustomFields = new Dictionary<string, object> { ["u"] = ulong.MaxValue, ["i"] = 9007199254740993L, ["nz"] = 0.0 } }],
        };
        const string go = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"credentialSubject\":{\"i\":9007199254740993,\"id\":\"did:example:s\",\"nz\":0,\"u\":18446744073709551615},\"issuer\":\"did:example:i\",\"type\":\"VerifiableCredential\"}";
        Assert.Equal(go, System.Text.Encoding.UTF8.GetString(JsonCredential.NewJsonCredential(contents).GetContents()));
    }

    // Go decodes a DID document into structs with encoding/json: "revo\u212Aed" (Kelvin sign) is the revoked member.
    [Fact]
    public void DidDocumentV2_MemberWithKelvinSign_IsTheRevokedMember_LikeGo()
    {
        const string json = "{\"id\":\"did:x:0x1\",\"verificationMethod\":[{\"id\":\"did:x:0x1#k\",\"type\":\"t\",\"revo\\u212Aed\":\"2024-01-01T00:00:00Z\"}]}";
        var vm = Pila.CredentialSdk.DidComm.Credential.DidV2.DidV2Document.ParseDidDocumentJson(json).VerificationMethod[0];
        Assert.Equal("2024-01-01T00:00:00Z", vm.Revoked);
    }

    // An eth_getTransactionReceipt member spelled with U+017F is the same member to go-ethereum's decoder.
    [Fact]
    public void Receipt_MemberWithLongS_IsTheStatusMember_LikeGo()
    {
        var receipt = System.Text.Json.JsonDocument.Parse("{\"cumulativeGasUsed\":\"0x1\",\"gasUsed\":\"0x1\",\"logsBloom\":\"0x" + new string('0', 512) +
            "\",\"transactionHash\":\"0x" + new string('1', 64) + "\",\"logs\":[],\"\u017ftatus\":\"0x1\"}").RootElement;
        Assert.True(Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract.ReceiptJson.Parse(receipt).Success);
    }
}
