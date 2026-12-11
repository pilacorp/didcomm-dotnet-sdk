using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.SdJwt;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Xunit;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

/// <summary>
/// Go-parity checks for PR #6 review: strict base64url (jose.DecodeSegment),
/// status list round trip, SSRF guard default, and array DID controllers.
/// </summary>
public class ReviewParityTests
{
    [Theory]
    [InlineData("", new byte[0])]
    [InlineData("QQ", new byte[] { 0x41 })]
    [InlineData("-_8", new byte[] { 0xfb, 0xff })]
    public void Base64UrlDecode_AcceptsCanonical(string s, byte[] want)
    {
        Assert.Equal(want, U.Base64UrlDecode(s));
    }

    [Theory]
    [InlineData("QQ==")]   // padding
    [InlineData("QR")]     // non-zero trailing bits
    [InlineData("+/8")]    // standard alphabet
    [InlineData("Q Q")]    // whitespace
    [InlineData("QQ\n")]   // line break (Go's decoder skips it; DecodeSegment refuses)
    [InlineData("QQQQQ")]  // impossible length
    public void Base64UrlDecode_RejectsNonCanonical(string s)
    {
        Assert.Throws<FormatException>(() => U.Base64UrlDecode(s));
    }

    [Fact]
    public void SdJwtDisclosure_WithPadding_IsRejected()
    {
        var canonical = U.Base64UrlEncode(Encoding.UTF8.GetBytes("[\"s\",\"a\",1]"));
        Assert.Single(SdJwt.DecodeDisclosures(new[] { canonical }));

        var ex = Assert.Throws<InvalidOperationException>(() => SdJwt.DecodeDisclosures(new[] { canonical + "=" }));
        Assert.Contains("failed to decode disclosure", ex.Message);
    }

    [Fact]
    public void StatusList_DecodeReadsEncodeOutput_WithUnderscore()
    {
        var lst = StatusList.FromBytes(new byte[] { 0xff, 0xff, 0x00, 0x10 }, 1).Encode();
        Assert.Equal("eNr6_59BABAAAP__Bw0CDw", lst); // the bytes Go's zlib.BestCompression writes
        Assert.Equal(new byte[] { 0xff, 0xff, 0x00, 0x10 }, StatusList.Decode(lst, 1).Bytes());
    }

    [Theory]
    [InlineData("eNr7/59BAAAHDQIP")]  // standard alphabet
    [InlineData("eNrbuRgAAhcBXQ==")]  // padding
    public void StatusList_RejectsNonCanonicalBase64(string lst)
    {
        Assert.Throws<InvalidOperationException>(() => StatusList.Decode(lst, 1));
    }

    [Fact]
    public void VerificationMethodResolver_BlocksPrivateHostsWhenNotAllowed()
    {
        var ex = Assert.ThrowsAny<Exception>(() =>
            new VerificationMethodResolver("http://127.0.0.1:1", allowPrivateHosts: false).ResolveDocument("did:example:a"));
        Assert.Contains("blocked address", ex.Message);
    }

    [Fact]
    public void DidDocument_ControllerArray_Deserializes()
    {
        var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        var arr = JsonSerializer.Deserialize<DidDocument>(
            "{\"id\":\"did:a\",\"controller\":[\"did:a\",\"did:b\"]}", opts)!;
        Assert.Equal(JsonValueKind.Array, arr.ControllerValue!.Value.ValueKind);
        Assert.Null(arr.Controller);

        var str = JsonSerializer.Deserialize<DidDocument>("{\"id\":\"did:a\",\"controller\":\"did:root\"}", opts)!;
        Assert.Equal("did:root", str.Controller);
    }
}
