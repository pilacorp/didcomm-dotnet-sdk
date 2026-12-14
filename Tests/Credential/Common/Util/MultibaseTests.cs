using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

public class MultibaseTests
{
    [Theory]
    [InlineData("z1", new byte[] { 0 })]
    [InlineData("z111", new byte[] { 0, 0, 0 })]
    [InlineData("z112", new byte[] { 0, 0, 1 })]
    [InlineData("z2", new byte[] { 1 })]
    [InlineData("z5R", new byte[] { 1, 0 })]
    public void LeadingOnesAreZeroBytes(string multibase, byte[] expected)
    {
        Assert.Equal(expected, Multibase.DecodeBase58Btc(multibase));
        Assert.Equal(multibase, Multibase.EncodeBase58Btc(expected));
    }

    [Fact]
    public void BareZIsRefused() => Assert.Throws<ArgumentException>(() => Multibase.DecodeBase58Btc("z"));
}
