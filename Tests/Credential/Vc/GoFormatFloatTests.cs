using Pila.CredentialSdk.DidComm.Credential.Vc;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>
/// Golden test for legacy canonicalization number formatting (GO-PARITY DI-1a): the string that
/// replaces a JSON number in legacy (xsd:string) canonicalization must be Go's fmt %v of a float64.
/// Expected values were produced by `go run` of fmt.Printf("%v", f) on go1.26 — do not hand-edit.
/// The switch to exponent form is exp &lt; -4 || exp &gt;= 6 (NOT strconv 'g' shortest's 21).
/// </summary>
public class GoFormatFloatTests
{
    [Theory]
    [InlineData(0, "0")]
    [InlineData(1, "1")]
    [InlineData(2, "2")]
    [InlineData(30, "30")]
    [InlineData(100, "100")]
    [InlineData(0.5, "0.5")]
    [InlineData(0.1, "0.1")]
    [InlineData(2.5, "2.5")]
    [InlineData(3.14, "3.14")]
    [InlineData(-42.5, "-42.5")]
    [InlineData(123.456, "123.456")]
    [InlineData(100000, "100000")]          // exp 5 → plain
    [InlineData(999999, "999999")]
    [InlineData(123456, "123456")]
    [InlineData(1000000, "1e+06")]          // exp 6 → exponent
    [InlineData(1234567, "1.234567e+06")]
    [InlineData(1000000.5, "1.0000005e+06")]
    [InlineData(10000000, "1e+07")]
    [InlineData(1e8, "1e+08")]
    [InlineData(1e15, "1e+15")]
    [InlineData(1e16, "1e+16")]
    [InlineData(1234567890123456, "1.234567890123456e+15")]
    [InlineData(9007199254740992, "9.007199254740992e+15")]
    [InlineData(1e20, "1e+20")]
    [InlineData(1e21, "1e+21")]
    [InlineData(1e22, "1e+22")]
    [InlineData(0.0001, "0.0001")]          // exp -4 → plain
    [InlineData(0.00001, "1e-05")]          // exp -5 → exponent
    [InlineData(0.000001, "1e-06")]
    [InlineData(1e-10, "1e-10")]
    public void GoFormatFloat_MatchesGoFmtV(double value, string expected)
    {
        Assert.Equal(expected, CredentialHelper.GoFormatFloat(value));
    }
}
