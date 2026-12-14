using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

public class Rfc3339Tests
{
    // Produced by Go 1.26: time.Parse(time.RFC3339, s), then t.UTC().Format(time.RFC3339Nano) and json.Marshal(t)
    // ("!" = Marshal fails; null = Parse fails). Run under TZ=Asia/Ho_Chi_Minh.
    [Theory]
    [InlineData("2025-06-01T12:00:00Z", "2025-06-01T12:00:00Z", "2025-06-01T12:00:00Z")]
    [InlineData("2025-06-01T12:00:00+07:00", "2025-06-01T05:00:00Z", "2025-06-01T12:00:00+07:00")]
    [InlineData("2025-06-01T12:00:00-00:00", "2025-06-01T12:00:00Z", "2025-06-01T12:00:00Z")]
    [InlineData("2025-06-01T12:00:00+00:00", "2025-06-01T12:00:00Z", "2025-06-01T12:00:00Z")]
    [InlineData("2025-06-01T12:00:00.5Z", "2025-06-01T12:00:00.5Z", "2025-06-01T12:00:00.5Z")]
    [InlineData("2025-06-01T12:00:00,5Z", "2025-06-01T12:00:00.5Z", "2025-06-01T12:00:00.5Z")]
    [InlineData("2025-06-01T12:00:00.500+00:00", "2025-06-01T12:00:00.5Z", "2025-06-01T12:00:00.5Z")]
    [InlineData("2025-06-01T12:00:00.1234567891Z", "2025-06-01T12:00:00.123456789Z", "2025-06-01T12:00:00.123456789Z")]
    [InlineData("2025-06-01T12:00:00.000000000Z", "2025-06-01T12:00:00Z", "2025-06-01T12:00:00Z")]
    [InlineData("2025-06-01T12:00:00.1200000Z", "2025-06-01T12:00:00.12Z", "2025-06-01T12:00:00.12Z")]
    [InlineData("2025-06-01T1:00:00Z", "2025-06-01T01:00:00Z", "2025-06-01T01:00:00Z")]
    [InlineData("2025-06-01T12:00:00+23:59", "2025-05-31T12:01:00Z", "2025-06-01T12:00:00+23:59")]
    [InlineData("2025-06-01T12:00:00+24:00", "2025-05-31T12:00:00Z", "!")]
    [InlineData("2025-06-01T12:00:00+05:60", "2025-06-01T06:00:00Z", "2025-06-01T12:00:00+06:00")]
    [InlineData("2025-06-01T12:00:00-14:00", "2025-06-02T02:00:00Z", "2025-06-01T12:00:00-14:00")]
    [InlineData("2025-06-01T12:00:00+14:01", "2025-05-31T21:59:00Z", "2025-06-01T12:00:00+14:01")]
    [InlineData("2024-02-29T00:00:00Z", "2024-02-29T00:00:00Z", "2024-02-29T00:00:00Z")]
    [InlineData("0001-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "0001-01-01T00:00:00Z")]
    [InlineData("9999-12-31T23:59:59.9999999Z", "9999-12-31T23:59:59.9999999Z", "9999-12-31T23:59:59.9999999Z")]
    [InlineData("2025-06-01T12:00:00+25:00", null, null)]
    [InlineData("2025-06-01T12:00:00+05:61", null, null)]
    [InlineData("2025-06-01T12:00:00*05:00", null, null)]
    [InlineData("2023-02-29T00:00:00Z", null, null)]
    [InlineData("", null, null)]
    [InlineData("nope", null, null)]
    [InlineData("2025-06-01", null, null)]
    [InlineData("06/01/2025", null, null)]
    [InlineData("2025-06-01T24:00:00Z", null, null)]
    [InlineData("2025-06-01T12:60:00Z", null, null)]
    [InlineData("2025-06-01T12:00:60Z", null, null)]
    [InlineData("2025-06-01t12:00:00z", null, null)]
    [InlineData("2025-06-01T12:00:00z", null, null)]
    [InlineData("2025-06-01T12:00Z", null, null)]
    [InlineData("2025-06-01T12:00:00.Z", null, null)]
    [InlineData("2025-06-01T12:00:00", null, null)]
    [InlineData("2025-06-01T12:00:00+0700", null, null)]
    [InlineData("2025-06-01T12:00:00+07", null, null)]
    [InlineData("2025-6-01T12:00:00Z", null, null)]
    [InlineData("2025-06-1T12:00:00Z", null, null)]
    [InlineData("2025-00-01T12:00:00Z", null, null)]
    [InlineData("2025-06-01T012:00:00Z", null, null)]
    [InlineData("2025-06-01T12:00:00Z ", null, null)]
    [InlineData(" 2025-06-01T12:00:00Z", null, null)]
    [InlineData("2025-06-01 12:00:00Z", null, null)]
    [InlineData("+025-06-01T12:00:00Z", null, null)]
    [InlineData("2025-06-01T12:0:00Z", null, null)]
    [InlineData("2025-06-01T12:00:0Z", null, null)]
    [InlineData("2025-06-01T12:00:00.5", null, null)]
    [InlineData("2025-06-01T12:00:00Ž", null, null)]
    public void GoVectors(string input, string? utc, string? marshaled)
    {
        if (utc == null)
        {
            Assert.Throws<FormatException>(() => Rfc3339.Parse(input));
            Assert.Throws<FormatException>(() => Rfc3339.Normalize(input));
            return;
        }
        Assert.Equal(Rfc3339.Parse(utc), Rfc3339.Parse(input)); // same instant (to the 100 ns tick)
        if (marshaled == "!") Assert.Throws<FormatException>(() => Rfc3339.Normalize(input));
        else Assert.Equal(marshaled, Rfc3339.Normalize(input));
    }

    [Fact]
    public void FormatKeepsTheCallersOffset()
    {
        Assert.Equal("2026-11-04T10:00:00Z", Rfc3339.Format(new DateTimeOffset(2026, 11, 4, 10, 0, 0, TimeSpan.Zero)));
        Assert.Equal("2026-11-04T17:00:00.5+07:00",
            Rfc3339.Format(new DateTimeOffset(2026, 11, 4, 17, 0, 0, 500, TimeSpan.FromHours(7))));
        Assert.Equal("2026-11-04T10:00:00.1234567-03:30",
            Rfc3339.Format(new DateTimeOffset(2026, 11, 4, 10, 0, 0, TimeSpan.FromMinutes(-210)).AddTicks(1234567)));
    }

    // Measured on a TZ=Asia/Ho_Chi_Minh host: comparing DateTime.Parse results ignored the offset of one side.
    [Fact]
    public void StrictPurposeCheckComparesInstants()
    {
        // revoked 05:00Z, proof created 06:00Z (after): Go rejects.
        var ex = Assert.Throws<InvalidOperationException>(() => Check("2025-06-01T12:00:00+07:00", "2025-06-01T06:00:00Z"));
        Assert.Contains("was revoked at 2025-06-01T05:00:00Z; proof.created 2025-06-01T06:00:00Z is not earlier", ex.Message);
        // revoked 05:00Z, proof created 03:00Z (before): Go accepts.
        Check("2025-06-01T05:00:00Z", "2025-06-01T10:00:00+07:00");
        // Forms DateTime.Parse took and Go refuses.
        foreach (var created in new[] { "2025-06-01", "06/01/2025", "2025-06-01t03:00:00z", "2025-06-01T03:00Z" })
        {
            Assert.Throws<InvalidOperationException>(() => Check("2025-06-01T05:00:00Z", created));
        }
        // +24:00 is accepted by Go (03:00Z on 2025-05-31).
        Check("2025-06-01T05:00:00Z", "2025-06-01T03:00:00+24:00");
    }

    private static void Check(string revoked, string created)
    {
        const string did = "did:nda:0x0000000000000000000000000000000000000001";
        var vm = new VerificationMethodEntry { Id = did + "#key-1", Revoked = revoked, RevocationReason = "superseded" };
        var doc = new DidDocument { Id = did, VerificationMethod = [vm], AssertionMethod = [vm.Id] };
        StrictPurposeCheck.Enforce(doc, vm, "assertionMethod", created);
    }
}
