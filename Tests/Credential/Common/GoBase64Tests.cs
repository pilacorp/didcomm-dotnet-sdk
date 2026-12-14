using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Common.Compression;
using Pila.CredentialSdk.DidComm.Credential.Common.Jwt;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Credential.Vp;
using Xunit;
using SdJwtLib = Pila.CredentialSdk.DidComm.Credential.Common.SdJwt.SdJwt;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

/// <summary>Other spellings of the same bytes, accepted or refused exactly as Go v1.14.1 did for these Go-signed inputs.</summary>
public class GoBase64Tests
{
    private static readonly StaticDidResolver Resolver = new(DidDocument.Parse("{\"@context\":null,\"id\":\"did:ex:iss\",\"verificationMethod\":[{\"id\":\"did:ex:iss#key-1\",\"type\":\"EcdsaSecp256k1VerificationKey2019\",\"controller\":\"did:ex:iss\",\"publicKeyHex\":\"0x034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa\"}],\"authentication\":[\"did:ex:iss#key-1\"],\"assertionMethod\":[\"did:ex:iss#key-1\"],\"controller\":null,\"didDocumentMetadata\":null}"));

    [Theory]
    [InlineData("jwtvc", "ok ok ok", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJmaWxsZXIiOiJmIiwiaXNzIjoiZGlkOmV4OmlzcyIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiJdLCJjcmVkZW50aWFsU3ViamVjdCI6eyJpZCI6ImRpZDpleDpzIn0sImlzc3VlciI6ImRpZDpleDppc3MiLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIl19fQ.mhBIdCiUrbUbwpkgWf69LfxSGv0c9oyF69P5ovI8_LxUh2GQ8dhZm8hHBuPAbN4tYa4dirSNBBGC2VG4Sp6zex")]  // sig-bits
    [InlineData("jwtvc", "ok ok ok", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJKV1QifR.eyJmaWxsZXIiOiJmIiwiaXNzIjoiZGlkOmV4OmlzcyIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiJdLCJjcmVkZW50aWFsU3ViamVjdCI6eyJpZCI6ImRpZDpleDpzIn0sImlzc3VlciI6ImRpZDpleDppc3MiLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIl19fQ.0rdQ2zCH1gVOZUtvEHQfSDCL9VceNFAG2bTEn5drJVAToWjBtOreoBTXFvkzJdM0jk-XgVGL8v9IjLqbxp5t-w")]  // hdr-bits
    [InlineData("jwtvc", "ok ok ok", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJmaWxsZXIiOiJmIiwiaXNzIjoiZGlkOmV4OmlzcyIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiJdLCJjcmVkZW50aWFsU3ViamVjdCI6eyJpZCI6ImRpZDpleDpzIn0sImlzc3VlciI6ImRpZDpleDppc3MiLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIl19fR.qCL-6I30IMpcyHHHY-soMTZPXjcAg3L7iGkUBlrt12FCxw9V2x0Ak0HkiWY0NK_j6ezS5Rtb97azgh7lHM4F8Q")]  // pld-bits
    [InlineData("jwtvc", "ok ERR ERR", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJmaWxsZXIiOiJmIiwiaXNzIjoiZGlkOmV4OmlzcyIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiJdLCJjcmVkZW50aWFsU3ViamVjdCI6eyJpZCI6ImRpZDpleDpzIn0sImlzc3VlciI6ImRpZDpleDppc3MiLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIl19fQ.mhBId\nCiUrbUbwpkgWf69LfxSGv0c9oyF69P5ovI8_LxUh2GQ8dhZm8hHBuPAbN4tYa4dirSNBBGC2VG4Sp6zew")]  // sig-nl
    [InlineData("jwtvc", "ok ERR ERR", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJma\r\nWxsZXIiOiJmIiwiaXNzIjoiZGlkOmV4OmlzcyIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiJdLCJjcmVkZW50aWFsU3ViamVjdCI6eyJpZCI6ImRpZDpleDpzIn0sImlzc3VlciI6ImRpZDpleDppc3MiLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIl19fQ\n.gGFtT0CmzbsKfJngaiobu78q-BLjSiauNBF5DyyB1vU3GqgdaJyiAOCx0lcq1SmSYQZlUpkbLz-4jCesQh30Mw")]  // pld-crlf
    [InlineData("jwtvc", "ERR ERR ERR", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJmaWxsZXIiOiJmIiwiaXNzIjoiZGlkOmV4OmlzcyIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiJdLCJjcmVkZW50aWFsU3ViamVjdCI6eyJpZCI6ImRpZDpleDpzIn0sImlzc3VlciI6ImRpZDpleDppc3MiLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIl19fQ.mhBIdCiUrbUbwpkgWf69LfxSGv0c9oyF69P5ovI8_LxUh2GQ8dhZm8hHBuPAbN4tYa4dirSNBBGC2VG4Sp6zew=")]  // sig-pad
    [InlineData("josevc", "ok ok ok", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJ2Yytqd3QifQ.eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiXSwiY3JlZGVudGlhbFN1YmplY3QiOnsiaWQiOiJkaWQ6ZXg6cyJ9LCJmaWxsZXIiOiIiLCJpc3N1ZXIiOiJkaWQ6ZXg6aXNzIiwidHlwZSI6WyJWZXJpZmlhYmxlQ3JlZGVudGlhbCJdfQ.S4NZjRKQm0mC_WDpuRKiYiT9iUSaOyhP6htA1S5HGrNKS-J2dMFMrGn1q22PvJvJYYmuMUk2SkaWYJ5J7EQviR")]  // sig-bits
    [InlineData("josevc", "ok ok ok", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJ2Yytqd3QifQ.eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiXSwiY3JlZGVudGlhbFN1YmplY3QiOnsiaWQiOiJkaWQ6ZXg6cyJ9LCJmaWxsZXIiOiIiLCJpc3N1ZXIiOiJkaWQ6ZXg6aXNzIiwidHlwZSI6WyJWZXJpZmlhYmxlQ3JlZGVudGlhbCJdfR.dEQnG3jxoUuBQBeaPSGUItu_vwRXgZgLLKQWW6OSNJBo7dPvxBpYM-ffHW16q6okWSi7LIzj4wSJNQ3JyUOeJA")]  // pld-bits
    [InlineData("josevc", "ok ERR ERR", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJ2Yytqd3QifQ.eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiXSwiY3JlZGVudGlhbFN1YmplY3QiOnsiaWQiOiJkaWQ6ZXg6cyJ9LCJmaWxsZXIiOiIiLCJpc3N1ZXIiOiJkaWQ6ZXg6aXNzIiwidHlwZSI6WyJWZXJpZmlhYmxlQ3JlZGVudGlhbCJdfQ.S4NZj\nRKQm0mC_WDpuRKiYiT9iUSaOyhP6htA1S5HGrNKS-J2dMFMrGn1q22PvJvJYYmuMUk2SkaWYJ5J7EQviQ")]  // sig-nl
    [InlineData("jwtvp", "ok", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJmaWxsZXIiOiJmIiwiaXNzIjoiZGlkOmV4OmlzcyIsInZwIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiJdLCJob2xkZXIiOiJkaWQ6ZXg6aXNzIiwidHlwZSI6WyJWZXJpZmlhYmxlUHJlc2VudGF0aW9uIl19fQ.PZ8Y2kry7NYkM_z_WvP7N_PMxOzOnisU-bcZdGsWkIYsAdFz5VmZAQFV-knUQ2QU6SZif-qkQTvmWf8yV1tQqh")]  // sig-bits
    [InlineData("jwtvp", "ERR", "eyJhbGciOiJFUzI1NksiLCJmaWxsZXIiOiJmZiIsImtpZCI6ImRpZDpleDppc3Mja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJma\nWxsZXIiOiJmIiwiaXNzIjoiZGlkOmV4OmlzcyIsInZwIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiJdLCJob2xkZXIiOiJkaWQ6ZXg6aXNzIiwidHlwZSI6WyJWZXJpZmlhYmxlUHJlc2VudGF0aW9uIl19fQ.spDPByEg9VOMcKsrAGTagiLtgtOjcCAnCQjqSzBTi3dsIh5uoZCpsRgTBQhX_M0Bqqt1ywUz4zAAzAMEozGHUA")]  // pld-nl
    public void Tokens(string kind, string go, string token)
    {
        static string Run(Action a) => Record.Exception(a) == null ? "ok" : "ERR";
        var raw = Encoding.UTF8.GetBytes(token);
        CredentialOpt[] opts = [CredentialOpts.WithVerifyProof(), CredentialOpts.WithResolver(Resolver)];
        var got = kind == "jwtvp"
            ? Run(() => Presentation.ParsePresentation(raw, PresentationOpts.WithVerifyProof(), PresentationOpts.WithResolver(Resolver)))
            : string.Join(" ",
                Run(() => JwtVerifier.Verify(token, Resolver)),
                Run(() => Pila.CredentialSdk.DidComm.Credential.Vc.Credential.ParseCredential(raw, opts)),
                kind == "jwtvc" ? Run(() => JwtCredential.ParseJwtCredential(token, opts)) : Run(() => JoseCredential.ParseJoseCredential(token, opts)));
        Assert.Equal(go, got);
    }

    [Theory]
    [InlineData(true, "WyJzYWx0IiwibmFtZSIsInYiXR", "H4sIAAAAAAAA_2JiYGBgAAQAAP__faTivAUAAAB")]  // bits
    [InlineData(true, "WyJzY\r\nWx0IiwibmFtZSIsInYiXQ\n", "H4sIA\r\nAAAAAAA_2JiYGBgAAQAAP__faTivAUAAAA\n")]  // crlf
    [InlineData(false, "WyJzYWx0IiwibmFtZSIsInYiXQ=", "H4sIAAAAAAAA_2JiYGBgAAQAAP__faTivAUAAAA=")]  // pad
    [InlineData(false, "WyJzY Wx0IiwibmFtZSIsInYiXQ", "H4sIA AAAAAAA_2JiYGBgAAQAAP__faTivAUAAAA")]  // space
    public void DisclosuresAndLists(bool ok, string disclosure, string list)
    {
        Assert.Equal(ok, Record.Exception(() => SdJwtLib.DecodeDisclosures(new[] { disclosure })) == null);
        Assert.Equal(ok, Record.Exception(() => Gzip.DecompressFromBase64Url(list)) == null);
    }

    [Theory]
    [InlineData("{\"ciphertext\":\"zKx31iYegS089j3feh\",\"iv\":\"1n3qQj7uubJTeVMr\",\"tag\":\"pRpaNh95bf4D8BLDYYR9oA\"}")]  // ciphertext-bits
    [InlineData("{\"ciphertext\":\"zKx31iYegS089j3feg\",\"iv\":\"1n3qQj7uubJTeVMr\",\"tag\":\"pRpaNh95bf4D8BLDYYR9oB\"}")]  // tag-bits
    [InlineData("{\"ciphertext\":\"zKx31iYegS089j3feg\",\"iv\":\"1n3qQ\\r\\nj7uubJTeVMr\\n\",\"tag\":\"pRpaNh95bf4D8BLDYYR9oA\"}")]  // iv-crlf
    public void JweParts(string jwe) => Assert.Equal("hello didcomm", Decryptor.DecryptJwe(jwe, new byte[32]));
}
