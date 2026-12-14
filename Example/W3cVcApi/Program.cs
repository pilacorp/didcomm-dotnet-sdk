// Minimal VC API server for w3c/vc-di-ecdsa-test-suite (Go credential/examples/w3c-vc-api).
//
//   POST /credentials/issue   {credential, options.mandatoryPointers}           -> 201 {verifiableCredential}
//   POST /credentials/derive  {verifiableCredential, options.selectivePointers} -> 200 {verifiableCredential}
//   POST /credentials/verify  {verifiableCredential}                            -> 200 / 400
//
// Environment: CRYPTOSUITE (ecdsa-sd-2023, the default, or ecdsa-rdfc-2019), PORT (8080),
// ISSUER_P256_HEX (else a key is generated at start).
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;

const string Sd = "ecdsa-sd-2023";
const string Rdfc = "ecdsa-rdfc-2019";

var suite = Environment.GetEnvironmentVariable("CRYPTOSUITE") is { Length: > 0 } s ? s : Sd;
if (suite is not (Sd or Rdfc))
{
    Console.Error.WriteLine($"CRYPTOSUITE must be \"{Sd}\" or \"{Rdfc}\", got \"{suite}\"");
    return 1;
}
var port = Environment.GetEnvironmentVariable("PORT") is { Length: > 0 } p ? p : "8080";
var keyHex = Environment.GetEnvironmentVariable("ISSUER_P256_HEX");
if (string.IsNullOrEmpty(keyHex))
{
    using var generated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    keyHex = Convert.ToHexString(generated.ExportParameters(true).D!);
}
var signer = P256Provider.FromHex(keyHex);
var multibase = Multikey.Encode(signer.PublicKey!);
var issuer = "did:key:" + multibase;
var didKeys = new DidKeyResolver();
var resolver = CredentialOpts.WithResolver(didKeys);
CredentialOpt[] signing = [CredentialOpts.WithVerificationMethodKey($"{issuer}#{multibase}"), resolver];

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = 1 << 20);
builder.Logging.SetMinimumLevel(LogLevel.Warning);
var app = builder.Build();

app.Map("/credentials/issue", (HttpRequest request) => Handle(request, StatusCodes.Status201Created, body =>
{
    var raw = Member(body, "credential");
    if (suite == Rdfc)
    {
        var credential = JsonCredential.ParseJsonCredential(raw);
        credential.AddProofByProvider(signer, signing);
        return new { verifiableCredential = credential.Serialize() };
    }
    var sd = EcdsaSdCredential.ParseEcdsaSdCredential(raw);
    sd.AddProofByProvider(signer, Pointers(body, "mandatoryPointers"), signing);
    return new { verifiableCredential = sd.Serialize() };
}));

app.Map("/credentials/derive", (HttpRequest request) => Handle(request, StatusCodes.Status200OK, body =>
{
    if (suite != Sd)
    {
        throw new InvalidOperationException($"derive requires a selective-disclosure cryptosuite; this server issues {suite}");
    }
    var derived = EcdsaSdCredential.ParseEcdsaSdCredential(Member(body, "verifiableCredential"))
        .Derive(Pointers(body, "selectivePointers"));
    return new { verifiableCredential = derived.Serialize() };
}));

// PROOF ONLY, for the conformance suite: its test vectors name an https issuer and sign with a did:key. A real service
// must call JsonCredential.Verify, which also requires a proof by the issuer. VerifyProof dispatches on each proof's
// own cryptosuite, so one endpoint serves both.
app.Map("/credentials/verify", (HttpRequest request) => Handle(request, StatusCodes.Status200OK, body =>
{
    var raw = Member(body, "verifiableCredential");
    JsonCredential.ParseJsonCredential(raw); // the required credential properties
    if (!JsonSerializer.Deserialize<JsonMap>(raw)!.VerifyProof(didKeys))
    {
        throw new InvalidOperationException("invalid proof");
    }
    return new { checks = new[] { "proof" }, verified = true };
}));

Console.WriteLine($"cryptosuite    : {suite}");
Console.WriteLine($"issuer did:key : {issuer}");
Console.WriteLine($"listening on http://localhost:{port}");
app.Run($"http://localhost:{port}");
return 0;

static async Task<IResult> Handle(HttpRequest request, int success, Func<JsonElement, object> action)
{
    try
    {
        using var body = await JsonDocument.ParseAsync(request.Body);
        return Results.Json(action(body.RootElement), statusCode: success);
    }
    catch (Exception e) // every failure, a body over 1 MiB included, is the caller's 400
    {
        return Results.Json(new { errors = new[] { e.Message } }, statusCode: StatusCodes.Status400BadRequest);
    }
}

static byte[] Member(JsonElement body, string name) =>
    body.ValueKind == JsonValueKind.Object && body.TryGetProperty(name, out var value)
        ? Encoding.UTF8.GetBytes(value.GetRawText())
        : throw new ArgumentException($"{name} is required");

static string[] Pointers(JsonElement body, string name) =>
    body.TryGetProperty("options", out var options) && options.ValueKind == JsonValueKind.Object
    && options.TryGetProperty(name, out var list) && list.ValueKind != JsonValueKind.Null
        ? list.Deserialize<string[]>()!
        : [];

// Resolves any P-256 did:key to a document with its one key, so no external resolver is needed.
internal sealed class DidKeyResolver : IDidDocumentResolver
{
    public DidDocument ResolveDocument(string did)
    {
        if (!did.StartsWith("did:key:", StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"did:key: not a did:key: \"{did}\"");
        }
        var key = did["did:key:".Length..].Split('#')[0];
        var id = "did:key:" + key;
        return VerificationMethodBuilder.NewDidDocument(
            id, VerificationMethodBuilder.NewP256Vm(id, key, Multikey.PublicKeyFromMultibase(key)));
    }
}
