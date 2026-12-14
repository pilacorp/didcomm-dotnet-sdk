# Pila Credential SDK - DIDComm .NET

[![.NET](https://img.shields.io/badge/.NET-8.0-blue.svg)](https://dotnet.microsoft.com/download)
![License](https://img.shields.io/badge/License-MIT-green.svg)
[![NuGet](https://img.shields.io/nuget/v/Pila.CredentialSdk.DidComm.svg)](https://www.nuget.org/packages/Pila.CredentialSdk.DidComm)

Thư viện .NET để mã hóa và giải mã DIDComm messages với tương thích hoàn toàn với Go implementation.

## Tính năng

- **ECDH Key Agreement** - secp256k1 curve với BouncyCastle
- **AES-GCM Encryption** - 256-bit key với 16-byte authentication tag
- **JWE Support** - JSON Web Encryption format đầy đủ
- **Verifiable Credentials / Presentations** - Tạo và verify VC/VP (JSON-LD, JWT) qua `JsonCredential` / `JsonPresentation`
- **DIDComm Compatible** - Tương thích 100% với Go implementation
- **Cross-platform** - Windows, macOS, Linux

## Yêu cầu hệ thống

- .NET 8.0+
- Windows, macOS, hoặc Linux

## Cài đặt

### NuGet Package

```bash
dotnet add package Pila.CredentialSdk.DidComm
```

### Từ source code

```bash
git clone https://github.com/pilacorp/didcomm-dotnet-sdk.git
cd didcomm-dotnet-sdk
dotnet restore
dotnet build
```

## Sử dụng

### ECDH Key Agreement

```csharp
using System.Text;
using Pila.CredentialSdk.DidComm;
using Pila.CredentialSdk.DidComm.Credential.Vp;

// Khóa công khai của người gửi
var senderPublicKey = "038c551307177dd8c2f54612f08c7c040073ebb0154bb61bcd4d02f376d4ce93b2";

// Khóa riêng của người nhận
var receiverPrivateKey = "0fc5abedcb46e4b63d2febc13cb308f0bbdcff7bc27e9621d18977cc6fa1713d";

// Tạo shared key từ ECDH
var sharedKey = Ecdh.GetFromKeys(senderPublicKey, receiverPrivateKey);
Console.WriteLine($"Shared key: {Convert.ToHexString(sharedKey)}");
```

### Giải mã JWE Message

```csharp
// JWE string từ người gửi
var jweString = @"{
    ""protected"": ""eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTI1NkdDTSIsImNydiI6InNlY3AyNTZrMSIsInR5cCI6ImFwcGxpY2F0aW9uL2RpZGNvbW0tZW5jcnlwdGVkK2pzb24ifQ"",
    ""iv"": ""F6LKez3uqddZye7W"",
    ""ciphertext"": ""KL4_kaLdZn30HMDxQpv40Csj6vBIn3LSQ4j1MmTAsi9DZOsG6ASBqPsHuj-Cvv-dAwQTTEWnopW72XSx6XbCdqNcW_SnYlz3MEX9vfy1PRK9sow2lMi8uS9XbU84iR0kXrWN364l7yIWoS_bckd_EqwEz0JDB2KkZDDj7C3YBmBUByNtH-NzO7ov5cC8f8EFoZcUMFpcCDaH1rOGqFGYBXtS17jtRJ0ZriZk7pqJNRWo3ezdQJoWxskUjGOcY15jiYpUTGHhEX4NPhnJJGzAlo38BvHdS-x0NU5WPjuTOSvsgwO6AHSkHl-FwaHU8gHt4MqHHMy5fMlRD45ZibJHXUFhzMBNdQibdvdoNYUriShYZlpvl0A71mZNF-coaPUS2Jqm67msYP2WbEwd9H5qLNlwumOh4YJcw_V8yIs9WI32Uf9zQ_wwgrQU9p82xo9Wy0JDzd8inww88E3prSfu-YNNovlC6Lwm5dVsWWhRYqBUa9K_yLaEbr2ZfyxcBuoq6kFIaOFnEDNtnAs_oX4evYHsd04e8irq1R5-iKSgcgoTCKkEHNmNzHm7tZH3bYFxbqShqKUojaHZEhs8l4zu0guO4TKcnqJVhmC8V6oyKZoz_na4ej3uc1ECLEgvFWRbmn2b644Zzi87jAdnEvgOGl3EoUs-rY77hUoAOjYqU2UXP9a76TbREB6ZBEjUzj4C0XkOJ857lbeSv4ZDDMuKLIW9Oeb_Y68C8nlwC0c0SZM9JRPziB1c5v2OrlZi6Li6uZBZTamgAE-E21vtmqAfWhnvz4SBMkGyN646Xl_NPN0NlAdamekJKemTafneaEbJ4l25QRzca_3m_Lwqe9wrCgZ5LGL66tp19gFXomLm57K6SdrjcnOKgpsMSWKo1V3yUihLUwgl1qElexLVCVA0CIH738OaZQQ19jWzDhRwMEyXAxHD8TCCW1tgWZhtXY58e-QaTB0tMxWnsvEjHGD_WZMgCCs1wYciJVOsJsMIP1lUZ2vP9CYBUIW5F8F6s_Hgq3IWcDrch1tOqGvxxG4OLV_VKvY9L1mqlXwAkbFa6R2qM23R8Z9u9ZjLxQ4Eg5XiH6ypci2TGIcXIMjKF0e97leOv4Nud1yywCPuXmJdhCyfUX2UpiitSeAmbepoHVUjB_FOVFtejGSR0E_pFUxV1Ke2Dd_N0Epk4f9l3e83EkJ7C9HL_M7pB0lM9k62qwN0JNBDhNZlScpMLsMZWfTyavhfUZq0BWaIWutDQnV5eBsTCpQVuwJKGT8-PMrwAA3zjubf0H4NDzLsl58dMMfeCx2WPq5LRQ9des37prIYStv2ntsPVpQ9NS7F2IOujJW1qUnDVBcKQwYT9O7TuT6TcLer4J3qtK-UozYNhIG5YyVQ_rtEPs8VHU5fYS0Auw3pQkyfG2ZFFFTx1xPFiAqXa35dMmikyQsOgF3Hw1gmNhlduYNW5vQsHkDJpan-kr211YVh_A2vsI3ZtsrD_UV6S_skOky0hijCth6A8Mb_xILcjzfymq1tOSHnoUJ_cV8re6Ee22QOhMB5BbUSYrzfwC-nY1NV75keB3cUx4yC-IC6KPjixddD6NUyIqteHtu3WIJ7naVKp7CXf_hA7iqBSSA6Rq-XJFddocn3Vt98idzHUNPE6XrXhnz2mpJ3oZkFnzowhklS6Icxs5Llf7kNVGmjACP4IUQEtwj2CohtrNfvc-bT5l2craPMSOtGHfJjXZ8cKRgZP_I7QjJhRJtrmR3JAZyKTUHvYTClYIdsa7FXvbodiNWG6va6YtFEFr_Qcd7B_mS_s5DbROYmWY_SUq0OrT984nuzHzE1hQ_XfpRkIcexu7KOu56oRdRP3Tg9WLcaI0AFq5O9GdP09uqPmFOh0lriavmTZtTBtkV4CD72cecxKmC5nuzwH6gZbOuRNck45uRY1YK8VwklMtmd2x_zGmFujXS3c6HFvMTXfUEFkkZ13WsZTKmiA6MwkAMya57uyNeZFmSUfle6JgCBWJ9Jgu4-d5xnVyziREWxo3RCEjcabGvsW2ox6Bk5Vlz9mvYGP3_rxuIeMni4HQmAB7sONQUSOiuJ6u595c7bU4UhqUJIt9SF9PW8CyPjtZsykWUFaxEyWw-IVNqgSM1lIob0Ikz6lh-3zLLYCS2OrxYDvTVEVIYlcGHf0JlLfrq3ayA09xfK6vQt0TBeJyjIYNd54pyoRZfhRntqESP_fTei83FozYTbZMrEUrQKxwaKx7WSQYCbiHCiKlorxYMN8KzyB0SOyYYxx4vmuu9MT3kZhBIMpZsSP7EgzfFzyBEZuX2EB9aAO6xyrhHKowKxy6YV4wH7Sr4mtDs_5HTKX0tJl29Ms8CgNTNU5eNkl_R4Zz_yiHDXTRz3u3P0Hl3NVtpv8jm8WR4AlN8c6alKknVIwabubdSqWM3zvDP1Iuv14bXrYTKDKYvaBKLZkvxw25NnidmZEf2taqJxdOmOpwYnFulA9qkexseA39r1WR2J-uOoy2Bxr9MNYCigV5ZMs1MFuQiv8geMQNMM7y1xq5VwPUNfZVsWx90nISyh-G-8m30w_tPSs8Br1fufl9dKVgBR0pBhzTbX4W0UfV5nPRyGYPcp-RICdzmEafA_yU_tIsgY2Bj3DSMLE0m8YR723IQBYOV_YXqupzRLrU6ehBQlP8IdFiUGujxbV6zyhoAK0u8bLOyT8-N4zruxXXAEWZPfi4qEBTQkJ63giO5Mu5kc-iWJiyFJVWB-yZV_tZOnDVw2Q45x_I1oWkfI8PfUH0plkl8dIqAGH7uLPYfM1foJ3v2Pg9E94RZv0HqgqrjDJcnZRdron6mq6gwa9bQnBCguuXNfpTKUcHmsJLzP3UZLY6hrhlIAygdeQmoe5y1wd7a77NdcyE4MWRs9VeV2zgD7j2wzjJFjDkxSv6Bb1BUjd3GJoErSOEhgIt0BxI4RQ3J_yVeznb9XUPUC9_4CIXLW237LmXlwqLv7Ks5OdSKa82Ca-7anbvixOmJE0WJItmz0cPhMB1OL2XunYcairTr51fMq5kjH2d7ABhyzdtbCsaxUcmzPm7N8Ci57NUe46zjUTdyThFHIswWpC0_Vf-288CjXFsOmLQeiTWHhGIOFllGSWQI9z9YNG2iaDLrU51FEVyCHrND5hkoxetsxAXAMggyf4arVEyY9RTiHCjexs-a-nbkxSykJ_BE4DrTcHWZaCN6MFiYXfvclcPxpdwsE9_--3a5a2w2E7YJMiEF4-RBGWhhCaK9iYozzLcLnt2fii7FgDfGrvKOtAgh-J02_kZ_y7HeV465OJcl5eEsT6blZ8kO3Y052E5ykODc_Ql2-BD8Y_jsA9EiZHrTFucnye1DOO3aCfUwaS4z6IBTOnJmJnri9twC3uo6qOvh1OCeUl7uxXB5ohSJIV5nT3mpMhArHevGLDjb_dXYT9tOnfStAkVqh8v0GKp5H5Z_CZlZWtgnuXmzptTD02boJ9vmb0G6B65fiChH-W3Bv8sBeuI2mGyw-q-AhngPit-_qfDMq1szjYRbGza70x9EGVv3Z6Dh3rbpV9V-7gzoeYcEqNcgoUILFyAcAEkgOv6x0cZNmIAB3dn84dJvFefulyPyBywGWFjwqI9lPQKhn4rsbSIXSpNTOEWeA_GYnXqeTwmT-us0m1M_VfVFlmr8-l8wrHZbqTYLZ2wIX4P9TGyyCX58rBaXxo-tOMopydx7S7c4j32osrqo3F8L2yM-jiJ8jM62f7QvJe6L4Trz5b17LzGrG8v2NshxQkKl87Zvxwlzs-JAkXUbJul1V210FrS2cK5IJy_5f84J87tDO4RDL24snph_Dr4PHpuY7WRtWAX1IAeXRb3SXZQItF2AU21YsG7Up_b6scfOIajtdHqzkTz0uXwKC8Nx2lSEdrW2tNH-MgIqH_7B2bAmyQ2FpqR2niOrvPVxwhssfIf_56R5VcGh0GJqaQvtuFhheGiNG21uh5Rh3qIE5f3DO13gx1eiDjltb9sBxYJw9tjD8Fe8OkQOZ7AcPSYjWCvB6WtquUvpmKm8vs9u72RT23FQj-MQbSR7WIuwRGKw2XZK0g78Mp9FM10FcAQ1yGdU_SaI5_tqhzeKOVMQfS9MjhAOOT9hfO4V0sLMlbAi6OCqyywlvTXIhu9P1ql3dZXCsu6zwTEuTgeA4KOONisAVRpWQFH864oimAHFpMp7w13EP09ju2Ldm7Af59wzHBOySUnb3yEIGbACPhQhdtxn836zQqQjpL8h17MFJM_C1C1fKUdU4Vjfy4kFloU9OcmvqgoqNnG19CTXreZ4hhz9DYOOLtxaeDC73un8x640AxFAojX78zfAdNN-RMJ6JA5sAIfxsiVi3C1Lxdm-b5kmhhRuisDeTYfpmTEjUCoO4Q4MR2ZXE1RXP7PBoNil1GUK6-UQ"",
    ""tag"": ""sX_egO0aE1DJHYrPSXrX8Q""
}";

// Giải mã message
var decrypted = Decryptor.DecryptJwe(jweString, sharedKey);
Console.WriteLine($"Decrypted: {decrypted}");

// Verify VP: proof của VP và proof của từng VC nhúng, khóa lấy từ DID document của issuer/holder.
// Verify ném InvalidOperationException khi proof không hợp lệ.
var vp = JsonPresentation.ParseJsonPresentation(Encoding.UTF8.GetBytes(decrypted));
vp.Verify(PresentationOpts.WithVCValidation());
```

## Chạy Example

Example là project console riêng (`Example/Example.csproj`) tham chiếu thư viện; khóa được sinh lúc chạy.

```bash
cd didcomm-dotnet-sdk
dotnet run --project Example/Example.csproj
```

## Example Output

```
JWE: {
  "protected": "...",
  "iv": "...",
  "ciphertext": "...",
  "tag": "..."
}
Decrypted: {"type":"VerifiablePresentation"}
```

## Bảo mật: mặc định giống Go SDK

SDK hành xử như `go-credential-sdk`, nên mặc định **không** chặn một số thứ. URL của status list và schema nằm trong
credential, vì vậy khi xác minh credential từ bên ngoài, hãy bật các tùy chọn chặt:

```csharp
var strictStatus = new StatusListClient(allowPrivateHosts: false) { RequireData = true, MaxResponseBytes = 1 << 20 };
credential.Verify(
    CredentialOpts.WithResolver(new VerificationMethodResolver(didServiceUrl, allowPrivateHosts: false)),
    CredentialOpts.WithCheckRevocation(),
    CredentialOpts.WithStatusListClient(strictStatus),
    CredentialOpts.WithSchemaValidation(),
    CredentialOpts.WithSchemaLoader(id => trustedSchemas[id]));
```

- `WithCheckRevocation()`: không có tùy chọn này thì không kiểm tra thu hồi và `strictStatus` không bao giờ được gọi.
- `allowPrivateHosts: false`: không gọi địa chỉ nội bộ / loopback. Địa chỉ được kiểm tra ngay tại chỗ kết nối (không bị DNS rebinding, không đi qua proxy từ biến môi trường) và mọi lần redirect. Nếu truyền `httpClient` riêng thì client đó phải tự làm như vậy (`ResolverGuard.CreateGuardedHandler(false)`), và client tự theo redirect sẽ bị từ chối.
- `WithSchemaValidation()`: không có tùy chọn này thì schema không được kiểm tra, `WithSchemaLoader` đứng một mình không có tác dụng.
- `RequireData = true`: phản hồi status list thiếu `data` là lỗi (mặc định coi là chưa bị thu hồi).
- `WithSchemaLoader`: (cùng `WithSchemaValidation()`) không đọc file hay URL tùy ý do credential chỉ định.
- `WithSchemaRefsPublicOnly()`: (cùng `WithSchemaLoader`) `$ref` bên trong schema do loader trả về chỉ được đọc từ http(s) công khai. Không có tùy chọn này, `$ref` đó được đọc như Go: bất kỳ host nào hoặc file.
- Giới hạn tải về (DID document, status list, schema) mặc định không có, như Go. Đặt `MaxResponseBytes` / `MaxListBytes` (resolver, status client) hoặc `CredentialSchemaValidator.MaxSchemaBytes` nếu cần giới hạn.
- `Ecdh.GetFromKeys(..., refuseZeroKey: true)`: từ chối private key cho ra shared secret toàn số 0.

## Ví dụ xử lý Verifiable Credential

Đoạn mã dưới đây minh họa: parse VC dạng JSON, parse VC dạng JWT, và tạo VC JSON/JWT rồi ký bằng khóa riêng. (Schema chỉ được kiểm tra khi bật `CredentialOpts.WithSchemaValidation()`; khi đó, mặc định schema được tải theo `credentialSchema.id` (URL hoặc `file://`), giống Go SDK; dùng `WithSchemaLoader` nếu credential đến từ bên ngoài.)

```csharp
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Vc;

CredentialConfig.Init("https://auth-dev.pila.vn/api/v1/did");

// Parse + verify JSON VC
var rawJsonVc = /* JSON VC string */;
var jsonVc = Credential.ParseCredential(Encoding.UTF8.GetBytes(rawJsonVc));
jsonVc.Verify();

// Parse + verify JWT VC
var rawJwtVc = /* JWT VC string */;
var jwtVc = Credential.ParseCredential(Encoding.UTF8.GetBytes(rawJwtVc));
jwtVc.Verify();

// Create JSON VC and add proof
var contents = new CredentialContents
{
    Context = new List<object>
    {
        "https://www.w3.org/ns/credentials/v2",
        "https://www.w3.org/ns/credentials/examples/v2"
    },
    Types = new List<string> { "VerifiableCredential" },
    Issuer = "did:example:issuer",
    Subject = new List<Subject>
    {
        new Subject
        {
            Id = "did:example:subject1",
            CustomFields = new Dictionary<string, object>
            {
                ["name"] = "Alice",
                ["age"] = 10,
                ["salary"] = 50000
            }
        }
    }
};

// Khóa P-256 của issuer; DID document của issuer phải công bố public key tương ứng.
// Không có network (test): truyền CredentialOpts.WithResolver(new StaticDidResolver(...)) vào mọi lời gọi.
var signer = P256Provider.FromHex("<private key hex>");

var createdJsonVc = JsonCredential.NewJsonCredential(contents);
createdJsonVc.AddProofByProvider(signer);
createdJsonVc.Verify();

// Create JWT VC and add proof
var createdJwtVc = JwtCredential.NewJwtCredential(contents);
createdJwtVc.AddProofByProvider(signer);
createdJwtVc.Verify();

// Lưu ý: AddProof(hex) nghĩa là P-256 với JSON-LD nhưng secp256k1 với JWT (giống Go SDK).
```

## API Reference

### Ecdh.GetFromKeys(senderPubHex, receiverPrivHex)

Tạo shared key từ ECDH key agreement với secp256k1 curve.

**Parameters:**

- `senderPubHex` (string): Khóa công khai của người gửi (hex string)
- `receiverPrivHex` (string): Khóa riêng của người nhận (hex string)

**Returns:** `byte[]` - Shared key 32 bytes

**Example:**

```csharp
var sharedKey = Ecdh.GetFromKeys(senderPublicKey, receiverPrivateKey);
```

### Decryptor.DecryptJwe(jweString, sharedKey)

Giải mã JWE string thành plaintext sử dụng AES-GCM.

**Parameters:**

- `jweString` (string): JWE JSON string
- `sharedKey` (byte[]): Shared key từ ECDH

**Returns:** `string` - Decrypted plaintext, đọc như UTF-8. Byte không phải UTF-8 được thay bằng U+FFFD (Go trả nguyên byte); payload có thể là nhị phân thì dùng `Decryptor.DecryptJweBytes(jweString, sharedKey)` (trả `byte[]`).

**Example:**

```csharp
var decrypted = Decryptor.DecryptJwe(jweString, sharedKey);
```

### JsonPresentation.Verify / JsonCredential.Verify

Verify proof của VP/VC (JSON-LD). Khóa không do caller truyền vào: nó được lấy từ `verificationMethod` của proof trong DID document của issuer/holder, nên một proof không thể "tự chứng minh" bằng khóa tùy ý. Ném `InvalidOperationException` khi proof không hợp lệ.

**Options thường dùng:**

- `PresentationOpts.WithVCValidation()` - verify thêm từng VC nhúng trong VP
- `PresentationOpts.WithResolver(resolver)` / `CredentialOpts.WithResolver(resolver)` - dùng `IDidDocumentResolver` của bạn (không gọi mạng)
- `PresentationOpts.WithExpectedChallenge(challenge)` / `WithExpectedDomain(domain)` - chống replay

**Example:**

```csharp
// Verify VP và các VC nhúng
var vp = JsonPresentation.ParseJsonPresentation(Encoding.UTF8.GetBytes(decrypted));
vp.Verify(PresentationOpts.WithVCValidation());

// Verify một VC
var vc = JsonCredential.ParseJsonCredential(Encoding.UTF8.GetBytes(vcJson));
vc.Verify();
```

### Complete DIDComm Flow

```csharp
// 1. Generate shared key from ECDH
var sharedKey = Ecdh.GetFromKeys(senderPublicKey, receiverPrivateKey);

// 2. Decrypt JWE message
var decrypted = Decryptor.DecryptJwe(jweString, sharedKey);

// 3. Verify VP (throws if any proof is invalid)
var vp = JsonPresentation.ParseJsonPresentation(Encoding.UTF8.GetBytes(decrypted));
vp.Verify(PresentationOpts.WithVCValidation());
// Process the verified VP
```

## Implementation Details

| Component              | Technology               | Details                                                     |
| ---------------------- | ------------------------ | ----------------------------------------------------------- |
| **ECDH**               | BouncyCastle + secp256k1 | Key agreement với secp256k1 curve                           |
| **Encryption**         | AES-GCM                  | 256-bit key với 16-byte authentication tag                  |
| **Format**             | JWE                      | JSON Web Encryption standard                                |
| **Proof Verification** | JsonCredential / JsonPresentation | Khóa lấy từ DID document qua `verificationMethod`  |
| **JSON-LD contexts**   | Embedded resources       | Các W3C context được nhúng trong assembly, không đọc từ đĩa |
| **Compatibility**      | Go Implementation        | Tương thích với go-credential-sdk                           |

## Dependencies

- **.NET 8.0+**
- **BouncyCastle.Cryptography** (2.6.2) - ECDH và cryptographic operations
- **Newtonsoft.Json** (13.0.4) - JSON parsing
- **System.Security.Cryptography.Algorithms** (4.3.1) - AES-GCM support

## Performance & Best Practices

### Performance Metrics

| Operation                 | Typical Time | Memory Usage |
| ------------------------- | ------------ | ------------ |
| ECDH Key Agreement        | ~2ms         | ~1KB         |
| AES-GCM Decryption        | ~1ms         | ~2KB         |

### Best Practices

```csharp
// Good: Reuse shared key for multiple operations
var sharedKey = Ecdh.GetFromKeys(senderPublicKey, receiverPrivateKey);
var decrypted1 = Decryptor.DecryptJwe(jwe1, sharedKey);
var decrypted2 = Decryptor.DecryptJwe(jwe2, sharedKey);

// Good: Validate keys before processing
if (string.IsNullOrEmpty(senderPublicKey) || senderPublicKey.Length != 66)
    throw new ArgumentException("Invalid sender public key");

// Good: Handle verification failures properly
try
{
    JsonPresentation.ParseJsonPresentation(Encoding.UTF8.GetBytes(decrypted)).Verify(PresentationOpts.WithVCValidation());
}
catch (InvalidOperationException)
{
    // Log security event
    Console.WriteLine("Security Alert: Invalid VP proof");
    return;
}
```

### Security Recommendations

- **Always verify signatures** before processing VP content
- **Validate public keys** before ECDH operations
- **Use secure key storage** for private keys
- **Log security events** for audit trails
- **Implement key rotation** for long-term security

## Error Handling

### Common Issues

| Error                                            | Cause              | Solution                            |
| ------------------------------------------------ | ------------------ | ----------------------------------- |
| `failed to parse sender public key` / `failed to decode receiver private key` | `Ecdh.GetFromKeys` (`InvalidOperationException`): key is not valid hex or not a 33/65-byte public key | Ensure keys are valid hex strings |
| `CryptographicException` (e.g. `decryption failed: iv must be 12 bytes`, or the authentication tag does not match) | `DecryptJwe`: malformed JWE or wrong shared key | Verify ECDH key agreement |
| `invalid proof` / `Proof verification failed`    | Invalid proof      | Check the VP/VC and the signer's DID document |

### Troubleshooting

```csharp
try
{
    var sharedKey = Ecdh.GetFromKeys(senderPublicKey, receiverPrivateKey);
    var decrypted = Decryptor.DecryptJwe(jweString, sharedKey);
    JsonPresentation.ParseJsonPresentation(Encoding.UTF8.GetBytes(decrypted)).Verify(PresentationOpts.WithVCValidation());
}
catch (Exception ex)
{
    Console.WriteLine($"Error: {ex.Message}");
}
```

## Contributing

1. Fork repository
2. Tạo feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to branch (`git push origin feature/AmazingFeature`)
5. Tạo Pull Request

## License

MIT License.

## Links

- [DIDComm Specification](https://identity.foundation/didcomm-messaging/spec/)
- [JWE RFC 7516](https://tools.ietf.org/html/rfc7516)
- [secp256k1 Curve](https://en.bitcoin.it/wiki/Secp256k1)
- [W3C Verifiable Credentials](https://www.w3.org/TR/vc-data-model/)
