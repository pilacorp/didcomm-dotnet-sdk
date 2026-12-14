# Go credential-sdk parity (.NET)

Reference: `go-credential-sdk` **v1.14.1** and its parity documents, plus the later Go `main` fixes (#184, #190, #236 and
the digitalcredential `iat` and `didresolver` additions; up to `efc0bc9`). W3C render methods are not ported. The owner's rule (2026-12-08): behave like the
Go SDK in every case. Per-case results are in [`parity/`](parity/), one line per case ID.

| # | Module | Same | Differs | Unverified | N/A |
|---|--------|-----:|--------:|-----------:|----:|
| 1 | Verifiable Credentials | 260 | 0 | 0 | 4 |
| 2 | Verifiable Presentations | 182 | 0 | 0 | 0 |
| 3 | Common support | 209 | 0 | 0 | 0 |
| 4 | Proofs and canonicalization | 279 | 1 | 0 | 1 |
| 5 | jose | 193 | 0 | 0 | 0 |
| 6 | digitalcredential (SD-JWT VC) | 356 | 0 | 0 | 3 |
| 7 | DID v1 | 34 | 0 | 0 | 2 |
| 8 | DID v2 | 192 | 0 | 0 | 0 |
| 9 | DIDComm | 22 | 0 | 0 | 0 |
| 10 | On-chain VC verification | 55 | 0 | 0 | 1 |
| 11 | VC batch anchoring | 39 | 0 | 0 | 0 |
| | **Total** | **1821** | **1** | **0** | **11** |

The one difference is **DI-105**: `JwtProof2020` binds the token to the document. Go does not, and the reference says
not to copy that.

**DI-148/149/152/156/160 and D2-084** follow current Go `main` (#190, #184), which is newer than the v1.14.1 text.

"Same" was established mostly by running identical inputs through both SDKs; some rows (timing, API shape, a few
helpers) rest on equivalent tests. RPC code ran against local stubs and anvil, never a live node.

## Defaults that are as permissive as Go's

Verifying a credential from an outside party? Turn these on (see README).

| Default | Effect | Strict option |
|---|---|---|
| DID resolver and status client reach private hosts and follow redirects | The status list URL comes from the credential (SSRF) | `allowPrivateHosts: false` (every dialed address is checked, redirects included) |
| A schema is loaded by `credentialSchema.id`, `file://` included | A credential can make the SDK read a local file | `WithSchemaLoader` |
| A status response without `data` means "not revoked" | Fails open | `StatusListClient.RequireData` |
| ECDH accepts a private key that reduces to zero | The shared secret is all zeros | `refuseZeroKey: true` |

## Never copied from Go: it would let forged or altered data verify

- JSON-LD `issuer` and `holder` must have signed (Go checks neither). This also refuses W3C vectors whose issuer is an
  `https` URL signed by a `did:key`.
- Terms that RDF conversion would drop (`_:x` in `@context`), including on legacy-hex and JsonWebSignature2020 proofs (Go
  main #236 does the same). A `@json` array, null or string is refused when verifying a new proof and written as
  json-gold's fixed literal in the lenient `Hash()` path.
- A huge `iat` does not get past key revocation.

## Remaining edge differences inside "same" rows

- JSON-LD documents deeper than 256 levels are refused (Go: 10000). DID document, status list and schema sizes are
  unbounded by default, as in Go, and configurable (`MaxResponseBytes`, `MaxListBytes`, `CredentialSchemaValidator.MaxSchemaBytes`).
- Schema references: a schema file reached from two referrers with different drafts takes the first referrer's draft; `$id` scopes
  are not used to match a `$ref` to its document; a fetched file reached only by a pointer is read whole (an unreferenced bad
  `definitions` entry in it is an error, Go skips it).
- ws and IPC RPC calls end after a fixed 100 s (the `HttpClient` default); there is no per-call cancellation.
- A `$ref` inside a schema from a custom loader reaches public http(s) only.
- Schema numbers beyond `System.Decimal`, and RFC 5322 comment or group e-mail addresses, are refused.
- `DateTime` contents cannot carry an arbitrary offset. Chain id <= 0 is refused. Anchor receipts have no parser.
- Some `@base` values, a gzip header with reserved flags, and a DID of `.` or `..` behave differently.
- A caller's own context client that auto-redirects is not counted per request.
- Cancellation raises `OperationCanceledException`; rare socket errors keep .NET's wording.
- Where Go panics or exits, .NET returns an error.

## Problems found in Go itself (for the Go owner)

- **Signature bypass (reproduced on v1.14.1 and main `6e9fde1`):** add `{"role":"_:x"}` to `@context` of a signed
  JSON-LD credential, then add `"role":"admin"` to the subject: it still verifies.
- JSON-LD issuer and holder are not bound to the signer; JwtProof2020 is not bound to the document.
- `@json` array claims and errors inside `@set`/`@list` leave data unsigned. A huge `iat` gets past key revocation.
- An ecdsa-sd derived proof can fail Go's own verification.
- The default DID resolver and status client have no private-address guard.
- On the shipped DIDRegistry bytecode, a DID-signed `setDocumentHash` reverts with Go's transaction and ours.
