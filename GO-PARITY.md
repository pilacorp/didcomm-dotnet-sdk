# Go credential-sdk parity (.NET)

Reference: `go-credential-sdk` **v1.14.1** and its parity documents. Per-case results are in [`parity/`](parity/),
one line per case ID with the test that covers it or the reason it differs. Check this file against those tables
before reopening a review item.

Marks come from the people who ported each module, backed by tests and by Go-generated vectors where bytes cross
the wire. They have not been independently audited case by case. RPC code was tested against local stubs only,
never a real node or contract.

| # | Module | Same | Differs | Unverified | N/A |
|---|--------|-----:|--------:|-----------:|----:|
| 1 | Verifiable Credentials | 258 | 1 | 1 | 4 |
| 2 | Verifiable Presentations | 182 | 0 | 0 | 0 |
| 3 | Common support | 204 | 0 | 1 | 4 |
| 4 | Proofs and canonicalization | 268 | 9 | 2 | 2 |
| 5 | jose | 192 | 0 | 0 | 0 |
| 6 | digitalcredential (SD-JWT VC) | 348 | 0 | 0 | 2 |
| 7 | DID v1 | 36 | 0 | 0 | 0 |
| 8 | DID v2 | 191 | 1 | 0 | 0 |
| 9 | DIDComm | 21 | 1 | 0 | 0 |
| 10 | On-chain VC verification | 55 | 0 | 0 | 1 |
| 11 | VC batch anchoring | 39 | 0 | 0 | 0 |
| | **Total** | **1794** | **12** | **4** | **13** |

## Differs

| ID | Why |
|----|-----|
| VC-131 | Issuer binding (Go lacks it): every checked proof must be signed by the issuer. Holder binding likewise. |
| DI-105 | JwtProof2020 is bound to the document (Go never compares them). |
| DI-148, 149, 152, 156, 160 | Go #190 JSON-pointer checks (newer than v1.14.1). |
| DI-231 | Schemas load over guarded http(s) only, never from local files. |
| D2-084 | Go #184: a soft-revoked key can be raised to `keyCompromise`. |
| DM-017 | Legacy-format DIDComm messages decrypt; Go's fallback can never succeed. |
| DI-A01 | **Not done:** `ToJSON` bytes are not sorted like Go's. |
| DI-243 | **Not done:** no VC API example server. |

## Unverified

| ID | What is missing |
|----|-----------------|
| VC-063 | Default schema fetch from a public host never run (tested with a custom loader). |
| CM-A29 | `*CustomFields` helpers not ported (Go has no caller). |
| DI-196 | No proxy test. |
| DI-242 | digitalbazaar interop harness not run. |

## Smaller differences inside "same" rows

- Base64url is stricter than Go's JWT/SD-JWT/JWK decoders (rejects CR/LF and non-zero trailing bits).
- RPC supports http(s) only (Go also ws/ipc).
- SSRF guard and size caps apply where Go has none; a status response without `data` is an error.
- Where Go panics or exits, .NET returns an error.
- Error message texts are not guaranteed identical; error classes are.

## Problems in Go itself

- **Signature bypass (reproduced on v1.14.1 and main `6e9fde1`):** add `{"role":"_:x"}` to `@context` of a signed
  JSON-LD credential, then add `"role":"admin"` to the subject: it still verifies. .NET refuses it.
- JSON-LD issuer and holder are not bound to the signer; JwtProof2020 is not bound to the document.
- An ecdsa-sd derived proof over a literal with a backslash escape does not verify, in Go or here.

## Open decisions

- `CredentialRegistry` with no trusted address believes any emitter, as in Go. Require an opt-in instead?
- JSON-LD presentation verification does not require `proofPurpose: authentication`, as in Go.
- `setDocumentHash` passes the DID address where the ABI says `signer`, as in Go. Confirm against the contract.
