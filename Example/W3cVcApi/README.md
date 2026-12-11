# VC API example server

Port of Go `credential/examples/w3c-vc-api`, for [`w3c/vc-di-ecdsa-test-suite`](https://github.com/w3c/vc-di-ecdsa-test-suite)
(P-256, VC 2.0). Local test tool only: it signs whatever it is sent, and `/credentials/verify` checks the proofs
without requiring one by the issuer (use `JsonCredential.Verify` for that).

```bash
CRYPTOSUITE=ecdsa-rdfc-2019 PORT=8080 dotnet run --project Example/W3cVcApi   # or ecdsa-sd-2023 (default)
```

In the test suite, put the printed `issuer did:key` in `localConfig.cjs`:

```js
module.exports = {
  settings: {enableInteropTests: false, testAllImplementations: false},
  implementations: [{
    name: 'dotnet', implementation: 'dotnet',
    issuers: [{id: '<did:key>', endpoint: 'http://localhost:8080/credentials/issue',
      supportedEcdsaKeyTypes: ['P-256'], supports: {vc: ['2.0']}, tags: ['ecdsa-rdfc-2019']}],
    verifiers: [{id: 'dotnet', endpoint: 'http://localhost:8080/credentials/verify',
      supportedEcdsaKeyTypes: ['P-256'], supports: {vc: ['2.0']}, tags: ['ecdsa-rdfc-2019']}],
    // ecdsa-sd-2023 only: tag the two above 'ecdsa-sd-2023' and add
    // vcHolders: [{id: 'dotnet', endpoint: 'http://localhost:8080/credentials/derive',
    //   supportedEcdsaKeyTypes: ['P-256'], supports: {vc: ['2.0']}, tags: ['vcHolder']}],
  }]
};
```
