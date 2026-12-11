# 10. On-chain VC verification

ID | status | test name or reason
---|---|---
CT-A01 | ✅ same | CredentialRegistryTests, RpcTransportTests (http, ws, IPC). ws/IPC connect per request, so a dial failure surfaces on first use
CT-A02 | ✅ same | CredentialRegistryTests.VerifyByTx, RequestValidation
CT-A03 | ✅ same | CredentialRegistryTests.EveryEventShape, TrustedSetAndPin
CT-A04 | ✅ same | CredentialRegistryTests.FoldProofVectors
CT-A05 | ✅ same | CredentialRegistryTests.ViewCalls (calldata pinned from Go)
CT-A06 | ✅ same | CredentialRegistryTests.ViewCalls, LegacyAnchoredRoot
CT-A07 | ✅ same | CredentialRegistryException.Error replaces the Go sentinels
CT-001 | ✅ same | CredentialRegistryTests.ConstructorRefusals
CT-002 | ✅ same | CredentialRegistryTests.LogsOnlyClient
CT-003 | ✅ same | CredentialRegistryTests.LogsOnlyClient
CT-004 | ✅ same | CredentialRegistryTests.LogsOnlyClient
CT-005 | ✅ same | CredentialRegistryTests.EmptyTrustedSetBelievesAnyoneAndOneAddressDoesNot
CT-006 | ✅ same | CredentialRegistryTests.EmptyTrustedSetBelievesAnyoneAndOneAddressDoesNot
CT-007 | ✅ same | CredentialRegistryTests.EmptyTrustedSetBelievesAnyoneAndOneAddressDoesNot
CT-008 | ✅ same | CredentialRegistryTests.ConstructorRefusals
CT-009 | ✅ same | CredentialRegistryTests.ConstructorRefusals
CT-010 | ✅ same | CredentialRegistryTests.RequestValidation
CT-011 | ✅ same | CredentialRegistryTests.RequestValidation
CT-012 | ✅ same | CredentialRegistryTests.RequestValidation, VerifyByTx (null request)
CT-013 | ✅ same | CredentialRegistryTests.FoldProofVectors, RequestValidation
CT-014 | ✅ same | CredentialRegistryTests.FoldProofVectors
CT-015 | ✅ same | CredentialRegistryTests.FoldProofVectors
CT-016 | ✅ same | CredentialRegistryTests.FoldProofVectors
CT-017 | ✅ same | CredentialRegistryTests.FoldProofVectors
CT-018 | ✅ same | CredentialRegistryTests.FoldProofVectors
CT-019 | ✅ same | CredentialRegistryTests.EveryEventShape
CT-020 | ✅ same | CredentialRegistryTests.EveryEventShape
CT-021 | ✅ same | CredentialRegistryTests.EveryEventShape
CT-022 | ✅ same | CredentialRegistryTests.EveryEventShape
CT-023 | ✅ same | CredentialRegistryTests.TrustedSetAndPin
CT-024 | ✅ same | CredentialRegistryTests.TrustedSetAndPin
CT-025 | ✅ same | CredentialRegistryTests.TrustedSetAndPin
CT-026 | ✅ same | CredentialRegistryTests.TrustedSetAndPin
CT-027 | ✅ same | CredentialRegistryTests.MalformedLogsAreSkipped
CT-028 | ✅ same | CredentialRegistryTests.MalformedLogsAreSkipped
CT-029 | ✅ same | CredentialRegistryTests.ReceiptFailures, ReceiptStatus
CT-030 | N/A | Go-only: nil receipt source cannot exist, the RPC client is built in
CT-031 | ✅ same | CredentialRegistryTests.ReceiptFailures (response with no result; "result":null is TxNotFound, as ethclient)
CT-032 | ✅ same | CredentialRegistryTests.MalformedLogsAreSkipped
CT-033 | ✅ same | CredentialRegistryTests.MalformedLogsAreSkipped
CT-034 | ✅ same | CredentialRegistryTests.ZeroRootIsNoWithoutAsking
CT-035 | ✅ same | CredentialRegistryTests.ZeroRootIsNoWithoutAsking
CT-036 | ✅ same | CredentialRegistryTests.ReceiptFailures, MalformedLogsAreSkipped (also 6000 damaged logs diffed against Go once, not committed). Receipts go-ethereum cannot unmarshal are errors: ChainAuditTests.DamagedReceiptIsAnErrorOnBothRpcPaths
CT-037 | ✅ same | CredentialRegistryTests.VerifyByTx
CT-038 | ✅ same | CredentialRegistryTests.VerifyByTx
CT-039 | ✅ same | CredentialRegistryTests.VerifyByTx
CT-040 | ✅ same | CredentialRegistryTests.VerifyByTx
CT-041 | ✅ same | CredentialRegistryTests.VerifyByTx
CT-042 | ✅ same | CredentialRegistryTests.VerifyByTx
CT-043 | ✅ same | CredentialRegistryTests.VerifyByTx
CT-044 | ✅ same | CredentialRegistryTests.VerifyByTx
CT-045 | ✅ same | CredentialRegistryTests.LegacyAnchoredRoot
CT-046 | ✅ same | CredentialRegistryTests.LegacyAnchoredRoot
CT-047 | ✅ same | CredentialRegistryTests.LegacyAnchoredRoot
CT-048 | ✅ same | CredentialRegistryTests.ViewCalls
CT-049 | ✅ same | CredentialRegistryTests.ViewCalls
