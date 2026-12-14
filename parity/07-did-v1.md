D1-A01 | ✅ same | DidV1Generator(config); DidV1Tests
D1-A02 | ✅ same | DidV1Config, DidV1Config.New; DidV1Tests
D1-A03 | ✅ same | DidV1Generator.GenerateDid (CreateDID fields are the parameters); DidV1Tests
D1-A04 | ✅ same | ReGenerateDidTx; DidV1Tests
D1-A05 | ✅ same | DidV1Types (the type is a plain string, so ToBlockchainType has no equivalent); DidV1Tests
D1-A06 | ✅ same | reuses DidTxResult, DidSecret, DidDocument, DidKeyPair; DidV1Tests
D1-A07 | ✅ same | DidV1Generator.RandomHex; DidV1Tests
D1-A08 | ✅ same | EthereumDidRegistry; SubmitDIDTX is SignedTransaction; HardhatArtifact ported
D1-A09 | ✅ same | GenerateSetAttributeTx; DidV1Tests
D1-A10 | N/A | Go panics here (reproduced), so there is no Go behaviour; the .NET transaction is accepted by the registry on anvil
D1-A11 | ✅ same | ParsePrivateKey, PrepareAttributeInputs; DidV1Tests
D1-001 | ✅ same | DidV1Tests.ConfigDefaultsOnlyThroughNew
D1-002 | ✅ same | DidV1Tests.ConfigDefaultsOnlyThroughNew
D1-003 | ✅ same | DidV1Tests.ConfigDefaultsOnlyThroughNew
D1-004 | ✅ same | DidV1Tests.GenerateDid
D1-005 | ✅ same | DidV1Tests.GenerateDid
D1-006 | ✅ same | DidV1Tests.GenerateDid
D1-007 | ✅ same | DidV1Tests.GenerateDid
D1-008 | ✅ same | DidV1Tests.GenerateDid
D1-009 | ✅ same | DidV1Tests.GenerateDid
D1-010 | ✅ same | DidV1Tests.GenerateDid
D1-011 | ✅ same | DidV1Tests.GenerateDid; Go accepted 10 .NET results and rebuilt identical tx bytes
D1-012 | ✅ same | DidV1Tests.SetAttributeTransactionsAreByteIdenticalToGo, AnyChainIdIsSignedLikeGo (chain id 0 gives v 27/28, a negative one hashes what rlp wrote before failing, a negative v fails to serialise; hashes printed by Go main)
D1-013 | ✅ same | DidV1Tests.SetAttributeTransactionsAreByteIdenticalToGo
D1-014 | ✅ same | DidV1Tests.RegenerateStringifiesTheTypeLikeGo
D1-015 | ✅ same | DidV1Tests.RegenerateStringifiesTheTypeLikeGo
D1-016 | ✅ same | DidV1Tests.RegenerateRefusals
D1-017 | ✅ same | DidV1Tests.RegenerateRefusals
D1-018 | ✅ same | DidV1Tests.RegenerateStringifiesTheTypeLikeGo. ChainAuditTests.RegenerateFormatsADecodedJsonIntegerAsGoDoes
D1-019 | ✅ same | DidV1Tests.InputHelpers
D1-020 | ✅ same | DidV1Tests.InputHelpers
D1-021 | ✅ same | DidV1Tests.InputHelpers
D1-022 | ✅ same | DidV1Tests.SetAttributeTransactionsAreByteIdenticalToGo
D1-023 | ✅ same | DidV1Tests.InputHelpers
D1-024 | N/A | Go panics (reproduced); .NET result accepted by the registry on anvil, DidV1Tests.RpcBasedTransactionUsesNodeNonceGasPrice
D1-025 | ✅ same | DidV1Tests.InputHelpers
