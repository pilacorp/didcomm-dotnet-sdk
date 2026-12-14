D2-A01 | ✅ same | DidGenerator, DidV2Config; GeneratorTests.ConfigurationRules
D2-A02 | ✅ same | DidConfig, DidOptions; GeneratorTests.ConfigurationRules
D2-A03 | ✅ same | DidOptions; GeneratorTests, RpcTests
D2-A04 | ✅ same | DidOptions.WithVerificationMethods/WithP256VerificationMethod; GeneratorTests
D2-A05 | ✅ same | DidGenerator.GenerateDid; GeneratorTests.GenerateDidPublishesOneKeyAndReturnsTheSecret
D2-A06 | ✅ same | GenerateDidTx; GeneratorTests.ThreeTransactionsAreByteIdenticalToGo
D2-A07 | ✅ same | GenerateIssuerSignature; GeneratorTests.IssuerSignatureAndItsJsonMatchGo
D2-A08 | ✅ same | GenerateDidCreateTransaction (via GenerateDidTx); GeneratorTests.ThreeTransactionsAreByteIdenticalToGo
D2-A09 | ✅ same | GenerateSetDocumentHash[ByIssuer]Transaction; same test
D2-A10 | ✅ same | DidKeys, DidKeyPair; GeneratorTests.KeyPairs
D2-A11 | ✅ same | DidIds.ToDid, EthCrypto.AddressFromPublicKeyHex, DidTypes.ToName; GeneratorTests
D2-A12 | ✅ same | DidV2Document.GenerateDidDocument; GeneratorTests.DocumentBuildersAndContext
D2-A13 | ✅ same | DidV2Document.NewSpec/NewSecp256k1Vm/NewP256MultikeyVm/NewVerificationMethods; same
D2-A14 | ✅ same | DidV2Document.ValidateDidDocument/HashDidDocument
D2-A15 | ✅ same | VmOps; VmOpsTests
D2-A16 | ✅ same | VmOps purposes; VmOpsTests
D2-A17 | ✅ same | Rfc8785.Transform and the now public Rfc8785.NumberToJson; Rfc8785Tests
D2-A18 | ✅ same | IDidSigner, DefaultDidSigner; GeneratorTests
D2-A19 | ✅ same | Issuer, IssueDidPayload, IssuerSignature; GeneratorTests.CapabilityPayloadAndItsRefusals
D2-A20 | ✅ same | RpcTests, RpcTransportTests (http, ws, IPC; ws/IPC end at the 100 s HttpClient deadline; a scheme-less host:port is refused as url.Parse refuses it; eth_call data takes 0X and "" as hexutil.Bytes does)
D2-A21 | ✅ same | CreateDidTx, SetDocumentHashTx, SetDocumentHashByIssuerTx; GeneratorTests
D2-A22 | ✅ same | GetCapabilityEpoch, GetNonce, DidRegistry.HasRole/SubtreeWriterRole; RpcTests; per-call CancellationToken overloads on EthRpcClient, IChainClient (default interface methods), DidRegistryContract, DidRegistry.HasRole, SubDidVerifier.VerifySubDid and, for the generator, DidOptions.WithCancellationToken (RpcCancellationTests); without a token a call ends at the 100 s HttpClient default. A JSON null result is an error as in Go's ethclient (RpcCancellationTests.ANullResultIsAnErrorAndNotEmptyData)
D2-A23 | ✅ same | DidRegistry.DecodeWriterAnchors; SubDidRuleTests.WriterAnchorDecodeRefusals, RpcTests.ReceiptIsDecodedFromJson
D2-A24 | ✅ same | SubDidGenerate.GenerateSubDid (extra VMs are the params argument)
D2-A25 | ✅ same | SubDidKey.DeriveSubDidKey; KeyTests
D2-A26 | ✅ same | SubDidDocument; DocumentTests, SubDidRuleTests
D2-A27 | ✅ same | SubDidSignature, ConsentInvalidException, PossessionInvalidException; SubDidRuleTests
D2-A28 | ✅ same | Merkle; MerkleTests, SubDidRuleTests.MerkleLimits
D2-A29 | ✅ same | SubDidVerifier, VerifierChain, IChainClient, VerifyRequest/Result, ProofResponse; VerifierTests
D2-001 | ✅ same | GeneratorTests.ConfigurationRules
D2-002 | ✅ same | GeneratorTests.ConfigurationRules
D2-003 | ✅ same | GeneratorTests.ConfigurationRules
D2-004 | ✅ same | GeneratorTests.TransactionRequestsAreValidated (ws/ipc URLs also build offline; epoch and nonce reads over http, ws and IPC as ethclient.Dial: RpcCredentialsTests.DidV2Generator_SyncsNonceOverWebSocket)
D2-005 | ✅ same | GeneratorTests.ConfigurationRules (an unset field of a C# DidConfig holds the default, not Go's zero value)
D2-006 | ✅ same | GeneratorTests.ConfigurationRules
D2-007 | ✅ same | GeneratorTests.ConfigurationRules
D2-008 | ✅ same | GeneratorTests.ConfigurationRules
D2-009 | ✅ same | GeneratorTests.ConfigurationRules
D2-010 | ✅ same | GeneratorTests.GenerateDidPublishesOneKeyAndReturnsTheSecret
D2-011 | ✅ same | GeneratorTests.GenerateDidWithP256AddsKey2
D2-012 | ✅ same | GeneratorTests.GenerateDidPublishesOneKeyAndReturnsTheSecret
D2-013 | ✅ same | GeneratorTests.MissingSignersAndSignatureAreRefused
D2-014 | ✅ same | GeneratorTests.MissingSignersAndSignatureAreRefused
D2-015 | ✅ same | GeneratorTests.ThreeTransactionsAreByteIdenticalToGo
D2-016 | ✅ same | GeneratorTests.GenerateDidWithP256AddsKey2
D2-017 | ✅ same | RpcTests.SyncEpochAndNonceReadTheChain, RpcFailuresFailTheCall
D2-018 | ✅ same | RpcTests.SyncEpochAndNonceReadTheChain, RpcFailuresFailTheCall
D2-019 | ✅ same | RpcTests.SyncEpochAndNonceReadTheChain, RpcFailuresFailTheCall
D2-020 | ✅ same | GeneratorTests.MissingSignersAndSignatureAreRefused
D2-021 | ✅ same | GeneratorTests.MissingSignersAndSignatureAreRefused
D2-022 | ✅ same | GeneratorTests.KeyPairs
D2-023 | ✅ same | GeneratorTests.KeyPairs
D2-024 | ✅ same | GeneratorTests.KeyPairs
D2-025 | ✅ same | GeneratorTests.KeyPairs
D2-026 | ✅ same | GeneratorTests.AddressFromPublicKey
D2-027 | ✅ same | GeneratorTests.AddressFromPublicKey
D2-028 | ✅ same | GeneratorTests.KeyPairs
D2-029 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-030 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-031 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-032 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-033 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-034 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-035 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-036 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-037 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-038 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-039 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-040 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-041 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-042 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-043 | ✅ same | GeneratorTests.DocumentBuildersAndContext
D2-044 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-045 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-046 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-047 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-048 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-049 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-050 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-051 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-052 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-053 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-054 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-055 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-056 | ✅ same | GeneratorTests.ValidateRules, ParsedDocumentsHashAndValidateLikeGo; DocumentTests
D2-057 | ✅ same | DocumentTests.DocHashVectors
D2-058 | ✅ same | SubDidRuleTests.PossessionRefusals
D2-059 | ✅ same | GeneratorTests.ParsedDocumentsHashAndValidateLikeGo (Go hashes). Repeated members merge as encoding/json merges them (GoRepeatedMembersTests; 44 documents compared on both DID document types)
D2-060 | ✅ same | GeneratorTests.ParsedDocumentsHashAndValidateLikeGo (Go hashes)
D2-061 | ✅ same | Rfc8785Tests (code owned by agent proofs)
D2-062 | ✅ same | Rfc8785Tests (code owned by agent proofs)
D2-063 | ✅ same | Rfc8785Tests (code owned by agent proofs)
D2-064 | ✅ same | VmOpsTests.AddRefusalsLeaveTheDocumentUntouched
D2-065 | ✅ same | VmOpsTests.AddRotateRevoke_CopiesPurposesAndKeepsRevokedVm, FragmentsExpandAndContextIsAddedOnce. ChainAuditTests.NextKeyNumberIsSixtyFourBit
D2-066 | ✅ same | VmOpsTests.FragmentsExpandAndContextIsAddedOnce
D2-067 | ✅ same | VmOpsTests.FragmentsExpandAndContextIsAddedOnce
D2-068 | ✅ same | VmOpsTests.AddRefusalsLeaveTheDocumentUntouched
D2-069 | ✅ same | VmOpsTests.AddRefusalsLeaveTheDocumentUntouched
D2-070 | ✅ same | VmOpsTests.AddRefusalsLeaveTheDocumentUntouched
D2-071 | ✅ same | VmOpsTests.AddRotateRevoke_CopiesPurposesAndKeepsRevokedVm, FragmentsExpandAndContextIsAddedOnce
D2-072 | ✅ same | VmOpsTests.AddRefusalsLeaveTheDocumentUntouched
D2-073 | ✅ same | VmOpsTests.FragmentsExpandAndContextIsAddedOnce
D2-074 | ✅ same | VmOpsTests.AddRefusalsLeaveTheDocumentUntouched. ChainAuditTests.OnlyGoEthereumEncodingsDeduplicate
D2-075 | ✅ same | VmOpsTests.FragmentsExpandAndContextIsAddedOnce
D2-076 | ✅ same | VmOpsTests.AddRotateRevoke_CopiesPurposesAndKeepsRevokedVm, FragmentsExpandAndContextIsAddedOnce
D2-077 | ✅ same | VmOpsTests.AddRotateRevoke_CopiesPurposesAndKeepsRevokedVm, FragmentsExpandAndContextIsAddedOnce
D2-078 | ✅ same | VmOpsTests.RotateAndRevokeHashLikeGo
D2-079 | ✅ same | VmOpsTests.AddRefusalsLeaveTheDocumentUntouched
D2-080 | ✅ same | VmOpsTests.RejectsDuplicateIdsSecondRevokeAndPurposesOnRevoked
D2-081 | ✅ same | VmOpsTests.RotateAndRevokeHashLikeGo
D2-082 | ✅ same | VmOpsTests.AddRefusalsLeaveTheDocumentUntouched
D2-083 | ✅ same | VmOpsTests.ZeroRevokedAtMeansNow
D2-084 | ✅ same | matches current Go main (#184, newer than v1.14.1, whose text says the second revoke is refused); VmOpsTests.SoftRevokeThenKeyCompromise
D2-085 | ✅ same | VmOpsTests.RejectsDuplicateIdsSecondRevokeAndPurposesOnRevoked
D2-086 | ✅ same | VmOpsTests.RejectsDuplicateIdsSecondRevokeAndPurposesOnRevoked
D2-087 | ✅ same | VmOpsTests.AddRefusalsLeaveTheDocumentUntouched
D2-088 | ✅ same | VmOpsTests.AddRefusalsLeaveTheDocumentUntouched
D2-089 | ✅ same | VmOpsTests.FragmentsExpandAndContextIsAddedOnce
D2-090 | ✅ same | VmOpsTests.FragmentsExpandAndContextIsAddedOnce
D2-091 | ✅ same | VmOpsTests.FragmentsExpandAndContextIsAddedOnce
D2-092 | ✅ same | GeneratorTests.DefaultSignerReturnsRsvWithRecoveryIdZeroOrOne
D2-093 | ✅ same | GeneratorTests.DefaultSignerReturnsRsvWithRecoveryIdZeroOrOne
D2-094 | ✅ same | GeneratorTests.CapabilityPayloadAndItsRefusals, IssuerSignatureAndItsJsonMatchGo
D2-095 | ✅ same | GeneratorTests.CapabilityPayloadAndItsRefusals, IssuerSignatureAndItsJsonMatchGo
D2-096 | ✅ same | GeneratorTests.CapabilityPayloadAndItsRefusals, IssuerSignatureAndItsJsonMatchGo
D2-097 | ✅ same | GeneratorTests.CapabilityPayloadAndItsRefusals, IssuerSignatureAndItsJsonMatchGo
D2-098 | ✅ same | GeneratorTests.ThreeTransactionsAreByteIdenticalToGo
D2-099 | ✅ same | GeneratorTests.ThreeTransactionsAreByteIdenticalToGo
D2-100 | ✅ same | GeneratorTests.ThreeTransactionsAreByteIdenticalToGo. On the shipped DIDRegistry bytecode this call reverts with Go's bytes and .NET's alike
D2-101 | ✅ same | GeneratorTests.ThreeTransactionsAreByteIdenticalToGo
D2-102 | ✅ same | GeneratorTests.TransactionRequestsAreValidated
D2-103 | ✅ same | GeneratorTests.TransactionRequestsAreValidated
D2-104 | ✅ same | ContractTests.AbiTopic0AndRole, RpcTests.HasRoleAndChainReads
D2-105 | ✅ same | ContractTests.DecodeWriterAnchorsKeepsRegistryBatchOrder, SubDidRuleTests.WriterAnchorDecodeRefusals
D2-106 | ✅ same | SubDidRuleTests.WriterAnchorDecodeRefusals
D2-107 | ✅ same | SubDidRuleTests.WriterAnchorDecodeRefusals
D2-108 | ✅ same | SubDidRuleTests.WriterAnchorDecodeRefusals
D2-109 | ✅ same | RpcTests.HasRoleWantsExactlyOneBool
D2-110 | ✅ same | KeyTests.DeriveSubDidKey_KdfRows
D2-111 | ✅ same | DocumentTests.ParseSubId_Refuses, PatternsDoNotMatchBeforeATrailingNewline
D2-112 | ✅ same | KeyTests.DeriveSubDidKey_KdfRows
D2-113 | ✅ same | KeyTests.DeriveSubDidKey_KdfRows
D2-114 | ✅ same | KeyTests.DeriveSubDidKey_KdfRows
D2-115 | ✅ same | SubDidRuleTests.KeyOutOfRangeIsRefused
D2-116 | ✅ same | DocumentTests.SubDidFor_KdfRows
D2-117 | ✅ same | SubDidRuleTests.SubDidForTakesEitherEncodingOfASecpKey
D2-118 | ✅ same | DocumentTests.ValidateSubDid
D2-119 | ✅ same | SubDidRuleTests.ValidateRefusals
D2-120 | ✅ same | SubDidRuleTests.ValidateRefusals
D2-121 | ✅ same | SubDidRuleTests.ValidateRefusals
D2-122 | ✅ same | SubDidRuleTests.ValidateRefusals
D2-123 | ✅ same | SubDidRuleTests.ValidateRefusals
D2-124 | ✅ same | SubDidRuleTests.ConsentRefusals, VerifierTests.OfflineReasons. ChainAuditTests.RootConsentVerifiesOnAResolverParsedDocument
D2-125 | ✅ same | SubDidRuleTests.ConsentRefusals, VerifierTests.OfflineReasons
D2-126 | ✅ same | SubDidRuleTests.ConsentRefusals, VerifierTests.OfflineReasons
D2-127 | ✅ same | SubDidRuleTests.DocumentSignatureVerifiesWithEitherV
D2-128 | ✅ same | SubDidRuleTests.PossessionRefusals
D2-129 | ✅ same | SubDidRuleTests.PossessionRefusals
D2-130 | ✅ same | GenerateSubDidTests.DocumentAndSignatureVectors
D2-131 | ✅ same | SubDidRuleTests.GenerateRefusalsMetadataAndExtraMethods
D2-132 | ✅ same | GenerateSubDidTests.RefusesMismatchedSigners
D2-133 | ✅ same | GenerateSubDidTests.RefusesMismatchedSigners
D2-134 | ✅ same | SubDidRuleTests.GenerateRefusalsMetadataAndExtraMethods
D2-135 | ✅ same | SubDidRuleTests.GenerateRefusalsMetadataAndExtraMethods
D2-136 | ✅ same | SubDidRuleTests.GenerateRefusalsMetadataAndExtraMethods
D2-137 | ✅ same | interop run: 20 .NET derive->generate results re-validated and reproduced byte for byte by Go
D2-138 | ✅ same | MerkleTests
D2-139 | ✅ same | MerkleTests
D2-140 | ✅ same | MerkleTests
D2-141 | ✅ same | SubDidRuleTests.MerkleLimits
D2-142 | ✅ same | SubDidRuleTests.MerkleLimits
D2-143 | ✅ same | SubDidRuleTests.MerkleLimits
D2-144 | ✅ same | VerifierTests.ProofResponseDecodes
D2-145 | ✅ same | VerifierTests.CallerErrors
D2-146 | ✅ same | VerifierTests.CallerErrors
D2-147 | ✅ same | VerifierTests.ActiveAndRevokedLeaves, VerifiesThroughTheRpcClient
D2-148 | ✅ same | VerifierTests.ActiveAndRevokedLeaves, VerifiesThroughTheRpcClient
D2-149 | ✅ same | VerifierTests.ActiveAndRevokedLeaves, VerifiesThroughTheRpcClient
D2-150 | ✅ same | VerifierTests.OfflineReasons
D2-151 | ✅ same | VerifierTests.OfflineReasons
D2-152 | ✅ same | VerifierTests.OfflineReasons
D2-153 | ✅ same | VerifierTests.OfflineReasons
D2-154 | ✅ same | VerifierTests.OfflineReasons
D2-155 | ✅ same | VerifierTests.OnChainReasons
D2-156 | ✅ same | VerifierTests.OnChainReasons
D2-157 | ✅ same | VerifierTests.OnChainReasons
D2-158 | ✅ same | VerifierTests.OnChainReasons
D2-159 | ✅ same | VerifierTests.OnChainReasons
D2-160 | ✅ same | VerifierTests.UnreadableChainsAreErrorsNotVerdicts
D2-161 | ✅ same | VerifierTests.UnreadableChainsAreErrorsNotVerdicts
D2-162 | ✅ same | VerifierTests.CallerErrors
D2-163 | ✅ same | VerifierTests.UnreadableChainsAreErrorsNotVerdicts. ChainAuditTests.DamagedReceiptIsAnErrorOnBothRpcPaths
