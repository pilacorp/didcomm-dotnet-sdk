# Module 1: Verifiable Credentials

Checked against go-credential-sdk v1.14.1. Go interop (both directions, same hash and contents): JSON-LD P-256 and secp256k1, VC 1.1 JWT, vc+jwt, vc+sd-jwt (+ presented subset, sha-512), external signing, ecdsa-sd base and derived.

Differential audit: both SDKs were fed the same inputs. Not exercised that way: VC-044..047 (N/A).

| ID | Result | Test / reason |
|---|---|---|
| VC-A01 | ✅ same | CredentialConfig.Init; GoInteropFixturesTests.LegacyHexRdfcCredential_VerifiesLikeGo |
| VC-A02 | ✅ same | ICredential: Verify, Serialize, Hash, GetContents, GetType, ExtractField |
| VC-A03 | ✅ same | CredentialData, CredentialContents, Status/Subject/Schema/TermsOfUse |
| VC-A04 | ✅ same | CredentialData, CredentialContents, Status/Subject/Schema/TermsOfUse |
| VC-A05 | ✅ same | CredentialData, CredentialContents, Status/Subject/Schema/TermsOfUse |
| VC-A06 | ✅ same | Subject.FromJson; VcContentAndOptionTests.SubjectFromJson_SplitsTheId |
| VC-A07 | ✅ same | Credential.ParseCredential / ParseCredentialWithValidation |
| VC-A08 | ✅ same | Credential.ParseCredential / ParseCredentialWithValidation |
| VC-A09 | ✅ same | JsonCredential; VcJsonSigningTests |
| VC-A10 | ✅ same | JsonCredential; VcJsonSigningTests |
| VC-A11 | ✅ same | JsonCredential; VcJsonSigningTests |
| VC-A12 | ✅ same | JsonCredential; VcJsonSigningTests |
| VC-A13 | ✅ same | JwtCredential; VcTokenTests (no JWTHeaders alias type: headers are built internally) |
| VC-A14 | ✅ same | JwtCredential; VcTokenTests (no JWTHeaders alias type: headers are built internally) |
| VC-A15 | ✅ same | JwtCredential; VcTokenTests (no JWTHeaders alias type: headers are built internally) |
| VC-A16 | ✅ same | JwtCredential; VcTokenTests (no JWTHeaders alias type: headers are built internally) |
| VC-A17 | ✅ same | JoseCredential; VcTokenTests, VcSelectiveDisclosureTests |
| VC-A18 | ✅ same | JoseCredential; VcTokenTests, VcSelectiveDisclosureTests |
| VC-A19 | ✅ same | JoseCredential; VcTokenTests, VcSelectiveDisclosureTests |
| VC-A20 | ✅ same | JoseCredential; VcTokenTests, VcSelectiveDisclosureTests |
| VC-A21 | ✅ same | EcdsaSdCredential; VcSelectiveDisclosureTests |
| VC-A22 | ✅ same | EcdsaSdCredential; VcSelectiveDisclosureTests |
| VC-A23 | ✅ same | EcdsaSdCredential; VcSelectiveDisclosureTests |
| VC-A24 | ✅ same | CredentialOpts (plus .NET-only WithOffline, WithStatusListClient) |
| VC-A25 | ✅ same | CredentialOpts (plus .NET-only WithOffline, WithStatusListClient) |
| VC-A26 | ✅ same | CredentialOpts (plus .NET-only WithOffline, WithStatusListClient) |
| VC-A27 | ✅ same | SdJwtRequiresJoseException, JoseCredential.TypeVcJwt/TypeVcSdJwt/TypeEnvelopedVc/TypeJose |
| VC-001 | ✅ same | VcContentAndOptionTests.Contents_RequireTheDataModelProperties |
| VC-002 | ✅ same | VcContentAndOptionTests.Contents_RequireTheDataModelProperties An empty Subject builds as in Go (JSON and JWT build, parsing the JSON form refuses; JOSE refuses), VcContentAndOptionTests.Contents_AnEmptySubjectBuildsAsInGo. |
| VC-003 | ✅ same | VcContentAndOptionTests.Contents_RequireTheDataModelProperties |
| VC-004 | ✅ same | VcContentAndOptionTests.Contents_RefuseBadContextEntries |
| VC-005 | ✅ same | VcContentAndOptionTests.Contents_RefuseBadContextEntries |
| VC-006 | ✅ same | VcContentAndOptionTests.Contents_OneIsAValue_SeveralAreAnArray |
| VC-007 | ✅ same | VcContentAndOptionTests.Contents_OneIsAValue_SeveralAreAnArray |
| VC-008 | ✅ same | VcContentAndOptionTests.Contents_OneIsAValue_SeveralAreAnArray |
| VC-009 | ✅ same | VcContentAndOptionTests.Contents_OneIsAValue_SeveralAreAnArray |
| VC-010 | ✅ same | VcContentAndOptionTests.Contents_StatusAndTermsNeedAType |
| VC-011 | ✅ same | VcContentAndOptionTests.Contents_OneIsAValue_SeveralAreAnArray |
| VC-012 | ✅ same | VcContentAndOptionTests.Contents_OneIsAValue_SeveralAreAnArray |
| VC-013 | ✅ same | VcContentAndOptionTests.Contents_OneIsAValue_SeveralAreAnArray |
| VC-014 | ✅ same | VcContentAndOptionTests.Contents_OneIsAValue_SeveralAreAnArray |
| VC-015 | ✅ same | VcContentAndOptionTests.Contents_StatusAndTermsNeedAType |
| VC-016 | ✅ same | VcContentAndOptionTests.Contents_TimesAreRfc3339WithoutFraction (a Local DateTime keeps its offset; Utc/Unspecified write Z) Audit: a DateTime carries no offset (UTC or machine-local only); ValidFromAt and ValidUntilAt (DateTimeOffset) write the offset they hold as Go does, within +-14:00 in whole minutes (Contents_TimesKeepTheirOwnOffset_AsGo, compared with Go main); Go's FixedZone also takes offsets beyond that. |
| VC-018 | ✅ same | VcContentAndOptionTests.TermsOfUseType_CanonicalizesAsDeclared |
| VC-019 | ✅ same | VcContentAndOptionTests.TermsOfUseType_CanonicalizesAsDeclared |
| VC-020 | ✅ same | GoVcInteropTests.Vc020_ContentsAndSigningInputMatch |
| VC-021 | ✅ same | VcContentAndOptionTests.ParseCredential_RejectsWhatIsNoCredential |
| VC-022 | ✅ same | VcContentAndOptionTests.ParseCredential_RejectsWhatIsNoCredential |
| VC-023 | ✅ same | VcContentAndOptionTests.ParseCredential_RejectsWhatIsNoCredential |
| VC-024 | ✅ same | VcContentAndOptionTests.ParseCredential_DetectsTheFormat Lone surrogate escapes read as U+FFFD and nesting up to 10000 levels, as Go (GoJsonLimitsTests, GoDeepJsonLdTests: a Go-signed credential and presentation of 10000 levels verify, 10001 is refused with Go's message). |
| VC-025 | ✅ same | VcContentAndOptionTests.ParseCredential_DetectsTheFormat |
| VC-026 | ✅ same | VcContentAndOptionTests.ParseCredential_DetectsTheFormat |
| VC-027 | ✅ same | VcContentAndOptionTests.ParseCredential_DetectsTheFormat |
| VC-028 | ✅ same | VcContentAndOptionTests.ParseCredential_DetectsTheFormat |
| VC-029 | ✅ same | VcContentAndOptionTests.ParseCredential_UnwrapsAnEnvelopeOnce |
| VC-030 | ✅ same | VcContentAndOptionTests.ParseCredential_UnwrapsAnEnvelopeOnce |
| VC-031 | ✅ same | VcContentAndOptionTests.ParseCredential_UnwrapsAnEnvelopeOnce |
| VC-032 | ✅ same | VcContentAndOptionTests.ParseCredential_UnwrapsAnEnvelopeOnce |
| VC-033 | ✅ same | GoHttpTests.WithoutAResolver_VerifyReadsTheDidDocumentFromTheBaseUrl; Go and .NET run on the same stub and Go-signed inputs (schema by URL on loopback) |
| VC-034 | ✅ same | VcContentAndOptionTests.ParseCredential_RejectsWhatIsNoCredential |
| VC-035 | ✅ same | VcContentAndOptionTests.ExtractField_WalksObjectsOnly (also works on constructor-built credentials, where Go returns nil) |
| VC-036 | ✅ same | VcContentAndOptionTests.ExtractField_WalksObjectsOnly (also works on constructor-built credentials, where Go returns nil) |
| VC-037 | ✅ same | VcContentAndOptionTests.ExtractField_WalksObjectsOnly (also works on constructor-built credentials, where Go returns nil) |
| VC-038 | ✅ same | VcContentAndOptionTests.ExtractField_WalksObjectsOnly (also works on constructor-built credentials, where Go returns nil) |
| VC-039 | ✅ same | VcContentAndOptionTests.ExtractField_WalksObjectsOnly (also works on constructor-built credentials, where Go returns nil) |
| VC-040 | ✅ same | VcContentAndOptionTests.Issuer_IsAStringOrAnObjectWithId |
| VC-041 | ✅ same | VcContentAndOptionTests.Issuer_IsAStringOrAnObjectWithId |
| VC-042 | ✅ same | VcContentAndOptionTests.SubjectFromJson_SplitsTheId |
| VC-043 | ✅ same | VcContentAndOptionTests.SubjectFromJson_SplitsTheId |
| VC-044 | N/A | Go internal parse helpers with no production caller; the unused .NET copies were removed |
| VC-045 | N/A | Go internal parse helpers with no production caller; the unused .NET copies were removed |
| VC-046 | N/A | Go internal parse helpers with no production caller; the unused .NET copies were removed |
| VC-047 | N/A | Go internal parse helpers with no production caller; the unused .NET copies were removed |
| VC-048 | ✅ same | VcContentAndOptionTests.Options_Defaults (default resolver is built when first needed) |
| VC-049 | ✅ same | GoHttpTests.WithoutAResolver_VerifyReadsTheDidDocumentFromTheBaseUrl; Go and .NET run on the same stub and Go-signed inputs |
| VC-050 | ✅ same | VcContentAndOptionTests.Options_Defaults (default resolver is built when first needed) |
| VC-051 | ✅ same | VcContentAndOptionTests.Constructors_RunTheChecksAndIgnoreTheKeyOption |
| VC-052 | ✅ same | VcContentAndOptionTests.Constructors_RunTheChecksAndIgnoreTheKeyOption |
| VC-053 | ✅ same | VcContentAndOptionTests.Checks_RunBeforeExpiry (run sequentially, not concurrently) |
| VC-054 | ✅ same | VcContentAndOptionTests.Constructors_RunTheChecksAndIgnoreTheKeyOption |
| VC-055 | ✅ same | VcContentAndOptionTests.Signing_StripsVerifyProof_AndRunsContentChecksFirst |
| VC-056 | ✅ same | VcContentAndOptionTests.Signing_StripsVerifyProof_AndRunsContentChecksFirst |
| VC-057 | ✅ same | VcContentAndOptionTests.JwtSigning_RefusesBuildTimeOptions |
| VC-058 | ✅ same | VcContentAndOptionTests.JsonAddCustomProof_RefusesTheKeyOption |
| VC-059 | ✅ same | VcContentAndOptionTests.ASignatureIsNotReplacedSilently |
| VC-060 | ✅ same | VcContentAndOptionTests.ASignatureIsNotReplacedSilently |
| VC-061 | ✅ same | VcContentAndOptionTests.JsonLdSigning_RefusesReplaceProof_AndNullSigners |
| VC-062 | ✅ same | VcContentAndOptionTests.JsonLdSigning_RefusesReplaceProof_AndNullSigners |
| VC-063 | ✅ same | SchemaAndJcsTests.DefaultFetchValidatesAtBuildAndAtVerify; default fetch as Go (DI-231) |
| VC-064 | ✅ same | VcContentAndOptionTests.SchemaValidation_AcceptsAValidSubject_AndRejectsABadOne Empty allOf/anyOf/oneOf/enum/type lists are ignored as by Go (SchemaAndJcsTests.Keywords). |
| VC-065 | ✅ same | VcContentAndOptionTests.SchemaValidation_AcceptsAValidSubject_AndRejectsABadOne |
| VC-066 | ✅ same | VcContentAndOptionTests.SchemaValidation_AcceptsAValidSubject_AndRejectsABadOne |
| VC-067 | ✅ same | VcContentAndOptionTests.SchemaValidation_Errors |
| VC-068 | ✅ same | VcContentAndOptionTests.SchemaValidation_Errors |
| VC-069 | ✅ same | VcContentAndOptionTests.SchemaValidation_Errors |
| VC-070 | ✅ same | VcContentAndOptionTests.SchemaValidation_Errors |
| VC-071 | ✅ same | VcContentAndOptionTests.SchemaValidation_Errors |
| VC-072 | ✅ same | VcContentAndOptionTests.SchemaValidation_RunsOnTheReconstructedSdJwt |
| VC-073 | ✅ same | VcContentAndOptionTests.ValidityWindow |
| VC-074 | ✅ same | VcContentAndOptionTests.ValidityWindow |
| VC-075 | ✅ same | VcContentAndOptionTests.ValidityWindow |
| VC-076 | ✅ same | VcContentAndOptionTests.ValidityWindow Year 0000 and instants outside years 1-9999 are read as Go reads them, clamped for comparison (VcDateLimitTests). |
| VC-077 | ✅ same | VcContentAndOptionTests.ValidityWindow |
| VC-078 | ✅ same | VcContentAndOptionTests.ValidityWindow |
| VC-079 | ✅ same | VcContentAndOptionTests.ValidityWindow |
| VC-080 | ✅ same | VcContentAndOptionTests.ValidityWindow |
| VC-081 | ✅ same | VcContentAndOptionTests.ValidityWindow |
| VC-082 | ✅ same | VcContentAndOptionTests.TimeClaims |
| VC-083 | ✅ same | VcContentAndOptionTests.TimeClaims |
| VC-084 | ✅ same | VcContentAndOptionTests.TimeClaims_MustBePositiveNumbers |
| VC-085 | ✅ same | VcContentAndOptionTests.TimeClaims_MustBePositiveNumbers |
| VC-086 | ✅ same | VcContentAndOptionTests.VcJwtTimeClaims_NeedTheExpiryOption_VcJoseDoesNot |
| VC-087 | ✅ same | VcContentAndOptionTests.VcJwtTimeClaims_NeedTheExpiryOption_VcJoseDoesNot |
| VC-088 | ✅ same | VcContentAndOptionTests.VcJwtTimeClaims_NeedTheExpiryOption_VcJoseDoesNot |
| VC-089 | ✅ same | VcContentAndOptionTests.VcJwtTimeClaims_NeedTheExpiryOption_VcJoseDoesNot |
| VC-090 | ✅ same | VcContentAndOptionTests.Revocation_SetAndClearBits (offline status list) |
| VC-091 | ✅ same | VcContentAndOptionTests.Revocation_SetAndClearBits (offline status list) |
| VC-092 | ✅ same | VcContentAndOptionTests.Revocation_SetAndClearBits (offline status list) |
| VC-093 | ✅ same | VcContentAndOptionTests.Revocation_MalformedStatus |
| VC-094 | ✅ same | VcContentAndOptionTests.Revocation_MalformedStatus |
| VC-095 | ✅ same | VcContentAndOptionTests.Revocation_MalformedStatus |
| VC-096 | ✅ same | VcContentAndOptionTests.Revocation_FailsClosed Audit: A response with no or null "data" reports not revoked, as Go (StatusListResponseTests). Default client follows redirects and reaches private hosts as Go (GoHttpTests); strictness: StatusListClient(allowPrivateHosts: false). |
| VC-097 | ✅ same | VcJsonSigningTests.SuiteFollowsTheKey; GoVcInteropTests |
| VC-098 | ✅ same | VcJsonSigningTests.SuiteFollowsTheKey; GoVcInteropTests |
| VC-099 | ✅ same | VcJsonSigningTests.SuiteFollowsTheKey; GoVcInteropTests |
| VC-100 | ✅ same | VcJsonSigningTests.SuiteFollowsTheKey; GoVcInteropTests |
| VC-101 | ✅ same | VcJsonSigningTests.UnusableKeysAreRefused |
| VC-102 | ✅ same | VcJsonSigningTests.UnusableKeysAreRefused |
| VC-103 | ✅ same | VcJsonSigningTests.UnusableKeysAreRefused |
| VC-104 | ✅ same | VcJsonSigningTests.AddProof_TakesARawP256Scalar_AddProofByKeyEitherCurve |
| VC-105 | ✅ same | VcJsonSigningTests.ASignerThatDoesNotHoldTheKeyAttachesNothing (secp256k1 signer on a P-256 method fails on length) |
| VC-106 | ✅ same | VcJsonSigningTests.RevokedMethodsAreSkippedByDefault_AndRefusedWhenPinned |
| VC-107 | ✅ same | VcJsonSigningTests.RevokedMethodsAreSkippedByDefault_AndRefusedWhenPinned |
| VC-108 | ✅ same | VcJsonSigningTests.Secp256k1ProofShapeAndContext |
| VC-109 | ✅ same | VcJsonSigningTests.Secp256k1ProofShapeAndContext |
| VC-110 | ✅ same | VcJsonSigningTests.Secp256k1ProofShapeAndContext |
| VC-111 | ✅ same | VcJsonSigningTests.AContextThatWouldChangeTheMeaningIsRefused |
| VC-112 | ✅ same | VcJsonSigningTests.FailedSigningLeavesTheDocumentAsItWas |
| VC-113 | ✅ same | VcJsonSigningTests.FailedSigningLeavesTheDocumentAsItWas |
| VC-114 | ✅ same | VcJsonSigningTests.FailedSigningLeavesTheDocumentAsItWas |
| VC-115 | ✅ same | VcJsonSigningTests.ExternalSigning; verified by Go (json_external) |
| VC-116 | ✅ same | VcJsonSigningTests.ExternalSigning; verified by Go (json_external) |
| VC-117 | ✅ same | VcJsonSigningTests.ExternalSigning; verified by Go (json_external) |
| VC-118 | ✅ same | VcJsonSigningTests.ExternalSigning_Refusals |
| VC-119 | ✅ same | VcJsonSigningTests.ExternalSigning_Refusals |
| VC-120 | ✅ same | VcJsonSigningTests.ExternalSigning; verified by Go (json_external) |
| VC-121 | ✅ same | VcJsonSigningTests.ExternalSigning; verified by Go (json_external) |
| VC-122 | ✅ same | VcJsonSigningTests.ExternalSigning_Refusals |
| VC-123 | ✅ same | VcJsonSigningTests.ExternalSigning_Refusals |
| VC-124 | ✅ same | VcJsonSigningTests.ExternalSigning_Refusals |
| VC-125 | ✅ same | VcJsonSigningTests.Serialize_AndHash_NeedAProof |
| VC-126 | ✅ same | VcJsonSigningTests.LegacyHexProof_WithASecp256k1Key_StillVerifies |
| VC-127 | ✅ same | VcJsonSigningTests.JsonWebSignature2020_Verifies_AndRejectsTamperingAndOtherKeys |
| VC-128 | ✅ same | VcJsonSigningTests.ForgedOrDowngradedProofsAreRefused |
| VC-129 | ✅ same | VcJsonSigningTests.ForgedOrDowngradedProofsAreRefused |
| VC-130 | ✅ same | VcJsonSigningTests.ProofSets_MustAllVerify_AndOneBeByTheIssuer |
| VC-131 | ✅ same | VcJsonSigningTests.ACrossDidProofSetMadeByGoVerifies, ProofSets_MustAllVerify_AndOneBeByTheIssuer; stricter than Go: one checked proof must be the issuer's |
| VC-132 | ✅ same | VcJsonSigningTests.ProofSets_MustAllVerify_AndOneBeByTheIssuer |
| VC-133 | ✅ same | VcJsonSigningTests.ProofSets_MustAllVerify_AndOneBeByTheIssuer |
| VC-134 | ✅ same | VcJsonSigningTests.ForgedOrDowngradedProofsAreRefused |
| VC-135 | ✅ same | VcJsonSigningTests.ForgedOrDowngradedProofsAreRefused |
| VC-136 | ✅ same | VcJsonSigningTests.ForgedOrDowngradedProofsAreRefused |
| VC-137 | ✅ same | VcJsonSigningTests.ForgedOrDowngradedProofsAreRefused |
| VC-138 | ✅ same | VcJsonSigningTests.ForgedOrDowngradedProofsAreRefused |
| VC-139 | ✅ same | VcJsonSigningTests.ForgedOrDowngradedProofsAreRefused |
| VC-140 | ✅ same | VcJsonSigningTests.ForgedOrDowngradedProofsAreRefused |
| VC-141 | ✅ same | VcJsonSigningTests.Hash_IsStable_CoversTheProof_AndIgnoresKeyOrder; GoVcInteropTests |
| VC-142 | ✅ same | VcJsonSigningTests.Hash_IsStable_CoversTheProof_AndIgnoresKeyOrder; GoVcInteropTests |
| VC-143 | ✅ same | VcJsonSigningTests.Hash_IsStable_CoversTheProof_AndIgnoresKeyOrder; GoVcInteropTests |
| VC-144 | ✅ same | VcJsonSigningTests.Hash_IsStable_CoversTheProof_AndIgnoresKeyOrder; GoVcInteropTests VcHashProofShapeTests: same digest or refusal for any shape of "proof". |
| VC-145 | ✅ same | VcJsonSigningTests.Hash_IsStable_CoversTheProof_AndIgnoresKeyOrder; GoVcInteropTests |
| VC-146 | ✅ same | VcJsonSigningTests.Hash_PinnedFixture |
| VC-147 | ✅ same | VcJsonSigningTests.TokenHash_IsOfTheExactString; GoVcInteropTests |
| VC-148 | ✅ same | VcJsonSigningTests.TokenHash_IsOfTheExactString; GoVcInteropTests |
| VC-149 | ✅ same | VcTokenTests.Jwt11_HeaderAndClaims; GoVcInteropTests |
| VC-150 | ✅ same | VcTokenTests.Jwt11_SigningInputIsUnchangedSinceV1131 |
| VC-151 | ✅ same | VcTokenTests.Jwt11_HeaderAndClaims; GoVcInteropTests |
| VC-152 | ✅ same | VcTokenTests.Jwt11_KeySelection |
| VC-153 | ✅ same | VcTokenTests.Jwt11_KeySelection |
| VC-154 | ✅ same | VcTokenTests.Jwt11_KeySelection |
| VC-155 | ✅ same | VcTokenTests.Jwt11_KeySelection |
| VC-156 | ✅ same | VcTokenTests.Jwt11_ExternalSignatures; GoVcInteropTests.Secp256k1Jwt_IsTheTokenGoIssues |
| VC-157 | ✅ same | VcTokenTests.Jwt11_ExternalSignatures; GoVcInteropTests.Secp256k1Jwt_IsTheTokenGoIssues |
| VC-158 | ✅ same | VcTokenTests.Jwt11_ExternalSignatures; GoVcInteropTests.Secp256k1Jwt_IsTheTokenGoIssues |
| VC-159 | ✅ same | VcTokenTests.Jwt11_AParsedTokenReSignsWithoutKeyCheck |
| VC-160 | ✅ same | VcTokenTests.Jwt11_AParsedTokenReSignsWithoutKeyCheck Non-zero trailing base64url bits are accepted as Go accepts them (GoBase64Tests). |
| VC-161 | ✅ same | VcTokenTests.Jwt11_Unsigned |
| VC-162 | ✅ same | VcTokenTests.Jwt11_Unsigned |
| VC-163 | ✅ same | VcTokenTests.Jwt11_Payload |
| VC-164 | ✅ same | VcTokenTests.Jwt11_Payload |
| VC-165 | ✅ same | VcTokenTests.Jwt11_RefusesSdBeforeResolving |
| VC-166 | ✅ same | VcTokenTests.Jwt11_RefusesSdBeforeResolving |
| VC-167 | ✅ same | VcTokenTests.Jwt11_RefusesSdTokens |
| VC-168 | ✅ same | VcTokenTests.Jwt11_RefusesSdTokens |
| VC-169 | ✅ same | VcTokenTests.Jwt11_RefusesSdTokens |
| VC-170 | ✅ same | VcSelectiveDisclosureTests.ASdJwtFromV1131InsideAPresentationIsRefused |
| VC-171 | ✅ same | VcTokenTests.Jwt11_RefusesSdTokens |
| VC-172 | ✅ same | VcTokenTests.Jose_HeaderPayloadAndRoundTrip; GoVcInteropTests |
| VC-173 | ✅ same | VcTokenTests.Jose_BuildRules |
| VC-174 | ✅ same | VcTokenTests.Jose_BuildRules |
| VC-175 | ✅ same | VcTokenTests.Jose_ParseRefuses, Jose_BuildRules |
| VC-176 | ✅ same | VcTokenTests.Jose_BuildRules |
| VC-177 | ✅ same | VcTokenTests.Jose_HeaderPayloadAndRoundTrip; GoVcInteropTests |
| VC-178 | ✅ same | VcTokenTests.Jose_ParseRefuses, Jose_BuildRules |
| VC-179 | ✅ same | VcTokenTests.Jose_ParseRefuses, Jose_BuildRules |
| VC-180 | ✅ same | VcTokenTests.Jose_ParseRefuses, Jose_BuildRules |
| VC-181 | ✅ same | VcTokenTests.Jose_BareV2ContextString |
| VC-182 | ✅ same | VcTokenTests.Jose_HeaderPayloadAndRoundTrip; GoVcInteropTests |
| VC-183 | ✅ same | VcTokenTests.Jose_SigningPathsCheckTheSignature |
| VC-184 | ✅ same | VcTokenTests.Jose_SigningPathsCheckTheSignature |
| VC-185 | ✅ same | VcTokenTests.Jose_SigningPathsCheckTheSignature |
| VC-186 | ✅ same | VcTokenTests.Jose_SigningPathsCheckTheSignature |
| VC-187 | ✅ same | VcTokenTests.Jose_SigningPathsCheckTheSignature |
| VC-188 | ✅ same | VcTokenTests.Jose_SigningPathsCheckTheSignature |
| VC-189 | ✅ same | VcTokenTests.Forgery_ThroughProofPurposeRouting |
| VC-190 | ✅ same | VcTokenTests.Forgery_ThroughTheSignerBinding |
| VC-191 | ✅ same | VcTokenTests.Forgery_ThroughTheSignerBinding |
| VC-192 | ✅ same | VcTokenTests.Forgery_ThroughTheSignerBinding |
| VC-193 | ✅ same | VcTokenTests.Forgery_IssuerShapesThatNameNoDid |
| VC-194 | ✅ same | VcSelectiveDisclosureTests.SelectivePaths; GoVcInteropTests |
| VC-195 | ✅ same | VcSelectiveDisclosureTests.SelectivePaths; GoVcInteropTests |
| VC-196 | ✅ same | VcSelectiveDisclosureTests.SelectivePaths; GoVcInteropTests |
| VC-197 | ✅ same | VcSelectiveDisclosureTests.TopLevelPathsAreRefusedAtBuild |
| VC-198 | ✅ same | VcSelectiveDisclosureTests.Decoys |
| VC-199 | ✅ same | VcSelectiveDisclosureTests.Decoys |
| VC-200 | ✅ same | VcSelectiveDisclosureTests.Decoys |
| VC-201 | ✅ same | VcSelectiveDisclosureTests.PrebuiltDisclosures |
| VC-202 | ✅ same | VcSelectiveDisclosureTests.PrebuiltDisclosures |
| VC-203 | ✅ same | VcSelectiveDisclosureTests.HashAlgorithmAndShuffle |
| VC-204 | ✅ same | VcSelectiveDisclosureTests.RevealingNothingStillFoldsTheDigestsOut |
| VC-205 | ✅ same | VcSelectiveDisclosureTests.WithoutSdAlg_TheDefaultIsSha256 |
| VC-206 | ✅ same | VcSelectiveDisclosureTests.DisclosureListIntegrity |
| VC-207 | ✅ same | VcSelectiveDisclosureTests.DisclosureListIntegrity |
| VC-208 | ✅ same | VcSelectiveDisclosureTests.DisclosureListIntegrity |
| VC-209 | ✅ same | VcSelectiveDisclosureTests.HashAlgorithmAndShuffle |
| VC-210 | ✅ same | VcSelectiveDisclosureTests.VcJwtMustNotCarrySdMachinery |
| VC-211 | ✅ same | VcSelectiveDisclosureTests.VcJwtMustNotCarrySdMachinery |
| VC-212 | ✅ same | VcSelectiveDisclosureTests.VcJwtMustNotCarrySdMachinery |
| VC-213 | ✅ same | VcSelectiveDisclosureTests.NothingOutsideTheSubjectMayBeDisclosable |
| VC-214 | ✅ same | VcSelectiveDisclosureTests.NothingOutsideTheSubjectMayBeDisclosable |
| VC-215 | ✅ same | VcSelectiveDisclosureTests.ADisclosureCannotIntroduceASecuredClaim |
| VC-216 | ✅ same | VcSelectiveDisclosureTests.ADisclosureCannotIntroduceASecuredClaim |
| VC-217 | ✅ same | VcSelectiveDisclosureTests.SubjectClaimsAreDisclosable |
| VC-218 | ✅ same | VcSelectiveDisclosureTests.SelectivePaths; GoVcInteropTests |
| VC-219 | ✅ same | VcSelectiveDisclosureTests.Holder_DecodesAndPresentsASubset |
| VC-220 | ✅ same | VcSelectiveDisclosureTests.Holder_DecodesAndPresentsASubset |
| VC-221 | ✅ same | VcSelectiveDisclosureTests.Holder_DecodesAndPresentsASubset |
| VC-222 | ✅ same | VcSelectiveDisclosureTests.Decoys |
| VC-223 | ✅ same | VcSelectiveDisclosureTests.Holder_CannotPresentWithoutDisclosuresOrSignature |
| VC-224 | ✅ same | VcSelectiveDisclosureTests.Holder_CannotPresentWithoutDisclosuresOrSignature |
| VC-225 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_BaseAndDerivedVerify; GoVcInteropTests.GoSdBaseProof_DerivesHere |
| VC-226 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_BaseAndDerivedVerify; GoVcInteropTests.GoSdBaseProof_DerivesHere |
| VC-227 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_Refusals |
| VC-228 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_AnOlderSecp256k1BaseProofStillDerivesAndVerifies |
| VC-229 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_BaseAndDerivedVerify; GoVcInteropTests.GoSdBaseProof_DerivesHere |
| VC-230 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_DerivedThatRevealsNoIssuerVerifies; a derived credential revealing no issuer has no issuer to bind |
| VC-231 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_BaseAndDerivedVerify; GoVcInteropTests.GoSdBaseProof_DerivesHere |
| VC-232 | ✅ same | VcSelectiveDisclosureTests.DotPathsToPointers |
| VC-233 | ✅ same | VcSelectiveDisclosureTests.DotPathsToPointers |
| VC-234 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_TamperedRevealIsRejected |
| VC-235 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_Refusals |
| VC-236 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_Refusals |
| VC-237 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_ADerivedCredentialInsideASignedPresentation |
| VC-238 | ✅ same | VcSelectiveDisclosureTests.EcdsaSd_BaseAndDerivedVerify; GoVcInteropTests.GoSdBaseProof_DerivesHere |
