# Module 2: Verifiable Presentations

Checked against go-credential-sdk v1.14.1. Go interop in both directions: JSON-LD (P-256, secp256k1, external proof), VC 1.1 JWT and vp+jwt, each carrying JSON-LD, JWT, vc+jwt, vc+sd-jwt and ecdsa-sd credentials, verified with embedded credential validation, expiry, challenge and domain.

Deliberate difference: JSON-LD verification requires every checked proof to be signed by `holder` (Go does not compare them).

Differential audit: both SDKs were fed the same inputs for every behaviour case.

| ID | Result | Test / reason |
|---|---|---|
| VP-A01 | ✅ same | PresentationConfig.Init |
| VP-A02 | ✅ same | IPresentation, PresentationContents, PresentationData |
| VP-A03 | ✅ same | IPresentation, PresentationContents, PresentationData |
| VP-A04 | ✅ same | Presentation.ParsePresentation(WithValidation); Json/Jwt/JosePresentation; GoVpInteropTests |
| VP-A05 | ✅ same | Presentation.ParsePresentation(WithValidation); Json/Jwt/JosePresentation; GoVpInteropTests |
| VP-A06 | ✅ same | Presentation.ParsePresentation(WithValidation); Json/Jwt/JosePresentation; GoVpInteropTests |
| VP-A07 | ✅ same | Presentation.ParsePresentation(WithValidation); Json/Jwt/JosePresentation; GoVpInteropTests |
| VP-A08 | ✅ same | Presentation.ParsePresentation(WithValidation); Json/Jwt/JosePresentation; GoVpInteropTests |
| VP-A09 | ✅ same | AddProofByProvider, AddProof, GetSigningInput, CreateProofSigning, AddCustomProof (plus .NET AddProofByKey) |
| VP-A10 | ✅ same | AddProofByProvider, AddProof, GetSigningInput, CreateProofSigning, AddCustomProof (plus .NET AddProofByKey) |
| VP-A11 | ✅ same | AddProofByProvider, AddProof, GetSigningInput, CreateProofSigning, AddCustomProof (plus .NET AddProofByKey) |
| VP-A12 | ✅ same | AddProofByProvider, AddProof, GetSigningInput, CreateProofSigning, AddCustomProof (plus .NET AddProofByKey) |
| VP-A13 | ✅ same | JosePresentation.Hash |
| VP-A14 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A15 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A16 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A17 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A18 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A19 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A20 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A21 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A22 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A23 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A24 | ✅ same | PresentationOpts (plus .NET-only WithOffline); ErrAudienceUnbound is the message constant Presentation.ErrAudienceUnbound |
| VP-A25 | ✅ same | JosePresentation.TypeVpJwt / TypeJose |
| VP-001 | ✅ same | VpBuildAndParseTests.ParsePresentation_DetectsTheFormat |
| VP-002 | ✅ same | VpBuildAndParseTests.ParsePresentation_DetectsTheFormat |
| VP-003 | ✅ same | VpBuildAndParseTests.ParsePresentation_DetectsTheFormat |
| VP-004 | ✅ same | VpBuildAndParseTests.ParsePresentation_DetectsTheFormat |
| VP-005 | ✅ same | VpBuildAndParseTests.ParsePresentation_StripsQuotesAndWhitespace |
| VP-006 | ✅ same | VpBuildAndParseTests.ParsePresentation_DetectsTheFormat |
| VP-007 | ✅ same | VpBuildAndParseTests.ParsePresentation_DetectsTheFormat |
| VP-008 | ✅ same | VpBuildAndParseTests.ParsePresentation_DetectsTheFormat |
| VP-009 | ✅ same | VpBuildAndParseTests.ParsePresentation_DetectsTheFormat |
| VP-010 | ✅ same | GoHttpTests.WithoutAResolver_VerifyReadsTheDidDocumentFromTheBaseUrl; Go and .NET run on the same stub and Go-signed inputs (success and failure) |
| VP-011 | ✅ same | VpBuildAndParseTests.RoundTrips |
| VP-012 | ✅ same | VpBuildAndParseTests.RoundTrips |
| VP-013 | ✅ same | VpBuildAndParseTests.JwtAndJoseParsers_Refuse |
| VP-014 | ✅ same | VpBuildAndParseTests.JwtAndJoseParsers_Refuse |
| VP-015 | ✅ same | VpBuildAndParseTests.JwtAndJoseParsers_Refuse |
| VP-016 | ✅ same | VpBuildAndParseTests.JwtAndJoseParsers_Refuse |
| VP-017 | ✅ same | VpBuildAndParseTests.JwtAndJoseParsers_Refuse |
| VP-018 | ✅ same | VpBuildAndParseTests.VpJwtShape |
| VP-019 | ✅ same | VpBuildAndParseTests.VpJwtShape |
| VP-020 | ✅ same | VpBuildAndParseTests.VpJwtShape |
| VP-021 | ✅ same | VpBuildAndParseTests.VpJwtShape |
| VP-022 | ✅ same | VpBuildAndParseTests.VpJwtShape |
| VP-023 | ✅ same | VpBuildAndParseTests.VpJwtShape |
| VP-024 | ✅ same | VpBuildAndParseTests.VpJwtBuilder_RefusesAV1Context |
| VP-025 | ✅ same | VpBuildAndParseTests.VpJwtCredentialsMustBeEnveloped |
| VP-026 | ✅ same | VpBuildAndParseTests.VpJwtCredentialsMustBeEnveloped |
| VP-027 | ✅ same | VpBuildAndParseTests.VpJwtCredentialsMustBeEnveloped |
| VP-028 | ✅ same | VpBuildAndParseTests.VpJwtCredentialsMustBeEnveloped |
| VP-029 | ✅ same | VpBuildAndParseTests.VpJwtCredentialsMustBeEnveloped |
| VP-030 | ✅ same | VpBuildAndParseTests.Contents_ShapeOfTheDocument |
| VP-031 | ✅ same | VpBuildAndParseTests.Contents_ShapeOfTheDocument |
| VP-032 | ✅ same | VpBuildAndParseTests.Contents_ShapeOfTheDocument |
| VP-033 | ✅ same | VpBuildAndParseTests.Contents_ShapeOfTheDocument |
| VP-034 | ✅ same | VpBuildAndParseTests.Contents_RefuseBadContextEntries |
| VP-035 | ✅ same | VpBuildAndParseTests.Contents_ShapeOfTheDocument |
| VP-036 | ✅ same | VpBuildAndParseTests.Contents_ShapeOfTheDocument |
| VP-037 | ✅ same | VpBuildAndParseTests.Builders_RefuseNullAndUnsignedCredentials |
| VP-038 | ✅ same | VpBuildAndParseTests.Serialize_BeforeAndAfterSigning |
| VP-039 | ✅ same | VpBuildAndParseTests.Serialize_BeforeAndAfterSigning |
| VP-040 | ✅ same | VpBuildAndParseTests.Serialize_BeforeAndAfterSigning |
| VP-041 | ✅ same | VpBuildAndParseTests.Constructors_RunTheChecks |
| VP-042 | ✅ same | VpBuildAndParseTests.Jwt11_HeaderAndClaims; GoVpInteropTests.Secp256k1JwtPresentation_IsTheTokenGoIssues |
| VP-043 | ✅ same | VpBuildAndParseTests.Jwt11_HeaderAndClaims; GoVpInteropTests.Secp256k1JwtPresentation_IsTheTokenGoIssues |
| VP-044 | ✅ same | VpBuildAndParseTests.Jwt11_HeaderAndClaims; GoVpInteropTests.Secp256k1JwtPresentation_IsTheTokenGoIssues |
| VP-045 | ✅ same | VpBuildAndParseTests.Jwt11_HeaderAndClaims; GoVpInteropTests.Secp256k1JwtPresentation_IsTheTokenGoIssues |
| VP-046 | ✅ same | VpBuildAndParseTests.Jwt11_HeaderAndClaims; GoVpInteropTests.Secp256k1JwtPresentation_IsTheTokenGoIssues |
| VP-047 | ✅ same | VpBuildAndParseTests.Jwt11_HeaderAndClaims; GoVpInteropTests.Secp256k1JwtPresentation_IsTheTokenGoIssues |
| VP-048 | ✅ same | VpBuildAndParseTests.Jwt11_HeaderAndClaims; GoVpInteropTests.Secp256k1JwtPresentation_IsTheTokenGoIssues |
| VP-049 | ✅ same | VpBuildAndParseTests.Jwt11_HeaderAndClaims; GoVpInteropTests.Secp256k1JwtPresentation_IsTheTokenGoIssues |
| VP-050 | ✅ same | VpBuildAndParseTests.ChallengeAndDomainAtSigningTimeOverwrite |
| VP-051 | ✅ same | VpBuildAndParseTests.Jwt11_HeaderAndClaims; GoVpInteropTests.Secp256k1JwtPresentation_IsTheTokenGoIssues |
| VP-052 | ✅ same | VpBuildAndParseTests.Jose_HeaderPayloadAndHash; GoVpInteropTests.VpJwtPayload_IsTheOneGoWrites |
| VP-053 | ✅ same | VpBuildAndParseTests.Jose_HeaderPayloadAndHash; GoVpInteropTests.VpJwtPayload_IsTheOneGoWrites |
| VP-054 | ✅ same | VpBuildAndParseTests.Jose_HeaderPayloadAndHash; GoVpInteropTests.VpJwtPayload_IsTheOneGoWrites |
| VP-055 | ✅ same | VpBuildAndParseTests.Jose_HeaderPayloadAndHash; GoVpInteropTests.VpJwtPayload_IsTheOneGoWrites |
| VP-056 | ✅ same | VpBuildAndParseTests.Jose_HeaderPayloadAndHash; GoVpInteropTests.VpJwtPayload_IsTheOneGoWrites |
| VP-057 | ✅ same | VpBuildAndParseTests.ChallengeAndDomainAtSigningTimeOverwrite |
| VP-058 | ✅ same | VpBuildAndParseTests.Jose_Envelopes |
| VP-059 | ✅ same | VpBuildAndParseTests.Jose_Envelopes |
| VP-060 | ✅ same | VpBuildAndParseTests.Jose_Envelopes |
| VP-061 | ✅ same | VpBuildAndParseTests.Jose_Envelopes |
| VP-062 | ✅ same | VpBuildAndParseTests.Jose_HeaderPayloadAndHash; GoVpInteropTests.VpJwtPayload_IsTheOneGoWrites |
| VP-063 | ✅ same | VpBuildAndParseTests.Jose_HeaderPayloadAndHash; GoVpInteropTests.VpJwtPayload_IsTheOneGoWrites |
| VP-064 | ✅ same | VpBuildAndParseTests.Jose_Envelopes |
| VP-065 | ✅ same | VpSignAndVerifyTests.TokenSigning_DigestAndShapes |
| VP-066 | ✅ same | VpSignAndVerifyTests.TokenSigning_DigestAndShapes |
| VP-067 | ✅ same | VpSignAndVerifyTests.TokenSigning_DigestAndShapes |
| VP-068 | ✅ same | VpSignAndVerifyTests.TokenSigning_DigestAndShapes |
| VP-069 | ✅ same | VpSignAndVerifyTests.TokenSigning_DigestAndShapes |
| VP-070 | ✅ same | VpSignAndVerifyTests.TokenSigning_DigestAndShapes |
| VP-071 | ✅ same | VpSignAndVerifyTests.ExternalSigningOfTokens |
| VP-072 | ✅ same | VpSignAndVerifyTests.ExternalSigningOfTokens |
| VP-073 | ✅ same | VpSignAndVerifyTests.SigningRefusesBuildTimeOptions |
| VP-074 | ✅ same | VpSignAndVerifyTests.SigningRefusesBuildTimeOptions |
| VP-075 | ✅ same | VpSignAndVerifyTests.ReSigning |
| VP-076 | ✅ same | VpSignAndVerifyTests.ReSigning |
| VP-077 | ✅ same | VpSignAndVerifyTests.ReSigning |
| VP-078 | ✅ same | VpSignAndVerifyTests.ReSigning |
| VP-079 | ✅ same | VpSignAndVerifyTests.SigningIgnoresVerifyOnlyOptions_AndRunsContentChecksFirst |
| VP-080 | ✅ same | VpSignAndVerifyTests.SigningIgnoresVerifyOnlyOptions_AndRunsContentChecksFirst (vp+jwt also checks before the signer; Go signs then rolls back) |
| VP-081 | ✅ same | VpSignAndVerifyTests.JsonSuites; GoVpInteropTests |
| VP-082 | ✅ same | VpSignAndVerifyTests.JsonSuites; GoVpInteropTests |
| VP-083 | ✅ same | VpSignAndVerifyTests.JsonSuites; GoVpInteropTests |
| VP-084 | ✅ same | VpSignAndVerifyTests.JsonSuites; GoVpInteropTests |
| VP-085 | ✅ same | VpSignAndVerifyTests.HolderShapes |
| VP-086 | ✅ same | VpSignAndVerifyTests.HolderShapes |
| VP-087 | ✅ same | VpSignAndVerifyTests.RevokedKeys |
| VP-088 | ✅ same | VpSignAndVerifyTests.RevokedKeys |
| VP-089 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomainAreSigned_AndEmbeddedCredentialsKept |
| VP-090 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomainAreSigned_AndEmbeddedCredentialsKept |
| VP-091 | ✅ same | VpSignAndVerifyTests.UndefinedTermsFailSigning |
| VP-092 | ✅ same | VpSignAndVerifyTests.UndefinedTermsFailSigning |
| VP-093 | ✅ same | VpSignAndVerifyTests.ProofSet_AndReplaceProof |
| VP-094 | ✅ same | VpSignAndVerifyTests.ProofSet_AndReplaceProof |
| VP-095 | ✅ same | VpSignAndVerifyTests.ExternalJsonSigning; verified by Go (vp_json_external) |
| VP-096 | ✅ same | VpSignAndVerifyTests.ExternalJsonSigning_Refusals |
| VP-097 | ✅ same | VpSignAndVerifyTests.ExternalJsonSigning_Refusals |
| VP-098 | ✅ same | VpSignAndVerifyTests.ExternalJsonSigning_Refusals |
| VP-099 | ✅ same | VpSignAndVerifyTests.ExternalJsonSigning; verified by Go (vp_json_external) |
| VP-100 | ✅ same | VpSignAndVerifyTests.ExternalJsonSigning; verified by Go (vp_json_external) |
| VP-101 | ✅ same | VpSignAndVerifyTests.ExternalJsonSigning_Refusals |
| VP-102 | ✅ same | VpSignAndVerifyTests.ExternalJsonSigning_Refusals |
| VP-103 | ✅ same | VpSignAndVerifyTests.Verify_AlwaysChecksTheProof_AndNamesAnUnsignedToken |
| VP-104 | ✅ same | VpSignAndVerifyTests.Verify_AlwaysChecksTheProof_AndNamesAnUnsignedToken |
| VP-105 | ✅ same | VpSignAndVerifyTests.HolderForgeryThroughTheSignerBinding |
| VP-106 | ✅ same | VpSignAndVerifyTests.HolderForgeryThroughTheSignerBinding |
| VP-107 | ✅ same | VpSignAndVerifyTests.HolderForgeryThroughTheSignerBinding |
| VP-108 | ✅ same | VpSignAndVerifyTests.HolderForgeryThroughTheSignerBinding |
| VP-109 | ✅ same | VpSignAndVerifyTests.TamperedAudienceFailsTheSignature |
| VP-110 | ✅ same | VpSignAndVerifyTests.VpJwtTimeClaimsAreCheckedOnEveryVerification |
| VP-111 | ✅ same | VpSignAndVerifyTests.OlderAndForeignJsonProofs |
| VP-112 | ✅ same | VpSignAndVerifyTests.OlderAndForeignJsonProofs |
| VP-113 | ✅ same | VpSignAndVerifyTests.OlderAndForeignJsonProofs |
| VP-114 | ✅ same | VpSignAndVerifyTests.ProofSet_AndReplaceProof (a proof by a DID other than holder is refused: .NET holder binding) |
| VP-115 | ✅ same | VpSignAndVerifyTests.ProofSet_AndReplaceProof (a proof by a DID other than holder is refused: .NET holder binding) |
| VP-116 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomain |
| VP-117 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomain |
| VP-118 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomain |
| VP-119 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomain |
| VP-120 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomain |
| VP-121 | ✅ same | VpSignAndVerifyTests.ExpectedValuesAtParseImplyVerification |
| VP-122 | ✅ same | VpSignAndVerifyTests.Verify_AlwaysChecksTheProof_AndNamesAnUnsignedToken |
| VP-123 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomainAreSigned_AndEmbeddedCredentialsKept |
| VP-124 | ✅ same | VpSignAndVerifyTests.DomainSets |
| VP-125 | ✅ same | VpSignAndVerifyTests.DomainSets |
| VP-126 | ✅ same | VpSignAndVerifyTests.ProofSet_AndReplaceProof (a proof by a DID other than holder is refused: .NET holder binding) |
| VP-127 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomain |
| VP-128 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomain |
| VP-129 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomain |
| VP-130 | ✅ same | VpSignAndVerifyTests.ChallengeAndDomain |
| VP-131 | ✅ same | VpSignAndVerifyTests.ValidityWindowAndLeeway |
| VP-132 | ✅ same | VpSignAndVerifyTests.Jwt11TokenWindow |
| VP-133 | ✅ same | VpSignAndVerifyTests.Jwt11TokenWindow |
| VP-134 | ✅ same | VpSignAndVerifyTests.ValidityWindowAndLeeway |
| VP-135 | ✅ same | VpSignAndVerifyTests.ValidityWindowAndLeeway |
| VP-136 | ✅ same | VpSignAndVerifyTests.ValidityWindowAndLeeway |
| VP-137 | ✅ same | VpSignAndVerifyTests.ValidityWindowAndLeeway |
| VP-138 | ✅ same | VpSignAndVerifyTests.ValidityWindowAndLeeway |
| VP-139 | ✅ same | VpSignAndVerifyTests.MalformedDates |
| VP-140 | ✅ same | VpSignAndVerifyTests.MalformedDates |
| VP-141 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials; GoVpInteropTests |
| VP-142 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials; GoVpInteropTests |
| VP-143 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials; GoVpInteropTests |
| VP-144 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials; GoVpInteropTests |
| VP-145 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials_GetTheResolverAndLeeway; EmbeddedResolverTests (the presentation resolver is always forwarded, so a base URL in the vc options is never read, as Go) |
| VP-146 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials_GetTheResolverAndLeeway |
| VP-147 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials_GetTheResolverAndLeeway |
| VP-148 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials; GoVpInteropTests |
| VP-149 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials_Errors |
| VP-150 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials_Errors |
| VP-151 | ✅ same | VpSignAndVerifyTests.EmbeddedCredentials_Errors |
| VP-152 | ✅ same | VpSignAndVerifyTests.HolderShapes (no public parsed-contents model, as in Go; the holder id is what signing and binding use) |
| VP-153 | ✅ same | VpSignAndVerifyTests.AccessorsAndDefaults |
| VP-154 | ✅ same | VpSignAndVerifyTests.AccessorsAndDefaults |
| VP-155 | ✅ same | GoHttpTests (redirect targets, 9-redirect limit, loopback); strictness: new VerificationMethodResolver(url, allowPrivateHosts: false) |
| VP-156 | ✅ same | VpSignAndVerifyTests.AccessorsAndDefaults |
| VP-157 | ✅ same | VpSignAndVerifyTests.AccessorsAndDefaults |
