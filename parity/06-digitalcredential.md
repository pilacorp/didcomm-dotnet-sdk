# 6. digitalcredential (SD-JWT VC): parity with go-credential-sdk v1.14.1

Tests are in Tests/Credential/DigitalCredential. "govec" means checked by running Go on .NET output.

DC-A01 | ✅ same | DcCredential.Parse, Serialize
DC-A02 | ✅ same | DcCredential.Hash
DC-A03 | ✅ same | DcCredential.IssueAsync, Validate, IssueRequest
DC-A04 | ✅ same | DcCredential.PresentAsync, PresentRequest, KeyBindingRequest
DC-A05 | ✅ same | DcCredential.VerifyAsync, VerifyResult
DC-A06 | ✅ same | DigitalCredentialCode, DigitalCredentialException, DcPolicyException, KeyBindingUnsupportedException
DC-A07 | ✅ same | VerifyOptions.AllowedAlgs
DC-A08 | ✅ same | VerifyOptions.KeyBinding, IgnoreUncheckedKbJwt, KeyBindingMode
DC-A09 | ✅ same | VerifyOptions.Audience, Nonce, MaxKbAge
DC-A10 | ✅ same | VerifyOptions.CredentialAudience, ClockSkew, Now
DC-A12 | ✅ same | VerifyOptions.StatusChecker, SkipStatusCheck, AcceptedStatus, IStatusChecker
DC-A13 | ✅ same | VerifyOptions.AcceptedIssuers, AcceptedVcts, ExtendedVctMatch
DC-A14 | ✅ same | VerifyOptions.TypeMetadata, OptionalTypeMetadata, AllDisclosures
DC-A15 | ✅ same | IssuerSigningKey, IssuerPublicKey
DC-A16 | ✅ same | IIssuerKeyResolver, IssuerNotSupportedException, NoUsableKeyException
DC-A17 | ✅ same | IssuerKeys.Select
DC-A18 | ✅ same | IssuerKeys.Chain
DC-A19 | ✅ same | IssuerMetadataResolver, IssuerMetadataResolverOptions
DC-A20 | ✅ same | RedirectPolicy.SameOrigin, To, Any
DC-A21 | ✅ same | IssuerMetadataResolver.MetadataUrl
DC-A22 | ✅ same | FetchException, FetchError
DC-A26 | ✅ same | StatusList.New, FromBytes, Get, Set, Bytes
DC-A27 | ✅ same | StatusList.Encode, Decode
DC-A28 | ✅ same | StatusList.IssueTokenAsync, StatusListTokenClaims
DC-A29 | ✅ same | StatusRef.Validate
DC-A30 | ✅ same | StatusChecker, StatusCheckerOptions
DC-A31 | ✅ same | StatusListException, StatusListError, FetchException
DC-A32 | ✅ same | TypeMetadataDocument and its parts, Encode, EncodedTypeMetadata.Parse
DC-A33 | ✅ same | TypeMetadataIntegrity.Create, Check
DC-A34 | ✅ same | ITypeMetadataResolver, TypeMetadataRef, TypeMetadataResolvers.Static, Chain
DC-A35 | ✅ same | HttpTypeMetadataResolver, HttpTypeMetadataResolverOptions
DC-A36 | ✅ same | TypeMetadata.LoadAsync
DC-A37 | ✅ same | TypeMetadata.ValidateClaims, ValidateIssuance
DC-A38 | ✅ same | TypeMetadataException, TypeMetadataError
DC-A39 | ✅ same | internal SafeHttp, OriginList, FreshCache, Uris, Sri, JsonInt
DC-001 | ✅ same | CredentialTests.SerializeAndHash
DC-002 | ✅ same | CredentialTests.SerializeAndHash
DC-003 | ✅ same | CredentialTests.ParseRefusesMalformed, ParseLimitsAndStructureOnly
DC-004 | ✅ same | CredentialTests.ParseLimitsAndStructureOnly
DC-005 | N/A | no empty credential object exists: the constructor is private (Parse, IssueAsync, PresentAsync only)
DC-006 | ✅ same | IssueTests.OutputFormAndPlainClaims
DC-007 | ✅ same | IssueTests.OptionalForms
DC-008 | ✅ same | IssueTests.OutputFormAndPlainClaims
DC-009 | ✅ same | IssueTests.OutputFormAndPlainClaims
DC-010 | ✅ same | IssueTests.OutputFormAndPlainClaims
DC-011 | ✅ same | IssueTests.OutputFormAndPlainClaims
DC-012 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-013 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-014 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-015 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-016 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-017 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-018 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-019 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-020 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-021 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-022 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-023 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-024 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-025 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-026 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-027 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-028 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-029 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-030 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-031 | ✅ same | IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-032 | ✅ same | IssueTests.KeyAndSignerErrors (unsupported curve; an off-curve key cannot be built with BouncyCastle)
DC-033 | ✅ same | IssueTests.KeyAndSignerErrors
DC-034 | ✅ same | IssueTests.OversizeIsSignedButNotRead
DC-035 | ✅ same | TypeMetadataTests.IssuanceChecks (an empty Metadata object cannot be built in .NET)
DC-036 | ✅ same | TypeMetadataTests.IssuanceChecks (an empty Metadata object cannot be built in .NET)
DC-037 | ✅ same | TypeMetadataTests.Figure30
DC-038 | ✅ same | PresentTests.AncestorsNeverDescendants; CredentialTests.PresentsLikeGo
DC-039 | ✅ same | PresentTests.AncestorsNeverDescendants; CredentialTests.PresentsLikeGo
DC-040 | ✅ same | PresentTests.AncestorsNeverDescendants; CredentialTests.PresentsLikeGo
DC-041 | ✅ same | PresentTests.Arrays
DC-042 | ✅ same | PresentTests.Arrays
DC-043 | ✅ same | PresentTests.Arrays
DC-044 | ✅ same | PresentTests.Arrays
DC-045 | ✅ same | PresentTests.BadPath
DC-046 | ✅ same | PresentTests.BadPath
DC-047 | ✅ same | PresentTests.AncestorsNeverDescendants; CredentialTests.PresentsLikeGo
DC-048 | ✅ same | PresentTests.KeyBindingCases
DC-049 | ✅ same | PresentTests.KeyBindingCases
DC-050 | ✅ same | PresentTests.KeyBindingCases
DC-051 | ✅ same | PresentTests.KeyBindingCases
DC-052 | ✅ same | PresentTests.KeyBindingCases
DC-053 | ✅ same | PresentTests.CnfForms
DC-054 | ✅ same | PresentTests.CnfForms
DC-055 | ✅ same | PresentTests.CnfForms
DC-056 | ✅ same | PresentTests.CnfForms
DC-057 | ✅ same | PresentTests.CnfForms
DC-058 | ✅ same | PresentTests.ConcealedCnf
DC-059 | ✅ same | PresentTests.UnsupportedHeader
DC-060 | ✅ same | VerifyTests.Draft19Example
DC-061 | ✅ same | VerifyTests.Draft19ViaIssuerMetadata
DC-062 | ✅ same | CredentialTests.VerifiesGoPresentation; Go accepts the .NET presentation (govec)
DC-063 | ✅ same | VerifyTests.TypInvalid
DC-064 | ✅ same | VerifyTests.MalformedStructure, MalformedClaims
DC-065 | ✅ same | VerifyTests.MalformedStructure, MalformedClaims
DC-066 | ✅ same | VerifyTests.SignatureAndAlg
DC-067 | ✅ same | VerifyTests.SignatureAndAlg
DC-068 | ✅ same | VerifyTests.SignatureAndAlg
DC-069 | ✅ same | VerifyTests.SignatureAndAlg
DC-070 | ✅ same | VerifyTests.MalformedStructure, MalformedClaims
DC-071 | ✅ same | VerifyTests.MalformedStructure, MalformedClaims
DC-072 | ✅ same | VerifyTests.IssuerResolution (078 also Cancellation)
DC-073 | ✅ same | VerifyTests.IssuerResolution (078 also Cancellation)
DC-074 | ✅ same | VerifyTests.IssuerResolution (078 also Cancellation)
DC-075 | ✅ same | VerifyTests.Draft19Example
DC-076 | ✅ same | VerifyTests.IssuerResolution (078 also Cancellation)
DC-077 | ✅ same | VerifyTests.IssuerResolution (078 also Cancellation)
DC-078 | ✅ same | VerifyTests.IssuerResolution (078 also Cancellation)
DC-079 | ✅ same | VerifyTests.IssuerResolution (078 also Cancellation)
DC-080 | ✅ same | VerifyTests.IssuerResolution (078 also Cancellation)
DC-081 | ✅ same | VerifyTests.IssuerResolution (078 also Cancellation)
DC-082 | ✅ same | VerifyTests.IssuerResolution (P-384; an off-curve key cannot be built with BouncyCastle, BadKey takes the same branch)
DC-083 | ✅ same | VerifyTests.Draft19Example
DC-084 | ✅ same | IssuerMetadataTests.RedirectToHttp
DC-085 | ✅ same | VerifyTests.Disclosures
DC-086 | ✅ same | VerifyTests.Disclosures
DC-087 | ✅ same | VerifyTests.Disclosures
DC-088 | ✅ same | VerifyTests.TimeAndAudience
DC-089 | ✅ same | VerifyTests.TimeAndAudience
DC-090 | ✅ same | VerifyTests.MalformedClaims, MalformedStructure
DC-091 | ✅ same | VerifyTests.TimeAndAudience
DC-092 | ✅ same | VerifyTests.TimeAndAudience
DC-093 | ✅ same | VerifyTests.MalformedClaims, MalformedStructure
DC-094 | ✅ same | VerifyTests.TimeAndAudience
DC-095 | ✅ same | VerifyTests.TimeAndAudience
DC-099 | ✅ same | VerifyTests.MalformedClaims, MalformedStructure
DC-100 | ✅ same | VerifyTests.MalformedClaims, MalformedStructure
DC-101 | ✅ same | VerifyTests.MalformedClaims, MalformedStructure
DC-102 | ✅ same | VerifyTests.AcceptedTypes
DC-103 | ✅ same | VerifyTests.AcceptedTypes
DC-104 | ✅ same | VerifyTests.AcceptedTypes
DC-105 | ✅ same | VerifyTests.AcceptedTypes
DC-106 | ✅ same | VerifyTests.KeyBindingPolicy
DC-107 | ✅ same | VerifyTests.KeyBindingPolicy
DC-108 | ✅ same | VerifyTests.KeyBindingPolicy
DC-109 | ✅ same | VerifyTests.KeyBindingPolicy
DC-110 | ✅ same | VerifyTests.Draft19Example
DC-111 | ✅ same | VerifyTests.Draft19Example
DC-112 | ✅ same | VerifyTests.KeyBindingPolicy
DC-113 | ✅ same | VerifyTests.KeyBindingPolicy
DC-114 | ✅ same | VerifyTests.KeyBindingPolicy
DC-115 | ✅ same | VerifyTests.KeyBindingPolicy
DC-116 | ✅ same | VerifyTests.KeyBindingPolicy
DC-117 | ✅ same | VerifyTests.KeyBindingPolicy
DC-118 | ✅ same | VerifyTests.TimeAndAudience
DC-119 | ✅ same | VerifyTests.KeyBindingPolicy
DC-120 | ✅ same | VerifyTests.KeyBindingPolicy
DC-121 | ✅ same | VerifyTests.KeyBindingPolicy
DC-122 | ✅ same | VerifyTests.StatusPolicy
DC-123 | ✅ same | VerifyTests.StatusPolicy
DC-124 | ✅ same | VerifyTests.StatusPolicy
DC-125 | ✅ same | VerifyTests.StatusPolicy
DC-126 | ✅ same | VerifyTests.StatusPolicy
DC-127 | ✅ same | VerifyTests.MalformedClaims, MalformedStructure
DC-128 | ✅ same | VerifyTests.StatusPolicy
DC-129 | ✅ same | VerifyTests.MalformedClaims, MalformedStructure
DC-130 | ✅ same | VerifyTests.StatusIndexReadByValue
DC-131 | ✅ same | VerifyTests.StatusIndexNotAnInteger
DC-132 | ✅ same | VerifyTests.StatusIndexPastEveryList
DC-133 | ✅ same | VerifyTests.StatusPolicy
DC-134 | ✅ same | VerifyTests.Cancellation, StatusPolicy
DC-135 | ✅ same | VerifyTests.StatusPolicy
DC-140 | ✅ same | VerifyTests.Cancellation, StatusPolicy
DC-141 | N/A | options are one VerifyOptions record: a property cannot be passed twice
DC-142 | ✅ same | VerifyTests.OptionValidation
DC-143 | ✅ same | VerifyTests.NullResolverAndUnsupportedAlg (null checker/option means unset; there is no null context)
DC-144 | ✅ same | VerifyTests.OptionValidation
DC-145 | ✅ same | VerifyTests.NullResolverAndUnsupportedAlg
DC-146 | ✅ same | VerifyTests.OptionValidation
DC-147 | ✅ same | VerifyTests.OptionValidation
DC-149 | ✅ same | VerifyTests.OptionValidation (a null metadata resolver means unset)
DC-150 | ✅ same | VerifyTests.OptionValidation
DC-151 | ✅ same | TypeMetadataTests.Figure30
DC-152 | ✅ same | VerifyTests.TypeMetadataDuringVerify
DC-153 | ✅ same | VerifyTests.TypeMetadataDuringVerify
DC-154 | ✅ same | VerifyTests.TypeMetadataDuringVerify
DC-155 | ✅ same | VerifyTests.TypeMetadataDuringVerify
DC-156 | ✅ same | VerifyTests.TypeMetadataDuringVerify
DC-157 | ✅ same | VerifyTests.TypeMetadataDuringVerify
DC-158 | ✅ same | VerifyTests.TypeMetadataDuringVerify
DC-159 | ✅ same | VerifyTests.TypeMetadataDuringVerify
DC-160 | ✅ same | VerifyTests.TypeMetadataDuringVerify
DC-161 | ✅ same | IssuerMetadataTests.Select
DC-162 | ✅ same | IssuerMetadataTests.Select
DC-163 | ✅ same | IssuerMetadataTests.Select
DC-165 | ✅ same | IssuerMetadataTests.Chain
DC-166 | ✅ same | IssuerMetadataTests.Chain
DC-167 | ✅ same | IssuerMetadataTests.Chain
DC-168 | ✅ same | IssuerMetadataTests.Chain
DC-169 | ✅ same | IssuerMetadataTests.Chain
DC-170 | ✅ same | IssuerMetadataTests.MetadataUrl
DC-171 | ✅ same | IssuerMetadataTests.MetadataUrl, PathSentAsWritten
DC-172 | ✅ same | IssuerMetadataTests.NotSupported
DC-173 | ✅ same | IssuerMetadataTests.NotSupported
DC-174 | ✅ same | IssuerMetadataTests.NotSupported
DC-175 | ✅ same | IssuerMetadataTests.NotSupported
DC-176 | ✅ same | IssuerMetadataTests.InlineKeys
DC-177 | ✅ same | IssuerMetadataTests.JwksUri
DC-178 | ✅ same | IssuerMetadataTests.CacheLifetime
DC-179 | ✅ same | IssuerMetadataTests.CacheLifetime
DC-180 | ✅ same | IssuerMetadataTests.CacheLifetime
DC-181 | ✅ same | IssuerMetadataTests.CacheLifetime
DC-182 | ✅ same | IssuerMetadataTests.CacheBudget
DC-183 | ✅ same | IssuerMetadataTests.NoUsableKey
DC-184 | ✅ same | IssuerMetadataTests.NoUsableKey
DC-185 | ✅ same | IssuerMetadataTests.NoUsableKey
DC-186 | ✅ same | IssuerMetadataTests.NoUsableKey
DC-187 | ✅ same | IssuerMetadataTests.KeyWalk
DC-188 | ✅ same | IssuerMetadataTests.KeyWalk
DC-189 | ✅ same | IssuerMetadataTests.KeyWalk
DC-190 | ✅ same | IssuerMetadataTests.KeyWalk
DC-191 | ✅ same | IssuerMetadataTests.RetrievalErrors
DC-192 | ✅ same | IssuerMetadataTests.RetrievalErrors
DC-193 | ✅ same | IssuerMetadataTests.DefaultClientRefusesLoopback
DC-194 | ✅ same | IssuerMetadataTests.RedirectToHttp
DC-195 | ✅ same | IssuerMetadataTests.RedirectPolicies
DC-196 | ✅ same | IssuerMetadataTests.RedirectPolicies
DC-197 | ✅ same | IssuerMetadataTests.RedirectPolicies
DC-198 | ✅ same | IssuerMetadataTests.TrustList
DC-199 | ✅ same | IssuerMetadataTests.TrustList
DC-200 | ✅ same | IssuerMetadataTests.TrustList
DC-201 | ✅ same | IssuerMetadataTests.BadEntries
DC-202 | ✅ same | IssuerMetadataTests.BadEntries
DC-203 | ✅ same | IssuerMetadataTests.BadEntries
DC-248 | ✅ same | StatusListTests.Draft42Examples
DC-249 | ✅ same | StatusListTests.Index917
DC-250 | ✅ same | StatusListTests.AppendixC
DC-251 | ✅ same | StatusListTests.Decoding
DC-252 | ✅ same | StatusListTests.Decoding
DC-253 | ✅ same | StatusListTests.Decoding
DC-254 | ✅ same | StatusListTests.Decoding
DC-255 | ✅ same | StatusListTests.Bounds
DC-256 | ✅ same | StatusListTests.Bounds
DC-257 | ✅ same | StatusListTests.Bounds
DC-258 | ✅ same | StatusListTests.IssuedTokenMatchesGo; Go verifies and decodes the .NET token (govec)
DC-259 | ✅ same | StatusListTests.IssuedTokenMatchesGo; Go verifies and decodes the .NET token (govec)
DC-260 | ✅ same | StatusListTests.TokenRefused
DC-261 | ✅ same | StatusListTests.TokenRefused
DC-262 | ✅ same | StatusListTests.TokenRefused
DC-263 | ✅ same | StatusListTests.IssuedTokenMatchesGo (TimeSpan resolves 100 ns, so at most 7 fraction digits)
DC-264 | ✅ same | StatusListTests.Values, ReadsGoToken
DC-265 | ✅ same | StatusListTests.Values, ReadsGoToken
DC-266 | ✅ same | StatusListTests.BadClaims
DC-267 | ✅ same | StatusListTests.SignatureTypeAndConfig
DC-268 | ✅ same | StatusListTests.BadClaims
DC-269 | ✅ same | StatusListTests.SignatureTypeAndConfig
DC-270 | ✅ same | StatusListTests.BadClaims
DC-271 | ✅ same | StatusListTests.BadClaims
DC-272 | ✅ same | StatusListTests.BadClaims
DC-273 | ✅ same | StatusListTests.SkewAndMaxAge
DC-274 | ✅ same | StatusListTests.BadClaims
DC-275 | ✅ same | StatusListTests.BadClaims
DC-276 | ✅ same | StatusListTests.SignatureTypeAndConfig
DC-277 | ✅ same | StatusListTests.SignatureTypeAndConfig
DC-278 | ✅ same | StatusListTests.SignatureTypeAndConfig
DC-279 | ✅ same | StatusListTests.SignatureTypeAndConfig
DC-280 | ✅ same | StatusListTests.SkewAndMaxAge
DC-281 | ✅ same | StatusListTests.ExpiresWhileDecoding
DC-282 | ✅ same | StatusListTests.Schemes
DC-283 | ✅ same | StatusListTests.Schemes
DC-284 | ✅ same | StatusListTests.Schemes
DC-285 | ✅ same | StatusListTests.Fetching
DC-286 | ✅ same | StatusListTests.Fetching
DC-287 | ✅ same | StatusListTests.Fetching
DC-288 | ✅ same | StatusListTests.Fetching
DC-289 | ✅ same | StatusListTests.Cache
DC-290 | ✅ same | StatusListTests.Cache
DC-291 | ✅ same | StatusListTests.Cache
DC-292 | ✅ same | StatusListTests.Cache
DC-293 | ✅ same | StatusListTests.CacheBudgetAndOrder
DC-294 | ✅ same | StatusListTests.CacheBudgetAndOrder, ConcurrentFetchesOutOfOrder
DC-295 | ✅ same | StatusListTests.ConcurrentFetchesOutOfOrder
DC-296 | ✅ same | TypeMetadataTests.Figure30
DC-297 | ✅ same | TypeMetadataTests.Chain
DC-298 | ✅ same | TypeMetadataTests.Chain
DC-299 | ✅ same | TypeMetadataTests.Chain
DC-300 | ✅ same | TypeMetadataTests.Chain
DC-301 | ✅ same | TypeMetadataTests.Chain
DC-302 | ✅ same | TypeMetadataTests.Chain
DC-303 | ✅ same | TypeMetadataTests.ChildCannot
DC-304 | ✅ same | TypeMetadataTests.InvalidDocument
DC-305 | ✅ same | TypeMetadataTests.InvalidDocument
DC-306 | ✅ same | TypeMetadataTests.ValidRendering, InvalidDocument
DC-307 | ✅ same | TypeMetadataTests.Locales
DC-308 | ✅ same | TypeMetadataTests.Locales
DC-309 | ✅ same | TypeMetadataTests.ValidRendering, InvalidDocument
DC-310 | ✅ same | TypeMetadataTests.ChildCannot
DC-311 | ✅ same | TypeMetadataTests.BadClaimMetadata, ClaimLimitsAndPhaseOrder
DC-312 | ✅ same | TypeMetadataTests.InvalidDocument
DC-313 | ✅ same | TypeMetadataTests.InvalidDocument, NotADocument
DC-314 | ✅ same | TypeMetadataTests.InvalidDocument
DC-315 | ✅ same | TypeMetadataTests.BadClaimMetadata, ClaimLimitsAndPhaseOrder
DC-316 | ✅ same | TypeMetadataTests.Merge
DC-317 | ✅ same | TypeMetadataTests.Merge
DC-318 | ✅ same | TypeMetadataTests.ValidRendering, InvalidDocument
DC-319 | ✅ same | TypeMetadataTests.EncodeMatchesGo (bytes equal to Go json.Marshal)
DC-320 | ✅ same | TypeMetadataTests.EncodeMatchesGo (bytes equal to Go json.Marshal)
DC-321 | ✅ same | TypeMetadataTests.Chain (there is no null context)
DC-322 | ✅ same | TypeMetadataTests.Integrity
DC-323 | ✅ same | TypeMetadataTests.Integrity
DC-324 | ✅ same | TypeMetadataTests.Integrity
DC-325 | ✅ same | TypeMetadataTests.Integrity
DC-326 | ✅ same | TypeMetadataTests.Integrity, Figure30
DC-327 | ✅ same | TypeMetadataTests.ValidateClaims
DC-328 | ✅ same | TypeMetadataTests.ValidateClaims
DC-329 | ✅ same | TypeMetadataTests.ValidateClaims
DC-330 | ✅ same | TypeMetadataTests.ValidateClaims
DC-331 | ✅ same | TypeMetadataTests.ValidateClaims
DC-332 | ✅ same | TypeMetadataTests.ValidateClaims
DC-333 | ✅ same | TypeMetadataTests.ValidateClaims
DC-334 | ✅ same | TypeMetadataTests.ValidateClaims
DC-335 | ✅ same | TypeMetadataTests.ValidateArgumentsAndBudget
DC-336 | ✅ same | TypeMetadataTests.Figure30
DC-337 | ✅ same | TypeMetadataTests.ValidateArgumentsAndBudget
DC-338 | ✅ same | TypeMetadataTests.NotFoundWithoutRequest
DC-339 | ✅ same | TypeMetadataTests.HttpResolver
DC-340 | ✅ same | TypeMetadataTests.HttpResolver
DC-341 | ✅ same | TypeMetadataTests.HttpResolver
DC-342 | ✅ same | TypeMetadataTests.FullCache
DC-343 | ✅ same | TypeMetadataTests.BlockedAndRedirects
DC-344 | ✅ same | TypeMetadataTests.BlockedAndRedirects
DC-345 | ✅ same | IssuerMetadataTests.BadEntries
DC-346 | ✅ same | TypeMetadataTests.StaticAndChain
DC-347 | ✅ same | TypeMetadataTests.StaticAndChain
DC-348 | ✅ same | IssuerMetadataTests.DefaultClientRefusesLoopback
DC-349 | ✅ same | IssuerMetadataTests.Addresses (reuses ResolverGuard.IsPublicAddress)
DC-350 | ✅ same | IssuerMetadataTests.Addresses (reuses ResolverGuard.IsPublicAddress)
DC-351 | ✅ same | IssuerMetadataTests.DefaultClientUsesNoProxy
DC-352 | ✅ same | IssuerMetadataTests.Fetching
DC-353 | ✅ same | IssuerMetadataTests.EveryHop, RedirectToHttp
DC-354 | ✅ same | IssuerMetadataTests.SecondHopJudgedAgainstFirstUrl
DC-355 | ✅ same | IssuerMetadataTests.Fetching
DC-356 | ✅ same | IssuerMetadataTests.Fetching
DC-357 | ✅ same | IssuerMetadataTests.RetrievalErrors, JwksUri
DC-358 | ✅ same | IssuerMetadataTests.RetrievalErrors
DC-359 | ✅ same | IssuerMetadataTests.Fetching
DC-360 | ✅ same | IssuerMetadataTests.Fetching
DC-361 | ✅ same | IssuerMetadataTests.Freshness
DC-362 | ✅ same | IssuerMetadataTests.Freshness
DC-363 | ✅ same | IssuerMetadataTests.Freshness
DC-364 | ✅ same | IssuerMetadataTests.EveryHop
DC-365 | ✅ same | IssuerMetadataTests.UriCheck
DC-366 | ✅ same | IssuerMetadataTests.UriCheck
DC-367 | ✅ same | IssuerMetadataTests.UriCheck
DC-368 | ✅ same | IssuerMetadataTests.StringOrUri
