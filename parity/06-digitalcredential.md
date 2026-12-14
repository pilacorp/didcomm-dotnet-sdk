# 6. digitalcredential (SD-JWT VC): parity with go-credential-sdk v1.14.1

Tests are in Tests/Credential/DigitalCredential. "govec" means checked by running Go on .NET output.
"differential vs Go" means an independent audit fed Go v1.14.1 and this SDK the same input and saw the same
decision, bytes and error class. The DC-A rows are API names, proven only through the cases below.

DC-A01 | ✅ same | DcCredential.Parse, Serialize
DC-A02 | ✅ same | DcCredential.Hash
DC-A03 | ✅ same | DcCredential.IssueAsync, Validate, IssueRequest
DC-A04 | ✅ same | DcCredential.PresentAsync, PresentRequest, KeyBindingRequest
DC-A05 | ✅ same | DcCredential.VerifyAsync, VerifyResult
DC-A06 | ✅ same | DigitalCredentialCode, DigitalCredentialException, DcPolicyException, KeyBindingUnsupportedException
DC-A07 | ✅ same | VerifyOptions.AllowedAlgs
DC-A08 | ✅ same | VerifyOptions.KeyBinding, IgnoreUncheckedKbJwt, KeyBindingMode
DC-A09 | ✅ same | VerifyOptions.Audience, Nonce, MaxKbAge
DC-A10 | ✅ same | VerifyOptions.CredentialAudience, ClockSkew, Now, RejectFutureIat, IatCheck (Go main), DidResolver, DidResolverOptions, DidKeyInfo (Go main didresolver)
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
DC-001 | ✅ same | differential vs Go; CredentialTests.SerializeAndHash
DC-002 | ✅ same | differential vs Go; CredentialTests.SerializeAndHash
DC-003 | ✅ same | differential vs Go; CredentialTests.ParseRefusesMalformed, ParseLimitsAndStructureOnly
DC-004 | ✅ same | differential vs Go; CredentialTests.ParseLimitsAndStructureOnly
DC-005 | N/A | re-checked: DcCredential is a class with a private constructor (Parse, IssueAsync, PresentAsync only), so Go's zero value cannot exist
DC-006 | ✅ same | differential vs Go; IssueTests.OutputFormAndPlainClaims
DC-007 | ✅ same | differential vs Go; IssueTests.OptionalForms
DC-008 | ✅ same | differential vs Go; IssueTests.OutputFormAndPlainClaims
DC-009 | ✅ same | differential vs Go; IssueTests.OutputFormAndPlainClaims
DC-010 | ✅ same | differential vs Go; IssueTests.OutputFormAndPlainClaims
DC-011 | ✅ same | differential vs Go; IssueTests.OutputFormAndPlainClaims
DC-012 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-013 | ✅ same | differential vs Go; empty VCT; Go given a lone surrogate as bytes ED A0 80 and .NET as U+D800 decide the same; IssueTests.RefusesRequest, LoneSurrogate (012 also KeyAndSignerErrors)
DC-014 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-015 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-016 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-017 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-018 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-019 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-020 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-021 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-022 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-023 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-024 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-025 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-026 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-027 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-028 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-029 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-030 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-031 | ✅ same | differential vs Go; IssueTests.RefusesRequest (012 also KeyAndSignerErrors)
DC-032 | ✅ same | differential vs Go; IssueTests.KeyAndSignerErrors (unsupported curve; an off-curve key cannot be built with BouncyCastle)
DC-033 | ✅ same | differential vs Go; IssueTests.KeyAndSignerErrors
DC-034 | ✅ same | differential vs Go; IssueTests.OversizeIsSignedButNotRead
DC-035 | ✅ same | differential vs Go; TypeMetadataTests.IssuanceChecks (an empty Metadata object cannot be built in .NET)
DC-036 | ✅ same | differential vs Go; TypeMetadataTests.IssuanceChecks (an empty Metadata object cannot be built in .NET)
DC-037 | ✅ same | differential vs Go; TypeMetadataTests.Figure30
DC-038 | ✅ same | differential vs Go; PresentTests.AncestorsNeverDescendants; CredentialTests.PresentsLikeGo
DC-039 | ✅ same | differential vs Go; PresentTests.AncestorsNeverDescendants; CredentialTests.PresentsLikeGo
DC-040 | ✅ same | differential vs Go; PresentTests.AncestorsNeverDescendants; CredentialTests.PresentsLikeGo
DC-041 | ✅ same | differential vs Go; PresentTests.Arrays
DC-042 | ✅ same | differential vs Go; PresentTests.Arrays
DC-043 | ✅ same | differential vs Go; PresentTests.Arrays
DC-044 | ✅ same | differential vs Go; PresentTests.Arrays
DC-045 | ✅ same | differential vs Go; PresentTests.BadPath
DC-046 | ✅ same | differential vs Go; PresentTests.BadPath
DC-047 | ✅ same | differential vs Go; PresentTests.AncestorsNeverDescendants; CredentialTests.PresentsLikeGo
DC-048 | ✅ same | differential vs Go; PresentTests.KeyBindingCases
DC-049 | ✅ same | differential vs Go; PresentTests.KeyBindingCases
DC-050 | ✅ same | differential vs Go; PresentTests.KeyBindingCases
DC-051 | ✅ same | differential vs Go; PresentTests.KeyBindingCases
DC-052 | ✅ same | differential vs Go; PresentTests.KeyBindingCases
DC-053 | ✅ same | differential vs Go; PresentTests.CnfForms
DC-054 | ✅ same | differential vs Go; PresentTests.CnfForms
DC-055 | ✅ same | differential vs Go; PresentTests.CnfForms
DC-056 | ✅ same | differential vs Go; PresentTests.CnfForms
DC-057 | ✅ same | differential vs Go; PresentTests.CnfForms
DC-058 | ✅ same | differential vs Go; PresentTests.ConcealedCnf
DC-059 | ✅ same | differential vs Go; PresentTests.UnsupportedHeader
DC-060 | ✅ same | differential vs Go; VerifyTests.Draft19Example
DC-061 | ✅ same | differential vs Go; VerifyTests.Draft19ViaIssuerMetadata
DC-062 | ✅ same | differential vs Go; CredentialTests.VerifiesGoPresentation; Go accepts the .NET presentation (govec)
DC-063 | ✅ same | differential vs Go; VerifyTests.TypInvalid
DC-064 | ✅ same | differential vs Go; VerifyTests.MalformedStructure, MalformedClaims
DC-065 | ✅ same | differential vs Go; VerifyTests.MalformedStructure, MalformedClaims
DC-066 | ✅ same | differential vs Go; VerifyTests.SignatureAndAlg
DC-067 | ✅ same | differential vs Go; VerifyTests.SignatureAndAlg
DC-068 | ✅ same | differential vs Go; VerifyTests.SignatureAndAlg
DC-069 | ✅ same | differential vs Go; VerifyTests.SignatureAndAlg
DC-070 | ✅ same | differential vs Go; VerifyTests.MalformedStructure, MalformedClaims
DC-071 | ✅ same | differential vs Go; VerifyTests.MalformedStructure, MalformedClaims
DC-072 | ✅ same | differential vs Go; VerifyTests.IssuerResolution (078 also Cancellation)
DC-073 | ✅ same | differential vs Go; VerifyTests.IssuerResolution (078 also Cancellation)
DC-074 | ✅ same | differential vs Go; VerifyTests.IssuerResolution (078 also Cancellation)
DC-075 | ✅ same | differential vs Go; VerifyTests.Draft19Example
DC-076 | ✅ same | differential vs Go; VerifyTests.IssuerResolution (078 also Cancellation)
DC-077 | ✅ same | differential vs Go; VerifyTests.IssuerResolution (078 also Cancellation)
DC-078 | ✅ same | differential vs Go; VerifyTests.IssuerResolution (078 also Cancellation)
DC-079 | ✅ same | differential vs Go; VerifyTests.IssuerResolution (078 also Cancellation)
DC-080 | ✅ same | differential vs Go; VerifyTests.IssuerResolution (078 also Cancellation)
DC-081 | ✅ same | differential vs Go; VerifyTests.IssuerResolution (078 also Cancellation)
DC-082 | ✅ same | differential vs Go; VerifyTests.IssuerResolution (P-384; an off-curve key cannot be built with BouncyCastle, BadKey takes the same branch)
DC-083 | ✅ same | differential vs Go; VerifyTests.Draft19Example
DC-084 | ✅ same | differential vs Go; IssuerMetadataTests.RedirectToHttp
DC-085 | ✅ same | differential vs Go; VerifyTests.Disclosures
DC-086 | ✅ same | differential vs Go; VerifyTests.Disclosures
DC-087 | ✅ same | differential vs Go; VerifyTests.Disclosures
DC-088 | ✅ same | differential vs Go; VerifyTests.TimeAndAudience
DC-089 | ✅ same | differential vs Go; VerifyTests.TimeAndAudience
DC-090 | ✅ same | differential vs Go; VerifyTests.MalformedClaims, MalformedStructure
DC-091 | ✅ same | differential vs Go; VerifyTests.TimeAndAudience
DC-092 | ✅ same | differential vs Go; VerifyTests.TimeAndAudience
DC-093 | ✅ same | differential vs Go; VerifyTests.MalformedClaims, MalformedStructure
DC-094 | ✅ same | Go main 6b347dd (v1.15.0), not v1.14.1: an iat that is not a NumericDate is MALFORMED; VerifyTests.TimeAndAudience
DC-095 | ✅ same | Go main: a future iat is accepted unless the verifier asks (VerifyOptions.RejectFutureIat); VerifyTests.TimeAndAudience, RejectFutureIat
DC-099 | ✅ same | differential vs Go; VerifyTests.MalformedClaims, MalformedStructure
DC-100 | ✅ same | differential vs Go; VerifyTests.MalformedClaims, MalformedStructure
DC-101 | ✅ same | differential vs Go; VerifyTests.MalformedClaims, MalformedStructure
DC-102 | ✅ same | differential vs Go; VerifyTests.AcceptedTypes
DC-103 | ✅ same | differential vs Go; VerifyTests.AcceptedTypes
DC-104 | ✅ same | differential vs Go; VerifyTests.AcceptedTypes
DC-105 | ✅ same | differential vs Go; VerifyTests.AcceptedTypes
DC-106 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-107 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-108 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-109 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-110 | ✅ same | differential vs Go; VerifyTests.Draft19Example
DC-111 | ✅ same | differential vs Go; VerifyTests.Draft19Example
DC-112 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-113 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-114 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-115 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-116 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-117 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-118 | ✅ same | differential vs Go; VerifyTests.TimeAndAudience
DC-119 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-120 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-121 | ✅ same | differential vs Go; VerifyTests.KeyBindingPolicy
DC-122 | ✅ same | differential vs Go; VerifyTests.StatusPolicy
DC-123 | ✅ same | differential vs Go; VerifyTests.StatusPolicy
DC-124 | ✅ same | differential vs Go; VerifyTests.StatusPolicy
DC-125 | ✅ same | differential vs Go; VerifyTests.StatusPolicy
DC-126 | ✅ same | differential vs Go; VerifyTests.StatusPolicy
DC-127 | ✅ same | differential vs Go; VerifyTests.MalformedClaims, MalformedStructure
DC-128 | ✅ same | differential vs Go; VerifyTests.StatusPolicy
DC-129 | ✅ same | differential vs Go; VerifyTests.MalformedClaims, MalformedStructure
DC-130 | ✅ same | differential vs Go; VerifyTests.StatusIndexReadByValue
DC-131 | ✅ same | differential vs Go; VerifyTests.StatusIndexNotAnInteger
DC-132 | ✅ same | differential vs Go; VerifyTests.StatusIndexPastEveryList
DC-133 | ✅ same | differential vs Go; VerifyTests.StatusPolicy
DC-134 | ✅ same | differential vs Go; VerifyTests.Cancellation, StatusPolicy
DC-135 | ✅ same | differential vs Go; VerifyTests.StatusPolicy
DC-140 | ✅ same | differential vs Go; VerifyTests.Cancellation, StatusPolicy
DC-141 | N/A | re-checked: options are one VerifyOptions record; naming a property twice in an initializer does not compile (CS1912)
DC-142 | ✅ same | differential vs Go; VerifyTests.OptionValidation
DC-143 | ✅ same | differential vs Go; VerifyTests.NullResolverAndUnsupportedAlg (null checker/option means unset; there is no null context)
DC-144 | ✅ same | differential vs Go; VerifyTests.OptionValidation
DC-145 | ✅ same | differential vs Go; VerifyTests.NullResolverAndUnsupportedAlg
DC-146 | ✅ same | differential vs Go; VerifyTests.OptionValidation
DC-147 | ✅ same | differential vs Go; VerifyTests.OptionValidation
DC-149 | ✅ same | differential vs Go; VerifyTests.OptionValidation (a null metadata resolver means unset)
DC-150 | ✅ same | differential vs Go; VerifyTests.OptionValidation
DC-151 | ✅ same | differential vs Go; TypeMetadataTests.Figure30
DC-152 | ✅ same | differential vs Go; VerifyTests.TypeMetadataDuringVerify
DC-153 | ✅ same | differential vs Go; VerifyTests.TypeMetadataDuringVerify
DC-154 | ✅ same | differential vs Go; VerifyTests.TypeMetadataDuringVerify
DC-155 | ✅ same | differential vs Go; VerifyTests.TypeMetadataDuringVerify
DC-156 | ✅ same | differential vs Go; VerifyTests.TypeMetadataDuringVerify
DC-157 | ✅ same | differential vs Go; VerifyTests.TypeMetadataDuringVerify
DC-158 | ✅ same | differential vs Go; VerifyTests.TypeMetadataDuringVerify
DC-159 | ✅ same | differential vs Go; VerifyTests.TypeMetadataDuringVerify
DC-160 | ✅ same | differential vs Go; VerifyTests.TypeMetadataDuringVerify
DC-161 | ✅ same | differential vs Go; IssuerMetadataTests.Select
DC-162 | ✅ same | differential vs Go; IssuerMetadataTests.Select
DC-163 | ✅ same | differential vs Go; IssuerMetadataTests.Select
DC-165 | ✅ same | differential vs Go; IssuerMetadataTests.Chain
DC-166 | ✅ same | differential vs Go; IssuerMetadataTests.Chain
DC-167 | ✅ same | differential vs Go; IssuerMetadataTests.Chain
DC-168 | ✅ same | differential vs Go; IssuerMetadataTests.Chain
DC-169 | ✅ same | differential vs Go; IssuerMetadataTests.Chain
DC-170 | ✅ same | differential vs Go; IssuerMetadataTests.MetadataUrl
DC-171 | ✅ same | differential vs Go; IssuerMetadataTests.MetadataUrl, PathSentAsWritten
DC-172 | ✅ same | differential vs Go; IssuerMetadataTests.NotSupported
DC-173 | ✅ same | differential vs Go; IssuerMetadataTests.NotSupported
DC-174 | ✅ same | differential vs Go; IssuerMetadataTests.NotSupported
DC-175 | ✅ same | differential vs Go; IssuerMetadataTests.NotSupported
DC-176 | ✅ same | differential vs Go; IssuerMetadataTests.InlineKeys
DC-177 | ✅ same | differential vs Go; IssuerMetadataTests.JwksUri
DC-178 | ✅ same | differential vs Go; 3599.999 s / 3600 s on both sides with a controlled clock; GoHttpCacheTests.MetadataLifetime
DC-179 | ✅ same | differential vs Go; IssuerMetadataTests.CacheLifetime
DC-180 | ✅ same | differential vs Go; IssuerMetadataTests.CacheLifetime
DC-181 | ✅ same | differential vs Go; IssuerMetadataTests.CacheLifetime
DC-182 | ✅ same | differential vs Go; same budget script and four random 600-call scripts give the same hits and misses; GoHttpCacheTests.MetadataBudget, MetadataRandomScript
DC-183 | ✅ same | differential vs Go; IssuerMetadataTests.NoUsableKey
DC-184 | ✅ same | differential vs Go; IssuerMetadataTests.NoUsableKey
DC-185 | ✅ same | differential vs Go; IssuerMetadataTests.NoUsableKey
DC-186 | ✅ same | differential vs Go; IssuerMetadataTests.NoUsableKey
DC-187 | ✅ same | differential vs Go; IssuerMetadataTests.KeyWalk
DC-188 | ✅ same | differential vs Go; IssuerMetadataTests.KeyWalk
DC-189 | ✅ same | differential vs Go; IssuerMetadataTests.KeyWalk
DC-190 | ✅ same | differential vs Go; IssuerMetadataTests.KeyWalk
DC-191 | ✅ same | differential vs Go; IssuerMetadataTests.RetrievalErrors
DC-192 | ✅ same | differential vs Go; IssuerMetadataTests.RetrievalErrors
DC-193 | ✅ same | differential vs Go; IssuerMetadataTests.DefaultClientRefusesLoopback
DC-194 | ✅ same | differential vs Go; IssuerMetadataTests.RedirectToHttp
DC-195 | ✅ same | differential vs Go; IssuerMetadataTests.RedirectPolicies
DC-196 | ✅ same | differential vs Go; IssuerMetadataTests.RedirectPolicies
DC-197 | ✅ same | differential vs Go; IssuerMetadataTests.RedirectPolicies
DC-198 | ✅ same | differential vs Go; IssuerMetadataTests.TrustList
DC-199 | ✅ same | differential vs Go; IssuerMetadataTests.TrustList
DC-200 | ✅ same | differential vs Go; IssuerMetadataTests.TrustList
DC-201 | ✅ same | differential vs Go; IssuerMetadataTests.BadEntries
DC-202 | ✅ same | differential vs Go; IssuerMetadataTests.BadEntries
DC-203 | ✅ same | differential vs Go; IssuerMetadataTests.BadEntries
DC-248 | ✅ same | differential vs Go; StatusListTests.Draft42Examples
DC-249 | ✅ same | differential vs Go; StatusListTests.Index917
DC-250 | ✅ same | differential vs Go; StatusListTests.AppendixC
DC-251 | ✅ same | differential vs Go; StatusListTests.Decoding
DC-252 | ✅ same | differential vs Go; StatusListTests.Decoding
DC-253 | ✅ same | differential vs Go; StatusListTests.Decoding
DC-254 | ✅ same | differential vs Go; StatusListTests.Decoding
DC-255 | ✅ same | differential vs Go; StatusListTests.Bounds
DC-256 | ✅ same | differential vs Go; StatusListTests.Bounds
DC-257 | ✅ same | differential vs Go; StatusListTests.Bounds
DC-258 | ✅ same | differential vs Go; StatusListTests.IssuedTokenMatchesGo; Go verifies and decodes the .NET token (govec)
DC-259 | ✅ same | differential vs Go; StatusListTests.IssuedTokenMatchesGo; Go verifies and decodes the .NET token (govec)
DC-260 | ✅ same | differential vs Go; StatusListTests.TokenRefused
DC-261 | ✅ same | differential vs Go; StatusListTests.TokenRefused
DC-262 | ✅ same | differential vs Go; StatusListTests.TokenRefused
DC-263 | ✅ same | differential vs Go; StatusListTests.IssuedTokenMatchesGo (TimeSpan resolves 100 ns, so at most 7 fraction digits)
DC-264 | ✅ same | differential vs Go; StatusListTests.Values, ReadsGoToken
DC-265 | ✅ same | differential vs Go; StatusListTests.Values, ReadsGoToken
DC-266 | ✅ same | differential vs Go; StatusListTests.BadClaims
DC-267 | ✅ same | differential vs Go; StatusListTests.SignatureTypeAndConfig
DC-268 | ✅ same | differential vs Go; StatusListTests.BadClaims
DC-269 | ✅ same | differential vs Go; StatusListTests.SignatureTypeAndConfig
DC-270 | ✅ same | differential vs Go; StatusListTests.BadClaims
DC-271 | ✅ same | differential vs Go; StatusListTests.BadClaims
DC-272 | ✅ same | differential vs Go; StatusListTests.BadClaims
DC-273 | ✅ same | differential vs Go; StatusListTests.SkewAndMaxAge
DC-274 | ✅ same | differential vs Go; StatusListTests.BadClaims
DC-275 | ✅ same | differential vs Go; StatusListTests.BadClaims
DC-276 | ✅ same | differential vs Go; StatusListTests.SignatureTypeAndConfig
DC-277 | ✅ same | differential vs Go; StatusListTests.SignatureTypeAndConfig
DC-278 | ✅ same | differential vs Go; StatusListTests.SignatureTypeAndConfig
DC-279 | ✅ same | differential vs Go; StatusListTests.SignatureTypeAndConfig
DC-280 | ✅ same | differential vs Go; GoStatusCacheTests.MaxAgeEndsTheCacheEntry
DC-281 | ✅ same | differential vs Go; decode slots held on both sides while the clock moves; GoStatusCacheTests.ExpiresWhileWaitingForADecodeSlot
DC-282 | ✅ same | differential vs Go; StatusListTests.Schemes
DC-283 | ✅ same | differential vs Go; StatusListTests.Schemes
DC-284 | ✅ same | differential vs Go; StatusListTests.Schemes
DC-285 | ✅ same | differential vs Go; StatusListTests.Fetching
DC-286 | ✅ same | differential vs Go; StatusListTests.Fetching
DC-287 | ✅ same | differential vs Go; StatusListTests.Fetching
DC-288 | ✅ same | differential vs Go; StatusListTests.Fetching
DC-289 | ✅ same | differential vs Go; GoStatusCacheTests.CacheKey
DC-290 | ✅ same | differential vs Go; GoStatusCacheTests.CacheLifetime
DC-291 | ✅ same | differential vs Go; StatusListTests.Cache
DC-292 | ✅ same | differential vs Go; GoStatusCacheTests.GrownList
DC-293 | ✅ same | differential vs Go; GoStatusCacheTests.CacheBudget, CacheEntryCost (Go counts cap(list), so for list sizes that are not a multiple of 8 KiB its estimate is a little higher)
DC-294 | ✅ same | differential vs Go; GoStatusCacheTests.GrownList, OutOfOrderFetches
DC-295 | ✅ same | differential vs Go; GoStatusCacheTests.OutOfOrderFetches
DC-296 | ✅ same | differential vs Go; TypeMetadataTests.Figure30
DC-297 | ✅ same | differential vs Go; TypeMetadataTests.Chain
DC-298 | ✅ same | differential vs Go; TypeMetadataTests.Chain
DC-299 | ✅ same | differential vs Go; TypeMetadataTests.Chain
DC-300 | ✅ same | differential vs Go; TypeMetadataTests.Chain
DC-301 | ✅ same | differential vs Go; TypeMetadataTests.Chain
DC-302 | ✅ same | differential vs Go; TypeMetadataTests.Chain
DC-303 | ✅ same | differential vs Go; TypeMetadataTests.ChildCannot
DC-304 | ✅ same | differential vs Go; TypeMetadataTests.InvalidDocument
DC-305 | ✅ same | differential vs Go; TypeMetadataTests.InvalidDocument
DC-306 | ✅ same | differential vs Go; TypeMetadataTests.ValidRendering, InvalidDocument
DC-307 | ✅ same | differential vs Go; TypeMetadataTests.Locales
DC-308 | ✅ same | differential vs Go; TypeMetadataTests.Locales
DC-309 | ✅ same | differential vs Go; TypeMetadataTests.ValidRendering, InvalidDocument
DC-310 | ✅ same | differential vs Go; TypeMetadataTests.ChildCannot
DC-311 | ✅ same | differential vs Go; TypeMetadataTests.BadClaimMetadata, ClaimLimitsAndPhaseOrder
DC-312 | ✅ same | differential vs Go; TypeMetadataTests.InvalidDocument
DC-313 | ✅ same | differential vs Go; TypeMetadataTests.InvalidDocument, NotADocument
DC-314 | ✅ same | differential vs Go; TypeMetadataTests.InvalidDocument
DC-315 | ✅ same | differential vs Go; TypeMetadataTests.BadClaimMetadata, ClaimLimitsAndPhaseOrder
DC-316 | ✅ same | differential vs Go; TypeMetadataTests.Merge; Go main keeps the full 64-bit index: TypeMetadataTests.PathIndexKeepsItsFull64Bits
DC-317 | ✅ same | differential vs Go; TypeMetadataTests.Merge
DC-318 | ✅ same | differential vs Go; TypeMetadataTests.ValidRendering, InvalidDocument
DC-319 | ✅ same | differential vs Go; TypeMetadataTests.EncodeMatchesGo (bytes equal to Go json.Marshal)
DC-320 | ✅ same | differential vs Go; TypeMetadataTests.EncodeMatchesGo (bytes equal to Go json.Marshal)
DC-321 | ✅ same | differential vs Go; TypeMetadataTests.Chain (there is no null context)
DC-322 | ✅ same | differential vs Go; TypeMetadataTests.Integrity
DC-323 | ✅ same | differential vs Go; TypeMetadataTests.Integrity
DC-324 | ✅ same | differential vs Go; TypeMetadataTests.Integrity
DC-325 | ✅ same | differential vs Go; TypeMetadataTests.Integrity
DC-326 | ✅ same | differential vs Go; TypeMetadataTests.Integrity, Figure30
DC-327 | ✅ same | differential vs Go; TypeMetadataTests.ValidateClaims
DC-328 | ✅ same | differential vs Go; TypeMetadataTests.ValidateClaims
DC-329 | ✅ same | differential vs Go; TypeMetadataTests.ValidateClaims
DC-330 | ✅ same | differential vs Go; TypeMetadataTests.ValidateClaims
DC-331 | ✅ same | differential vs Go; TypeMetadataTests.ValidateClaims
DC-332 | ✅ same | differential vs Go; TypeMetadataTests.ValidateClaims
DC-333 | ✅ same | differential vs Go; TypeMetadataTests.ValidateClaims
DC-334 | ✅ same | differential vs Go; TypeMetadataTests.ValidateClaims
DC-335 | N/A | re-checked: TypeMetadata is a class with a private constructor, made only by LoadAsync, so unloaded metadata cannot exist
DC-336 | ✅ same | differential vs Go; TypeMetadataTests.Figure30
DC-337 | ✅ same | differential vs Go; TypeMetadataTests.ValidateArgumentsAndBudget
DC-338 | ✅ same | differential vs Go; TypeMetadataTests.NotFoundWithoutRequest
DC-339 | ✅ same | differential vs Go; TypeMetadataTests.HttpResolver
DC-340 | ✅ same | differential vs Go; TypeMetadataTests.HttpResolver
DC-341 | ✅ same | differential vs Go; TypeMetadataTests.HttpResolver
DC-342 | ✅ same | differential vs Go; same budget script and four random 800-call scripts give the same hits and misses; GoHttpCacheTests.TypeBudget, TypeRandomScript
DC-343 | ✅ same | differential vs Go; TypeMetadataTests.BlockedAndRedirects
DC-344 | ✅ same | differential vs Go; TypeMetadataTests.BlockedAndRedirects
DC-345 | ✅ same | differential vs Go; IssuerMetadataTests.BadEntries
DC-346 | ✅ same | differential vs Go; TypeMetadataTests.StaticAndChain
DC-347 | ✅ same | differential vs Go; TypeMetadataTests.StaticAndChain
DC-348 | ✅ same | differential vs Go; IssuerMetadataTests.DefaultClientRefusesLoopback
DC-349 | ✅ same | differential vs Go; IssuerMetadataTests.Addresses (reuses ResolverGuard.IsPublicAddress)
DC-350 | ✅ same | differential vs Go; IssuerMetadataTests.Addresses (reuses ResolverGuard.IsPublicAddress)
DC-351 | ✅ same | differential vs Go; proxy variables set on both sides, no connection to the proxy; GoFetchTests.EnvironmentProxyIsNotUsed
DC-352 | ✅ same | differential vs Go; IssuerMetadataTests.Fetching
DC-353 | ✅ same | differential vs Go; IssuerMetadataTests.EveryHop, RedirectToHttp
DC-354 | ✅ same | differential vs Go; IssuerMetadataTests.SecondHopJudgedAgainstFirstUrl
DC-355 | ✅ same | differential vs Go; error texts are now Go's, retrieval prefixes included; GoFetchTests.RefusedUrlText, ServerText, RetrievalText (a cancelled caller still gets OperationCanceledException)
DC-356 | ✅ same | differential vs Go; Go's *net.OpError text, %.200q; GoFetchTests.CallerClientNetworkText, DefaultClientText, LongHostText (OS texts for rarer socket errors are not Go's)
DC-357 | ✅ same | differential vs Go; IssuerMetadataTests.RetrievalErrors, JwksUri
DC-358 | ✅ same | differential vs Go; IssuerMetadataTests.RetrievalErrors
DC-359 | ✅ same | differential vs Go; same bytes over a loopback socket; GoFetchTests.ServerText(gzipsmall, gzipbig)
DC-360 | ✅ same | differential vs Go; stalled headers, stalled and trickled body; GoFetchTests.ServerText(stallhead, stallbody, trickle)
DC-361 | ✅ same | differential vs Go; IssuerMetadataTests.Freshness
DC-362 | ✅ same | differential vs Go; IssuerMetadataTests.Freshness
DC-363 | ✅ same | differential vs Go; IssuerMetadataTests.Freshness
DC-364 | ✅ same | differential vs Go; IssuerMetadataTests.EveryHop
DC-365 | ✅ same | differential vs Go; IssuerMetadataTests.UriCheck, IPv6IsAsNetipReadsIt, LeadingZeroInEmbeddedIPv4IsNotAUri (Go main netip.ParseAddr, run on 20k strings)
DC-366 | ✅ same | differential vs Go; IssuerMetadataTests.UriCheck, IPv6IsAsNetipReadsIt, LeadingZeroInEmbeddedIPv4IsNotAUri (Go main netip.ParseAddr, run on 20k strings)
DC-367 | ✅ same | differential vs Go; IssuerMetadataTests.UriCheck, IPv6IsAsNetipReadsIt, LeadingZeroInEmbeddedIPv4IsNotAUri (Go main netip.ParseAddr, run on 20k strings)
DC-368 | ✅ same | differential vs Go; IssuerMetadataTests.StringOrUri

Go main after v1.14.1 (efc0bc9, 2026-12-08). The reference has no IDs for these; DC-M rows are this repo's own.

DC-M01 | ✅ same | Go 6b347dd: Verify reads iat after exp and nbf, a non-NumericDate (string, bool, null, object, 1e400) is MALFORMED; VerifyTests.TimeAndAudience
DC-M02 | ✅ same | Go 6b347dd: VerifyOptions.RejectFutureIat (WithRejectFutureIAT): NOT_YET_VALID when now + skew < iat, off by default, absent or concealed iat passes; VerifyTests.RejectFutureIat
DC-M03 | ✅ same | Go 6b347dd: VerifyOptions.IatCheck (WithIATCheck) gets the iat or null, runs after type metadata and before status, a DigitalCredentialException refuses with its code, any other error is IAT_CHECK_FAILED, cancellation wins over it; VerifyTests.IatCheckGetsIat, IatCheckErrors, IatCheckOrder (Go's nil check is not needed: a null Func is the option off)
DC-M04 | ✅ same | Go 43afb5b, 0465834, 4734360: DidResolver for an iss that is a DID (assertionMethod only, CID controller binding, one definition per id, DefaultAcceptKey and AcceptKey, result error types by the table of DID Resolution 9.1, https endpoint with 5 s, 1 MiB, same-origin redirects); DidResolverTests (Go's didresolver_test.go, acceptkey_test.go and e2e_test.go against local stubs)
DC-M05 | ✅ same | Go document.go keyInfo drops only the zero instant (0001-01-01T00:00:00Z in any offset, Rfc3339.IsGoZero); a year-0000 or earlier time is a real past time there, kept here as the first tick after DateTimeOffset.MinValue, so a soft-revoked key stays under DefaultAcceptKey (Rfc3339.cs is the parser and clamps what .NET cannot hold). Also Url "" counts as unset and a null Resolve result gives `invalid resolver response: not a valid JSON object`; DidResolverTests.OnlyGoZeroTimeDropsTheKey, NullResolveResultAndEmptyUrl
DC-M06 | ✅ same | Go 14e0fa1, 98f256d (issuerkey/multi.go, issuermeta, issuerkey.Select): IssuerKeys.Chain keeps each resolver's reason in the IssuerNotSupported text, Select tells the issuer to set kid, IssuerMetadataResolver names the DID resolver for a did: iss with no request; IssuerMetadataTests.Chain, SelectNoKidManyKeysNamesTheFix, DidIssNamesTheDidResolver
DC-M07 | ✅ same | Go 14e0fa1: error texts say what to fix, not which standard (Issue, Verify, Present, cnf, URI texts, vc+sd-jwt typ); no test pins a text but the ones above
DC-M08 | ✅ same | Go main internal/uri: an IPv6 host is read as netip.ParseAddr does (leading zero in the embedded IPv4 octet, group length, "::" rules, zone only where Go allows one); IssuerMetadataTests.IPv6IsAsNetipReadsIt (the same table the allowlist origin entries use)
DC-M09 | ✅ same | Go typemeta/format.go: a claim path index is a 64-bit int, so two indexes past int.MaxValue are two paths; TypeMetadataTests.PathIndexKeepsItsFull64Bits
