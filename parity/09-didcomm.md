DM-A01 | ✅ same | Ecdh.GetFromKeys; DidCommTests
DM-A02 | ✅ same | Encryptor.Encrypt; DidCommTests
DM-A03 | ✅ same | Decryptor.DecryptJwe, JWE; DidCommTests
DM-A04 | ✅ same | AesGcmHelper.EncryptAesGcm; DidCommTests
DM-A05 | ✅ same | JweBuilder.BuildJwe, JweModel; DidCommTests
DM-001 | ✅ same | DidCommTests.SharedSecretMatchesGo
DM-002 | ✅ same | DidCommTests.SharedSecretMatchesGo
DM-003 | ✅ same | DidCommTests.SharedSecretMatchesGo
DM-004 | ✅ same | DidCommTests.BadKeysAreRefused
DM-005 | ✅ same | DidCommTests.UnusualPrivateKeys. One deliberate exception: a scalar that reduces to 0 (n, empty) errors; Go returns 32 zero bytes
DM-006 | ✅ same | DidCommTests.EnvelopeMatchesGoBytes
DM-007 | ✅ same | DidCommTests.EnvelopeMatchesGoBytes; DecryptorTests.AnySplitOfCiphertextAndTag
DM-008 | ✅ same | DidCommTests.EnvelopeMatchesGoBytes
DM-009 | ✅ same | DidCommTests.DecryptsGoMessages + Go decrypted 20 .NET messages (non-UTF-8 plaintext from Go would be replaced by U+FFFD)
DM-010 | ✅ same | DidCommTests.NotAJweIsRefused
DM-011 | ✅ same | DidCommTests.BadKeysAndIvAreErrors, DecryptorTests.TamperedTagIsRefused
DM-012 | ✅ same | DidCommTests.ProtectedHeaderIsNotRead
DM-013 | ✅ same | DidCommTests.BadKeysAndIvAreErrors
DM-014 | ✅ same | DecryptorTests.NonCanonicalBase64UrlIsRefused (also refuses CR/LF and non-zero trailing bits, which Go tolerates: earlier decision DI-1b)
DM-015 | ✅ same | DidCommTests.BadKeysAndIvAreErrors
DM-016 | ✅ same | DidCommTests.BadKeysAndIvAreErrors
DM-017 | ❌ differs | deliberate: legacy messages are read as intended (Go's retry cannot succeed); DidCommTests.LegacyMessagesDecrypt
