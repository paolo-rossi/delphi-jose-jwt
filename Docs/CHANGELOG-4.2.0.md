# Changes from v4.1.0 to v4.2.0

The headline of this release is JSON Web Encryption (JWE): tokens can now be encrypted and
decrypted, on their own or as nested JWTs (signed, then encrypted).

## Upgrade Notes

- **The consumer's verification and decryption keys are separate.**
  `TJOSEConsumerBuilder.SetDecryptionKey` used to set the same key as `SetVerificationKey`; it now
  sets only the decryption key. Code that called only `SetDecryptionKey` to verify a JWS no longer
  verifies, and raises `A verification key is required to verify the token`. Call
  `SetVerificationKey` for the signature; a nested JWT needs one key for each layer.
- **RSA signing keys must be at least 2048 bits.** `RS*` and `PS*` refuse a smaller key, as RFC 7518
  requires, both when signing and when verifying: tokens issued with a 1024-bit key no longer verify.
- **RSA keys with an invalid public exponent are refused** (even, smaller than 3, or not smaller
  than the modulus), for `RS*`, `PS*`, `RSA-OAEP` and JWK validation.
- **A JWK's `use`, `key_ops` and `alg` are enforced.** Every `TJOSE` method that takes a JWK checks
  them: a key published with `"use":"enc"` no longer verifies a signature, and a key with
  `"alg":"RS256"` no longer verifies a `PS256` token. Keys without these members are not affected.
- **An unknown JWK `alg` is no longer a wildcard.** When a key is looked up in a key set by `kid`
  and algorithm, a key whose `alg` the library does not implement now matches only that exact name,
  instead of any algorithm.
- **`SetEnableRequireEncryption` accepts JWE tokens.** It used to reject every token, since JWE was
  not implemented; it now accepts a JWE and rejects a plain JWS.

## New Features

- **JSON Web Encryption (JWE, RFC 7516)** — compact-serialized JWE on all three provider stacks
  (Default, TaurusTLS, CryptoLib):
  - key management: `dir`, `RSA-OAEP`, `RSA-OAEP-256`
  - content encryption: `A128GCM`, `A192GCM`, `A256GCM`, `A128CBC-HS256`, `A192CBC-HS384`,
    `A256CBC-HS512`
  - compression: `"zip":"DEF"`, applied only when the header asks for it; decompression is capped
    to guard against decompression bombs
  - nested JWT (`"cty":"JWT"`): signed, then encrypted

  Every cryptographic failure raises the same `JWE decryption failed` error, so a failure does not
  reveal which check failed. Key wrap (`A*KW`) and ECDH-ES are not implemented yet; `RSA1_5` never
  will be.
- **JWE entry points** — `TJOSE.Encrypt`, `Decrypt`, `SignAndEncrypt` and `DecryptAndVerify` take
  raw key material or JWKs. `SignAndEncrypt` accepts an outer header (for the encryption key's
  `kid`, compression or custom members), and `CheckJWECompactToken` tells whether a string has the
  shape of a JWE. `Verify`, `DeserializeCompact` and `CheckCompactToken` remain JWS-only.
- **JWE in the consumer** — the consumer processes JWE and nested JWT tokens, with its own
  decryption key and its own allowlists of key-management and content-encryption algorithms. Both
  lists are empty by default, so no JWE is accepted until the consumer is configured for it. The
  inner JWS of a nested JWT goes through the usual signature, algorithm and claim checks.
- **User guides** — a new documentation set, linked from the README: installation, the JOSE
  standards, JWS, JWT, JWE and JWK guides, provider stacks, security and troubleshooting. Each guide
  has a companion sample that runs every snippet in it.
- **Security policy** — the supported versions and how to report a vulnerability privately.

## Improvements

- **OpenSSL for JWE** — on the default stack JWE needs OpenSSL 1.0.2 or later. The JWE functions are
  loaded on first use, so an older OpenSSL still works for JWS. The CryptoLib stack needs no OpenSSL.
- **Clearer key errors** — a missing key raises an error that names it (`A verification key is
  required to verify the token`, `A signing key is required to sign the token`) instead of an access
  violation. An unusable JWE key reports its real cause instead of the generic decryption error.
- **Wider test coverage** — the Wycheproof JOSE test vectors and the JWE tests were added, and the
  full suite now runs on all three provider stacks.
- **Package managers** — the Boss manifest describes 4.2.0 with JWE, and the DPM package builds from
  a fresh checkout on every supported Delphi version.

## Bug Fixes

- On the default stack, checking an EC private key could crash at random on Win64 (a leak on Win32).
- Checking a token whose header or payload is not valid UTF-8 returns `False` instead of raising an
  encoding error.
- A call to the algorithm registry during application shutdown, after the registry had been freed,
  no longer crashes.

## Security

- Hardened the HMAC key check that prevents RS/ES to HS algorithm substitution
  ([GHSA-v86v-r65j-p2jm](https://github.com/paolo-rossi/delphi-jose-jwt/security/advisories/GHSA-v86v-r65j-p2jm)).
  Upgrading is recommended. As always, restrict the accepted algorithms with
  `SetExpectedAlgorithms` (see [Docs/security.md](security.md)).
