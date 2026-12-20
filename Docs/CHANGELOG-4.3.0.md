# Changes from v4.2.0 to v4.3.0

This is a hardening release. It follows a review of the library against its own algorithms and
against the vulnerabilities reported in JWT libraries for other languages. Most changes refuse input
that earlier versions accepted. Tokens and keys that follow the RFCs are not affected.

## Upgrade Notes

- **JSON with a duplicate member name is refused.** A token header, a claims set, a JWK or a JWKS
  that has the same member name twice in one object is now rejected, at any depth, including names
  that differ only by JSON escaping (`"sub"` and `"\u0073ub"`). Earlier versions read the first
  value, while most libraries in other languages read the last, so two services could read different
  claims from the same token. RFC 7515, 7517 and 7519 allow a parser to reject such a document.
- **A JWK must fit the algorithm it is used with.** Every `TJOSE` method that takes a JWK now
  requires an `oct` key for `HS*` and `dir`, an `RSA` key for `RS*`, `PS*` and `RSA-OAEP*`, and an
  `EC` key on the algorithm's curve for `ES*`. This applies even when the key has no `alg`. A
  mismatched key used to fail later, inside the cryptography, with a less specific error.
- **`iss`, `sub`, `jti` and `aud` must be strings.** When present, `iss`, `sub` and `jti` must be
  JSON strings, and `aud` a string or an array of strings (RFC 7519). A value of another type used
  to be read as its text, so `"aud":[123]` matched an expected audience `"123"`. The default
  consumer now rejects such a token, even when no check was configured for that claim.
- **A JWS with a `crit` header is refused.** The library implements no critical extension, and RFC
  7515 requires a token to be rejected when its extensions are not understood. JWE already did this.
- **ES\* keys must be on the algorithm's curve.** `ES256` needs a P-256 key, `ES256K` secp256k1,
  `ES384` P-384 and `ES512` P-521, for signing and verifying, on every provider stack.
- **RSA signatures must be exactly as long as the key modulus.** `RS*` and `PS*` refuse a signature
  with leading zero bytes removed or added, whatever the provider stack.
- **An inconsistent EC JWK is not exported.** `TJSONWebKey.ToPEM` refuses a key whose private `d`
  does not match its `x`/`y`, or whose point is not on the curve.

## New Features

- **Explicit typing** — `TJOSEConsumerBuilder.SetExpectedType(ARequireType, AExpectedType)` checks
  the header's `typ` (RFC 8725 §3.11), so a JWT issued for one purpose, such as an ID token, is not
  accepted as another, such as an access token (`at+jwt`). The comparison ignores case, and the
  `application/` prefix is optional. For a nested JWT the inner token's `typ` is checked. The check
  still runs when `SetSkipAllDefaultValidators` is used.

## Improvements

- **Security guidance** — the security page, the README and the JWS, JWT and JWK guides now say to
  list only algorithms of the verification key's family in `SetExpectedAlgorithms` (never `HS*`
  next to `RS*`, `PS*` or `ES*`). They also state that `exp` is not required unless
  `SetRequireExpirationTime` is called, and that `TJOSE.Verify` has no algorithm allowlist.
- **CryptoLib guidance** — the providers page warns against turning off CryptoLib's process-wide
  PKCS#1 DigestInfo check, which `RS*` verification relies on.
- **Clearer errors** — the Default stack raises an error for an unknown HMAC algorithm value instead
  of falling back to SHA-256. The OpenSSL providers refuse an empty key cleanly.

## Bug Fixes

- The TaurusTLS provider builds again with TaurusTLS 1.1.0.55 and later
  ([#109](https://github.com/paolo-rossi/delphi-jose-jwt/issues/109)).
- On the Default and TaurusTLS stacks, signing with an EC key on a larger curve than the algorithm
  expects wrote past the end of the signature buffer. It is now refused.
- The JWK guide said the consumer's default algorithm list includes `none`; it never did.
- The installation guide said RSA, ECDSA and RSA-OAEP are unavailable on iOS. Only the OpenSSL-based
  default stack is; the pure-Pascal CryptoLib4Pascal stack provides them, certificates included.

## Security

- Upgrading is recommended. No token produced by an RFC-conforming issuer is affected. The changes
  above close gaps known from other JWT libraries: algorithm and key confusion, parser differences
  between services, and unchecked critical headers. As always, restrict the accepted algorithms with
  `SetExpectedAlgorithms`, require `exp` and check `iss` and `aud` (see
  [Docs/security.md](security.md)).
