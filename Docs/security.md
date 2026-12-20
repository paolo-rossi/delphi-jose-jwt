# Security best practices

Tokens are credentials: a forged or misread token is an authentication bypass. This page lists
what the library does to protect you, and what remains your job. It follows the JWT best current
practices of [RFC 8725](https://tools.ietf.org/html/rfc8725).

- [Checklist](#checklist)
- [Validate incoming tokens with the consumer](#validate-incoming-tokens-with-the-consumer)
- [Always set the expected algorithms](#always-set-the-expected-algorithms)
- [Keys](#keys)
- [Claims](#claims)
- [The header is untrusted until verified](#the-header-is-untrusted-until-verified)
- [Certificates are key containers, not trust anchors](#certificates-are-key-containers-not-trust-anchors)
- [Encryption is not authentication](#encryption-is-not-authentication)
- [What the library does for you](#what-the-library-does-for-you)
- [Operational advice](#operational-advice)

---

## Checklist

For every service that accepts tokens:

- [ ] Incoming tokens are validated with `TJOSEConsumerBuilder`, not with `TJOSE.Verify` alone
- [ ] `SetExpectedAlgorithms` lists exactly the algorithms you issue, all of the family of the
      verification key (never `HS*` together with `RS*`, `PS*` or `ES*`)
- [ ] `exp` is required (`SetRequireExpirationTime`) and token lifetimes are short
- [ ] The issuer is checked (`SetExpectedIssuer`)
- [ ] The audience is checked (`SetExpectedAudience`), so a token for another service is refused
- [ ] If the issuer signs more than one kind of JWT, the kind is checked (`SetExpectedType`)
- [ ] Clock skew is small (seconds, not hours)
- [ ] HMAC secrets are random and at least as long as the hash; RSA keys are 2048 bits or more
- [ ] Keys and secrets are not in the source code
- [ ] `SetSkipVerificationKeyValidation`, `SetSkipSignatureVerification` and `SkipKeyValidation`
      are not used in production code
- [ ] Certificates used as keys are validated by your application before use
- [ ] Encrypted tokens are signed too (nested JWT), unless they use a shared `dir` key

---

## Validate incoming tokens with the consumer

The library has two ways to check a token:

| API | Checks the signature | Restricts the algorithm | Checks the claims |
|---|---|---|---|
| `TJOSE.Verify` / `VerifyOrRaise` | yes | no: follows the token's `alg` | no |
| `TJOSEConsumer.Process` | yes | yes: `SetExpectedAlgorithms` | yes: `exp`, `nbf`, `iss`, `aud`, ... |

`TJOSE.Verify` is a building block. A token whose signature is valid but which expired a year ago,
or was issued for another service, passes it. For tokens that come from outside your process, use
the consumer:

```delphi
LConsumer := TJOSEConsumerBuilder.NewConsumer
  .SetVerificationKey(LPublicKey)
  .SetExpectedAlgorithms([TJOSEAlgorithmId.RS256])
  .SetExpectedIssuer(True, 'https://auth.example.com')
  .SetExpectedAudience(True, ['my-api'])
  .SetRequireExpirationTime
  .SetAllowedClockSkew(30, TJOSETimeUnit.Seconds)
  .Build;

LConsumer.Process(LCompactToken);  // raises if anything is wrong
```

Build the consumer once and reuse it: it holds no per-token state.

Also note that `TJOSE.Verify` returns a token whose signature does **not** verify, with
`Verified = False`, rather than raising. If you use it, test `Verified`, or use `VerifyOrRaise`.

---

## Always set the expected algorithms

The `alg` header is written by whoever made the token. Following it blindly enables two well-known
attacks ([Critical vulnerabilities in JSON Web Token libraries](https://auth0.com/blog/2015/03/31/critical-vulnerabilities-in-json-web-token-libraries/)):

- **`alg: none`**: a token with no signature at all. The library never accepts it: the `none`
  algorithm is not even registered.
- **Algorithm substitution**: you verify RS256 tokens with your RSA *public* key. An attacker, who
  also has that public key, makes an HS256 token and uses the public key as the HMAC secret. A
  verifier that follows `alg` checks the HMAC with the same public key, and it matches.

The library refuses PEM-armoured keys for HMAC, which stops the classic RS256 to HS256 swap. The
armour is searched for anywhere in the key, so a key file with a BOM, `Bag Attributes` lines or a
comment before `-----BEGIN` is refused as well. That is
a backstop, not the control: it does not help when both algorithms are asymmetric, and it is
switched off together with every other key check by `SetSkipVerificationKeyValidation`. The
control is the allowlist:

```delphi
.SetExpectedAlgorithms([TJOSEAlgorithmId.RS256])
```

**List one family, the one of the key.** The allowlist protects you only if it cannot name an
algorithm that uses the verification key in another way. Use one consumer per key type:

| Verification key | Algorithms you may list |
|---|---|
| HMAC secret | `HS256`, `HS384`, `HS512` |
| RSA public key | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` |
| EC public key | the one `ES*` of its curve: `ES256` (P-256), `ES384` (P-384), `ES512` (P-521), `ES256K` (secp256k1) |

A list such as `[HS256, RS256]` with an RSA public key brings the substitution attack back, held off
only by the PEM check above. If you accept tokens from issuers with different key types, select the
key first (by `kid`, see [Keys](#keys)) and build the allowlist from that key, not from the token.

With no allowlist, the consumer accepts every supported signing algorithm. For JWE the allowlists
(`SetExpectedKeyManagementAlgorithms`, `SetExpectedEncryptionAlgorithms`) start **empty**: no
encrypted token is accepted until you list what you expect.

---

## Keys

**HMAC secrets** must be random, and at least as long as the hash output: 32 bytes for HS256,
48 for HS384, 64 for HS512. The library refuses shorter keys. A password or a word is not a secret:
anyone with a token can test guesses offline, at billions per second. Generate one instead:

```delphi
LSecret := TJOSEBytes.RandomBytes(64);  // the operating system's cryptographic generator
```

**RSA keys** must be 2048 bits or more: the library refuses smaller keys for signing (RFC 7518) and
for RSA-OAEP. **EC keys** must be on the curve the algorithm names (P-256 for ES256, and so on).

**Keep keys out of the code.** Load them at startup from a protected file, a secret store or an HSM.
A key compiled into an executable is in every copy of it.

**Prefer asymmetric keys between parties.** With HMAC, every service that can verify a token can
also issue one. With RSA or ECDSA, only the issuer holds the private key.

**Rotate keys** by giving each one a `kid` and publishing the public keys as a JWKS. Verifiers then
pick the key by `kid` (`TJOSE.VerifyOrRaise` with a `TJSONWebKeySet`), and a new key can be added
before the old one is retired. See the [JWK guide](jwk-guide.md).

**Do not skip key validation.** `SkipKeyValidation` (on `TJWS`), `SetSkipVerificationKeyValidation`
(on the consumer) and the `ASkipValidation` parameter of `SerializeCompact` turn off the length,
type and PEM checks. They exist for interoperability tests, not for production.

---

## Claims

- **Require `exp`** and keep lifetimes short (minutes for access tokens). The consumer does not
  require it by default, so a token issued without `exp` never expires unless you call
  `SetRequireExpirationTime`. A token cannot be revoked once issued, except by keeping a denylist
  of `jti` values: a short lifetime limits the damage of a leaked one.
- **Check the token type** when the issuer signs several kinds of JWT with the same key
  ([RFC 8725 §3.11](https://tools.ietf.org/html/rfc8725#section-3.11)): `SetExpectedType(True,
  'at+jwt')` stops, say, an ID token being accepted as an access token.
- **Check the issuer**, so a token from another identity provider is refused even if it happens to
  verify with a key you trust.
- **Check the audience.** Without it, a token issued for service A is accepted by service B. A
  consumer with no expected audience accepts any `aud` value: configure one with
  `SetExpectedAudience(True, [...])`, which also makes the claim mandatory.
- **Keep the clock skew small.** `SetAllowedClockSkew` exists for servers whose clocks drift by
  seconds. An hour of skew is an hour of extra life for every token.
- **Do not put secrets in a JWS.** Its payload is only base64url-encoded: anyone who sees the token
  can read it. Use JWE if the claims must stay confidential.
- **Treat claim values as untrusted input** until the token is validated, and even then as data:
  escape them before putting them in HTML, SQL or log lines.

See the [JWT guide](jwt-guide.md) for every claim option of the consumer.

---

## The header is untrusted until verified

The header can be read before the signature is checked, which is useful to select a key by `kid`.
Nothing in it is authenticated at that point:

- use `kid` only as a **lookup key** into a set of keys you already trust, never as a file path,
  a URL, or part of a database query;
- the library never fetches keys from `jku` or `x5u`, and never verifies a token with a key
  embedded in its own `jwk` or `x5c` header. Do not add code that does.

---

## Certificates are key containers, not trust anchors

`TJWS.SetKeyFromCert`, and passing an X.509 certificate as a verification or encryption key, take
the public key out of the certificate. Nothing else is examined: not the chain, the validity dates,
revocation, key usage, or the subject. A token signed by the matching private key verifies just as
well under an expired, self-signed or untrusted certificate.

This is the usual behaviour for a JWT library (trust decisions belong to the application), but it
means the certificate gives you no trust by itself. Validate or pin it before you hand it over. The
same goes for the `x5u`, `x5c` and `x5t` members of a JWK: they are carried as data, never
fetched or validated.

---

## Encryption is not authentication

A JWE encrypted with RSA-OAEP needs only the recipient's **public** key: anyone can make one, so it
proves nothing about who issued it. When the recipient must know the issuer, sign the token, then
encrypt it (`TJOSE.SignAndEncrypt`). The consumer requires a signature by default for this reason;
`SetDisableRequireSignature` turns that off, which is reasonable only for `dir` tokens, where every
party that can encrypt shares the secret.

Compression (`"zip":"DEF"`) before encryption can leak secrets through the length of the token
when part of the payload is chosen by an attacker (RFC 8725 §3.6). The library compresses only when
the token header asks for it. See the [JWE guide](jwe-guide.md#compression).

---

## What the library does for you

| Protection | Details |
|---|---|
| `alg: none` refused | The algorithm is not registered, so it cannot be selected |
| HMAC refuses PEM keys | Defence in depth against RS256 to HS256 substitution |
| Weak keys refused | HMAC keys shorter than the hash, RSA keys under 2048 bits, RSA exponents that are even or below 3 |
| Strict base64url | Only `A-Z a-z 0-9 - _`, no padding or whitespace. Lenient decoding would give one token many valid spellings, defeating denylists and replay caches. `TBase64.StrictURLDecoding := False` turns it off for non-conforming issuers |
| Duplicate JSON members refused | A header, claims set or JWK with the same member name twice is rejected (RFC 7515/7519/7517 §4). The Delphi RTL would read the first, most other languages' libraries the last, so two services could read different claims from one token |
| ECDSA signature length checked | A signature must be exactly `2 * curve size` bytes, before it reaches the provider |
| Constant-time comparisons | HMAC signatures and JWE tags are compared without early exit |
| JWE errors reveal nothing | Every decryption failure gives the same `JWE decryption failed`, and a wrong RSA-OAEP key fails the same way as a tampered tag |
| JWE before decryption | `alg`/`enc` checked against the allowlists, `crit` and unknown `zip` refused, before any cryptography |
| AES-CBC-HMAC | The tag is checked before decryption: no padding oracle |
| Decompression capped | `TJWE.MaxDecompressedSize` (250 000 bytes by default) stops decompression bombs |
| One nesting level | A nested JWT cannot make the consumer decrypt an unbounded chain |
| `RSA1_5` not implemented | Vulnerable to padding-oracle attacks |
| JWK key use enforced | A JWK whose `use`, `key_ops` or `alg` forbids an operation is refused for it, and so is one whose `kty` does not fit the algorithm (`oct` for `HS*`/`dir`, `RSA` for `RS*`/`PS*`/`RSA-OAEP*`, `EC` on the algorithm's curve for `ES*`), even when it carries no `alg` |
| Tested against attacks | Google's Project Wycheproof JOSE vectors run on all three crypto stacks |

---

## Operational advice

- **Transport tokens over HTTPS only.** A bearer token is usable by whoever holds it.
- **Do not log tokens.** Log the `jti` or a hash instead.
- **Configure once, at startup.** Registering a provider stack, registering algorithms or
  changing `TBase64.StrictURLDecoding` and `TJWE.MaxDecompressedSize` are not thread-safe while
  other threads use the library. Signing, verifying and validating are thread-safe.
- **Keep OpenSSL up to date.** OpenSSL 1.0.2, used by the default stack, no longer receives public
  security fixes. For new deployments that need RSA, ECDSA or JWE, prefer the
  [TaurusTLS or CryptoLib4Pascal stacks](providers.md).
- **Report vulnerabilities privately** to the maintainer rather than in a public issue.
