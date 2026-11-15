# The JOSE standard

What JOSE is, how a token is built, and where each piece of the standard lives in this library.
This page explains the concepts; the guides show the code.

- [The specifications](#the-specifications)
- [Base64url and the compact serialization](#base64url-and-the-compact-serialization)
- [JWT: claims](#jwt-claims)
- [The JOSE header](#the-jose-header)
- [JWS: signed tokens](#jws-signed-tokens)
- [JWE: encrypted tokens](#jwe-encrypted-tokens)
- [Nested JWTs](#nested-jwts)
- [JWK: keys](#jwk-keys)
- [JWA: algorithms](#jwa-algorithms)
- [Signed or encrypted?](#signed-or-encrypted)
- [What the library implements](#what-the-library-implements)

---

## The specifications

JOSE (JSON Object Signing and Encryption) is a set of IETF standards for protecting JSON data with
signatures and encryption, and for describing the keys and algorithms involved. JWT builds on it.

| Spec | RFC | What it defines |
|---|---|---|
| **JWT** (JSON Web Token) | [7519](https://tools.ietf.org/html/rfc7519) | A set of *claims* (statements about a subject) carried as a JSON object, protected by JWS or JWE |
| **JWS** (JSON Web Signature) | [7515](https://tools.ietf.org/html/rfc7515) | Signing content with a digital signature or a MAC |
| **JWE** (JSON Web Encryption) | [7516](https://tools.ietf.org/html/rfc7516) | Encrypting content, with authenticated encryption |
| **JWK** (JSON Web Key) | [7517](https://tools.ietf.org/html/rfc7517) | Representing cryptographic keys, and sets of keys (JWKS), as JSON |
| **JWA** (JSON Web Algorithms) | [7518](https://tools.ietf.org/html/rfc7518) | The algorithm identifiers (`HS256`, `RS256`, `A256GCM`...) and how each algorithm is used |
| JWK Thumbprint | [7638](https://tools.ietf.org/html/rfc7638) | A stable hash of a key, often used as its identifier |
| JOSE examples | [7520](https://tools.ietf.org/html/rfc7520) | Worked examples, used as test vectors |
| JWT best practices | [8725](https://tools.ietf.org/html/rfc8725) | Security guidance for implementers and users |

The relationship in one sentence: a **JWT** is a set of claims, carried as the payload of a
**JWS** (signed) or a **JWE** (encrypted), using algorithms from **JWA** and keys that can be
described as **JWK**.

```mermaid
flowchart LR
  JWT["JWT<br/>claims"] -->|"protected by"| JWS["JWS<br/>signature"]
  JWT -->|"protected by"| JWE["JWE<br/>encryption"]
  JWS -->|"algorithms from"| JWA["JWA"]
  JWE -->|"algorithms from"| JWA
  JWS -->|"keys as"| JWK["JWK / JWKS"]
  JWE -->|"keys as"| JWK
```

---

## Base64url and the compact serialization

JOSE objects travel as text: in an HTTP header (`Authorization: Bearer <token>`), a URL, a cookie.
To make that safe, every part is encoded with **base64url**: base64 with `-` and `_` instead of
`+` and `/`, and without the trailing `=` padding ([RFC 7515 §2](https://tools.ietf.org/html/rfc7515#section-2)).

The **compact serialization** joins the encoded parts with dots. That is the form almost every
system uses, and the one this library supports:

```
JWS:  BASE64URL(header) . BASE64URL(payload) . BASE64URL(signature)
JWE:  BASE64URL(header) . BASE64URL(encrypted key) . BASE64URL(IV) . BASE64URL(ciphertext) . BASE64URL(tag)
```

Three parts mean a JWS, five parts a JWE. JOSE also defines a **JSON serialization** (a JSON object
with the same parts, which can carry several signatures or recipients); this library does not
implement it.

Base64url is an *encoding*, not encryption: anyone can decode the header and payload of a JWS.

---

## JWT: claims

A JWT's payload is a JSON object whose members are **claims**. RFC 7519 registers seven of them;
all are optional, and an application decides which ones it requires.

| Claim | Name | Meaning |
|---|---|---|
| `iss` | Issuer | Who issued the token, usually a URL (`https://auth.example.com`) |
| `sub` | Subject | Who the token is about, usually a user id |
| `aud` | Audience | Who the token is for: one string or an array of strings. A recipient must reject a token that does not name it |
| `exp` | Expiration time | After this instant the token must be rejected |
| `nbf` | Not before | Before this instant the token must be rejected |
| `iat` | Issued at | When the token was issued |
| `jti` | JWT ID | A unique id for the token, for example to detect replays |

`exp`, `nbf` and `iat` are **NumericDate** values: seconds since 1970-01-01T00:00:00Z (UTC),
without time zones. Every other member of the payload is a **custom claim** (`"role":"admin"`,
`"permissions":[...]`); it is good practice to give public custom claims collision-resistant names.

A decoded example:

```json
{
  "iss": "https://auth.example.com",
  "sub": "paolo.rossi",
  "aud": "my-api",
  "iat": 1798758000,
  "exp": 1798761600
}
```

Issued on 2026-12-31 at 23:00 UTC, it expires one hour later.

**In the library:** `TJWT` (unit `JOSE.Core.JWT`) is a token, with a `Header` (`TJWTHeader`) and
`Claims` (`TJWTClaims`). The registered claims are properties (`Issuer`, `Subject`, `Audience`,
`AudienceArray`, `Expiration`, `NotBefore`, `IssuedAt`, `JWTId`) with matching `Has*` properties,
and the dates are `TDateTime` values converted to and from NumericDate. Custom claims are set
directly, or exposed as properties by subclassing `TJWTClaims`. See the [JWT guide](jwt-guide.md).

---

## The JOSE header

Both JWS and JWE start with a JSON **header** that says how the object is protected:

| Parameter | Used in | Meaning |
|---|---|---|
| `alg` | JWS, JWE | JWS: the signature algorithm. JWE: the key management algorithm |
| `enc` | JWE | The content encryption algorithm |
| `typ` | both | The media type of the whole object, `JWT` for a token |
| `cty` | both | The media type of the payload. `JWT` means the payload is itself a token ([nested](#nested-jwts)) |
| `kid` | both | Key ID: a hint for which key to use |
| `zip` | JWE | Compression applied before encryption (`DEF`) |
| `crit` | both | Extensions the recipient must understand, or reject the object |
| `jku`, `jwk`, `x5u`, `x5c`, `x5t` | both | Ways to point to or embed the key or certificate |

A header for a signed token:

```json
{"alg":"HS256","typ":"JWT"}
```

The header is never encrypted, so it can be read before verifying or decrypting. That is what
makes `kid` useful (pick the key, then verify), and also why nothing in the header can be trusted
until the signature has been verified or the token decrypted.

The library does not fetch keys from the URLs in `jku` or `x5u`, and does not use a key embedded in
`jwk` or `x5c` to verify the token that carries it: those would let the token choose the key that
verifies it. Keys always come from your application.

**In the library:** `TJWTHeader` (`Algorithm`, `HeaderType`, `KeyID`, and `SetHeaderParam` for any
other member) and, for JWE, `TJWEHeader` in `JOSE.Core.JWE.Header`.

---

## JWS: signed tokens

A JWS protects the integrity and authenticity of its payload: anyone can read it, but only the
holder of the key can produce a valid signature, and any change to the header or the payload
breaks it.

```mermaid
flowchart LR
  H["Header<br/>{alg, typ, kid}"] -->|base64url| HE["header"]
  P["Payload<br/>claims"] -->|base64url| PE["payload"]
  HE & PE --> SI["signing input<br/>header.payload"]
  SI -->|"alg + key"| S["signature"]
  HE & PE & S --> T["header.payload.signature"]
```

The signature covers the **signing input**, the encoded header and payload joined by a dot, exactly
as they appear in the token. The example claims above, signed with HS256 and the key
`my_very_long_and_safe_secret_key`:

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJwYW9sby5yb3NzaSIsImF1ZCI6Im15LWFwaSIsImlhdCI6MTc5ODc1ODAwMCwiZXhwIjoxNzk4NzYxNjAwfQ
.UpCI2d0SvhbvOttaahbmuMuoxdHn-nbK6YRACSXGlGc
```

(Line breaks added; the token is one line.)

There are two kinds of signature algorithms:

| Kind | Algorithms | Signs with | Verifies with |
|---|---|---|---|
| Symmetric (MAC) | `HS256`, `HS384`, `HS512` | a shared secret | the same secret |
| Asymmetric | `RS*`, `PS*`, `ES*` | a private key | the public key |

With HMAC, every party that can verify can also issue tokens. With RSA or ECDSA, only the private
key holder can issue them and anyone with the public key can verify, which is why identity
providers sign with asymmetric keys and publish the public halves as a JWKS.

**The recipient must decide the algorithm, not the token.** The `alg` header is chosen by whoever
made the token. A verifier that simply follows it can be tricked: `"alg":"none"` (no signature at
all), or `HS256` with the verifier's RSA *public* key used as the HMAC secret. The library never
accepts `none`, and its consumer takes an allowlist of the algorithms you expect. See the
[JWS guide](jws-guide.md) and [Security best practices](security.md).

**In the library:** `TJWS` (unit `JOSE.Core.JWS`) is a JWS; `TJOSE.Sign`/`SerializeCompact`
produce one and `TJOSE.Verify`/`VerifyOrRaise` check one; `TJOSEConsumer` validates incoming
tokens with an algorithm allowlist.

---

## JWE: encrypted tokens

A JWE keeps its payload confidential: only the holder of the decryption key can read it. JWE uses
authenticated encryption, so a modified token fails to decrypt.

Encryption happens in two layers:

1. **Content encryption** (`enc`): the payload is encrypted with a random symmetric key, the
   *content encryption key* (CEK), using AES-GCM or AES-CBC with HMAC. This produces the IV, the
   ciphertext and the authentication tag. The header is included as additional authenticated data,
   so it cannot be changed either.
2. **Key management** (`alg`): decides how the recipient gets the CEK. With `dir` the CEK is a
   secret both sides already share, and the encrypted key part is empty. With `RSA-OAEP` the CEK is
   encrypted to the recipient's RSA public key and travels in the token.

```
header . encrypted key . IV . ciphertext . tag
   |           |           |       |         |
   |           |           |       |         +-- authenticates header, IV and ciphertext
   |           |           |       +------------ the encrypted payload
   |           |           +-------------------- random, new for every token
   |           +-------------------------------- the CEK, encrypted to the recipient (empty for dir)
   +-------------------------------------------- {alg, enc, zip, cty, kid}: readable, authenticated
```

A JWE proves *confidentiality*, not *authorship*: with RSA-OAEP, anyone who has the recipient's
public key can make one. When the recipient must know who issued the token, sign it first and
encrypt the result, a [nested JWT](#nested-jwts).

**In the library:** `TJWE` (unit `JOSE.Core.JWE`); `TJOSE.Encrypt`/`Decrypt`; the consumer's
decryption key and JWE allowlists. See the [JWE guide](jwe-guide.md).

---

## Nested JWTs

A JWT can be signed *and* encrypted by nesting: the issuer signs the claims (a JWS), then encrypts
that whole JWS as the payload of a JWE, whose header says `"cty":"JWT"`
([RFC 7519 §5.2](https://tools.ietf.org/html/rfc7519#section-5.2)). The recipient decrypts the
outer layer, then verifies the inner signature.

```mermaid
flowchart LR
  C["claims"] -->|"sign<br/>issuer's key"| S["JWS"]
  S -->|"encrypt<br/>recipient's key"| E["JWE<br/>cty: JWT"]
  E -->|"decrypt<br/>recipient's key"| S2["JWS"]
  S2 -->|"verify<br/>issuer's key"| C2["claims"]
```

Sign first, then encrypt: the signature then covers the claims themselves and stays hidden inside
the encryption.

**In the library:** `TJOSE.SignAndEncrypt` and `TJOSE.DecryptAndVerify`, and the consumer with
both a decryption and a verification key.

---

## JWK: keys

A JWK is a key written as JSON. Its `kty` member gives the key type, and the other members hold
the key material and how the key may be used:

| Member | Meaning |
|---|---|
| `kty` | Key type: `oct` (symmetric), `RSA`, `EC` |
| `kid` | Key ID, matched against the `kid` header of a token |
| `use` | Intended use: `sig` (signatures) or `enc` (encryption) |
| `key_ops` | Allowed operations: `sign`, `verify`, `encrypt`, `decrypt`, ... |
| `alg` | The one algorithm the key is meant for |
| `k` | `oct`: the secret |
| `n`, `e` (+ `d`, `p`, `q`, `dp`, `dq`, `qi`) | `RSA`: modulus and exponent (+ private members) |
| `crv`, `x`, `y` (+ `d`) | `EC`: curve and point (+ private scalar) |

A public RSA key:

```json
{"kty":"RSA","kid":"2026-11","use":"sig","alg":"RS256","n":"0vx7agoebGcQ...","e":"AQAB"}
```

A **JWKS** (JWK Set) is `{"keys":[...]}`. Identity providers publish their public signing keys
as a JWKS at a well-known URL; a verifier downloads it, picks the key whose `kid` matches the
token header, and verifies. Rotating keys is then a matter of adding a new key to the set.

The **JWK thumbprint** (RFC 7638) is a SHA-256 hash of a key's required members: the same key
always gives the same thumbprint, which makes it a natural `kid`.

**In the library:** `TJSONWebKey` and `TJSONWebKeySet` (unit `JOSE.Core.JWK`), with PEM import and
export, thumbprints, and `TJOSE.Verify` overloads that take a key set. The older `TJWK` class is a
plain container for key bytes (a secret or a PEM) used by the signing API. See the
[JWK guide](jwk-guide.md).

---

## JWA: algorithms

JWA names every algorithm and fixes how it is used (padding, hash, key size, signature format):

**Signatures (JWS `alg`)**

| `alg` | Algorithm | Key |
|---|---|---|
| `HS256`, `HS384`, `HS512` | HMAC with SHA-256/384/512 | shared secret, at least as long as the hash (32/48/64 bytes) |
| `RS256`, `RS384`, `RS512` | RSASSA-PKCS1-v1_5 with SHA-2 | RSA, 2048 bits or more |
| `PS256`, `PS384`, `PS512` | RSASSA-PSS with SHA-2 and MGF1 | RSA, 2048 bits or more |
| `ES256`, `ES384`, `ES512` | ECDSA on P-256/P-384/P-521 | EC key on that curve |
| `ES256K` | ECDSA on secp256k1 ([RFC 8812](https://tools.ietf.org/html/rfc8812)) | EC key on secp256k1 |
| `none` | no signature | refused by this library |

**Key management (JWE `alg`)**

| `alg` | How the CEK is delivered |
|---|---|
| `dir` | Not delivered: the shared key *is* the CEK |
| `RSA-OAEP`, `RSA-OAEP-256` | Encrypted with RSAES-OAEP (SHA-1 / SHA-256) to an RSA public key |
| `A128KW`, `A192KW`, `A256KW` | Wrapped with an AES key (not implemented) |
| `ECDH-ES`, `ECDH-ES+A*KW` | Agreed with Elliptic Curve Diffie-Hellman (not implemented) |
| `RSA1_5` | RSAES-PKCS1-v1_5 (not implemented: vulnerable to padding oracles) |

**Content encryption (JWE `enc`)**

| `enc` | Algorithm | CEK size |
|---|---|---|
| `A128GCM`, `A192GCM`, `A256GCM` | AES-GCM | 16, 24, 32 bytes |
| `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` | AES-CBC + HMAC-SHA-2 | 32, 48, 64 bytes |

Which signature algorithm to choose:

- **HS256** when the issuer and the verifier are the same application, or fully trust each other.
- **RS256** for the widest interoperability (it is what most identity providers use), **PS256**
  when every party supports it, as it is the more modern RSA scheme.
- **ES256** for short signatures and small keys.

**In the library:** `TJOSEAlgorithmId` and `TJOSEEncryptionAlgorithmId` (unit `JOSE.Core.JWA`).
The implementations are registered in a process-wide registry and run on the selected
[crypto provider](providers.md).

---

## Signed or encrypted?

| You need | Use |
|---|---|
| The recipient must be sure who issued the claims, and they may be readable | JWS |
| The claims must stay secret, and only parties that share a secret can issue them | JWE with `dir` |
| The claims must stay secret, and the recipient must know the issuer | Nested JWT: JWS inside a JWE |

Most access tokens are plain JWS: the claims are not secret, and keeping secrets out of tokens is
simpler than encrypting them.

---

## What the library implements

| Area | Supported | Not supported |
|---|---|---|
| Serialization | Compact | JSON serialization (general and flattened) |
| JWS | `HS*`, `RS*`, `PS*`, `ES256/384/512`, `ES256K` | `none` (refused), `EdDSA`, detached payloads, unencoded payloads (RFC 7797) |
| JWE key management | `dir`, `RSA-OAEP`, `RSA-OAEP-256` | `A*KW`, `A*GCMKW`, `ECDH-ES*`, `PBES2-*`, `RSA1_5` |
| JWE content encryption | `A*GCM`, `A*CBC-HS*` | |
| JWE | `zip: DEF`, nested JWT (one level), single recipient | `crit` extensions (rejected) |
| JWK | `oct`, `RSA`, `EC` (P-256, P-384, P-521, secp256k1), JWKS, thumbprints, PEM import/export | `OKP` (Ed25519/X25519), fetching `jku`/`x5u`, X.509 chain validation |
| JWT | All registered claims, custom claims, consumer validation | |

The test suite checks the implementation against the examples of RFC 7515, 7516, 7518, 7520 and
the JOSE vectors of Google's [Project Wycheproof](https://github.com/C2SP/wycheproof).
