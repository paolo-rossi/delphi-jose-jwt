# Troubleshooting

Common problems, the messages they produce, and how to fix them. Search this page for the text of
your error message.

- [OpenSSL cannot be loaded](#openssl-cannot-be-loaded)
- [Key errors](#key-errors)
- [Signature errors](#signature-errors)
- [Claim validation errors](#claim-validation-errors)
- [Malformed tokens](#malformed-tokens)
- [JWE errors](#jwe-errors)
- [Provider errors](#provider-errors)
- [Other questions](#other-questions)

---

## OpenSSL cannot be loaded

**`[OpenSSL] Unable to load OpenSSL libraries`**, **`Error Loading OpenSSL libraries`**,
**`[JWK] Error loading OpenSSL libraries`**

The default crypto stack could not load OpenSSL. It needs OpenSSL for RSA, ECDSA, JWK PEM handling
and JWE (and for HMAC before Delphi 10 Seattle). Check, in this order:

1. **The files are there.** `libeay32.dll` and `ssleay32.dll` next to the executable (Windows), or
   `libcrypto.so`/`libssl.so` on the library path (Linux).
2. **The bitness matches.** A Win32 executable needs the 32-bit DLLs, a Win64 one the 64-bit DLLs.
   A mismatch gives the same error as a missing file.
3. **The version is 1.0.x** (1.0.2 recommended). The default stack cannot load OpenSSL 1.1, 3.x or
   4.x (`libcrypto-3.dll` and similar). To use those, switch to the
   [TaurusTLS stack](providers.md#taurustls-openssl-11-3x-4x).
4. **No other copy gets in the way.** Windows may find a different `libeay32.dll` first (in the
   system folder or on `PATH`). Keeping the DLLs next to the executable avoids that.

To avoid OpenSSL entirely, use the [CryptoLib4Pascal stack](providers.md#cryptolib4pascal-pure-pascal).

**`[RSA] The loaded OpenSSL library does not provide the RSASSA-PSS functions`**

`PS256`/`PS384`/`PS512` need functions that some old OpenSSL builds lack. Upgrade to OpenSSL 1.0.2,
or use `RS*`.

**`[OpenSSL] The loaded OpenSSL library does not provide the JWE functions: OpenSSL 1.0.2 or later is required`**

JWE on the default stack needs OpenSSL 1.0.2. JWS keeps working with older versions.

---

## Key errors

**`Key is too short (128bit), expected (256bit)`**

HMAC keys must be at least as long as the hash: 32 bytes for HS256, 48 for HS384, 64 for HS512.
Use a longer, random secret (`TJOSEBytes.RandomBytes(64)`). A short password is not a safe HMAC key
in any case: tokens can be used to guess it offline.

**`HMAC key is PEM-armoured key material, not a shared secret...`**

A PEM key (`-----BEGIN ...`) was used with an `HS*` algorithm. Either the token claims `HS256`
while you verify with an RSA or EC public key (an algorithm substitution attempt, or a
misconfigured issuer), or your code passes the wrong key. Set the expected algorithms on the
consumer (`SetExpectedAlgorithms`) so such tokens are rejected up front.

**`RSA signing keys must be at least 2048 bits (RFC 7518 par. 3.3 and 3.5), got 1024`**

RSA keys under 2048 bits are refused. Generate a new key:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa-private.pem
openssl pkey -in rsa-private.pem -pubout -out rsa-public.pem
```

**`Key is not RSA key in PEM format`**, **`Key is not ECDSA key in PEM format`**

The key is not a PEM of the kind the algorithm needs. Common causes:

- signing with a **public** key (signing needs the private key): the message is the same even
  though the file is a valid PEM;
- an EC key with an `RS*`/`PS*` algorithm, or an RSA key with `ES*`;
- an EC key on the wrong curve for the algorithm (`ES256` needs P-256, `ES384` P-384, `ES512`
  P-521, `ES256K` secp256k1);
- the key file was read as a string with the wrong encoding, or line breaks were lost. Read it
  with `TFile.ReadAllBytes`.

**`Key is null`**, **`A key is required to sign or verify the token`**

The key passed in is empty: check that the file or setting was actually loaded.

---

## Signature errors

**`TJOSE.Verify` returns `nil`**

A malformed token (wrong number of parts, bad base64url, a JWE) makes `TJOSE.Verify` raise. It
returns `nil` when the header or payload is not readable JSON, and also when the key is refused
(too short, wrong type). Call `TJOSE.VerifyOrRaise` instead while investigating: it raises with the
reason.

**`TJOSE.Verify` returns a token, but `Verified` is `False`**

The signature does not match. `Verify` returns such a token instead of raising, so always test
`Verified` (or use `VerifyOrRaise`, which raises). Causes: a different key than the one used to
sign, the token was modified, or the token was copied incompletely.

**`JWS signature is invalid`** / **`The JWS signature is invalid`**

The same as above, from the consumer or from `VerifyOrRaise`.

**`JWS algorithm [HS256] is not listed among those expected`**

The consumer's `SetExpectedAlgorithms` does not include the token's algorithm. If the issuer really
uses that algorithm, add it; if not, the rejection is doing its job.

**`A verification key is required to verify the token`**

The consumer has no `SetVerificationKey`. For a nested JWE, note that `SetDecryptionKey` does not
also set the verification key.

**`The JWT has no signature but the JWT Consumer is configured to require one`**

The token is unsigned (a plain JWE). If that is intended, call `SetDisableRequireSignature`; see the
[JWE guide](jwe-guide.md#validating-encrypted-tokens-with-the-consumer) before you do.

---

## Claim validation errors

The consumer raises `EInvalidJWTException` with the message
**`JWT rejected due to invalid claims.`** followed by `Validation errors:` and one line per failed
check, for example:

```
JWT rejected due to invalid claims.
Validation errors:
No Audience [aud] claim present
```
 `EInvalidJWTException` does not descend from `EJOSEException`, so catch both:

```delphi
try
  LConsumer.Process(LCompactToken);
except
  on E: EInvalidJWTException do
    Log('Token rejected: ' + E.Message);  // the claim checks that failed
  on E: EJOSEException do
    Log('JOSE error: ' + E.Message);      // signature, algorithm, format
end;
```

**`The JWT is no longer valid - the evaluation time [...] is on or after the Expiration Time [exp=...]`**

The token has expired. If it should not have:

- **compare clocks.** The issuer's and the verifier's clocks must agree; allow a few seconds with
  `SetAllowedClockSkew(30, TJOSETimeUnit.Seconds)`;
- **check how the issuer sets `exp`.** `TJWTClaims.Expiration` takes a *local* `TDateTime` (as
  returned by `Now`) and stores it as UTC. Setting it from a UTC value (`TTimeZone.Local.ToUniversalTime`)
  shifts the token by your time zone offset.

**`The JWT is not yet valid as the evaluation time [...] is before the NotBefore [nbf=...]`**

The same clock considerations, the other way round.

**`The Expiration Time [exp=...] claim value cannot be more than [N] minutes in the future...`**

`SetMaxFutureValidity` limits how far in the future `exp` may be. The token lives longer than you
allow: shorten it at the issuer, or raise the limit.

**`No Expiration Time [exp] claim present`**, **`No Subject [sub] claim present`**, ...

A claim required by `SetRequireExpirationTime`, `SetRequireSubject` (and so on) is missing.

**`Issuer [iss] claim value [...] doesn't match expected value of [...]`**

`SetExpectedIssuer` compares exactly: `https://auth.example.com` and `https://auth.example.com/` are
different issuers. Use `SetExpectedIssuers` for several.

**`Audience [aud] claim doesn't contain an acceptable identifier`**

None of the token's audiences is in `SetExpectedAudience`.

**`The [exp] claim is not a valid NumericDate`**

A date claim holds something other than a number of seconds (a string, a date in milliseconds out
of range). The token is malformed; fix the issuer.

---

## Malformed tokens

**`Part 2 of the Compact Serialization is not valid base64url`**

The token contains characters outside base64url (`A-Z a-z 0-9 - _`). Usually:

- the `Bearer ` prefix of the `Authorization` header was not removed;
- whitespace or a line break at the end (trim the string);
- the token was URL-encoded or HTML-escaped on the way;
- the issuer pads with `=` or uses standard base64 (`+`, `/`). That is not allowed by RFC 7515.
  If you cannot fix the issuer, `TBase64.StrictURLDecoding := False` (unit `JOSE.Encoding.Base64`)
  accepts it, globally: set it once at startup.

**`Malformed Compact Serialization`**, **`A JWS Compact Serialization must have 3 parts`**

The string is not a token at all, or was truncated. A JWS has exactly two dots.

**`Compact Serialization appears to be a JWE Token...`** / **`The token is not a JWE...`**

A JWE (5 parts) was given to a JWS function (`TJOSE.Verify`, `DeserializeCompact`), or the other
way round. Use `TJOSE.Decrypt`/`DecryptAndVerify` for JWE, or the consumer, which handles both.

**`The token segment is not a valid JSON object`**

The header or payload decodes, but not to a JSON object.

---

## JWE errors

**`JWE decryption failed`**

Deliberately the same message for every failure while decrypting: the wrong key, a modified token,
a `dir` key of the wrong length. Check that:

- the key is the recipient's **private** key (RSA-OAEP), or the exact shared key (`dir`);
- a `dir` key is exactly as long as `enc` requires (16, 24 or 32 bytes for GCM; 32, 48 or 64 for
  CBC-HMAC);
- the token reached you unchanged.

**`JWE key management algorithm [RSA-OAEP-256] is not listed among those expected`**

The consumer's JWE allowlists start empty. Add `SetExpectedKeyManagementAlgorithms` and
`SetExpectedEncryptionAlgorithms`.

**`RSA-OAEP needs an RSA key of at least 2048 bits, not 1024`**

As for signing, RSA keys under 2048 bits are refused.

More in the [JWE guide](jwe-guide.md#error-handling).

---

## Provider errors

**`JOSE global providers are not registered...`** (`EJOSEProvidersNotRegistered`)

The provider registry is empty, usually after a `...Providers.Unregister` with no `Register`
afterwards. Call `TJOSEProviders.RegisterProvider` (default stack) or the `Register` of the stack
you use.

**`The registered JOSE provider stack does not support this operation`**

A custom provider setup leaves an optional slot empty (`AESGCM`, `AESCBC`, `RSAEncryption`,
`RSAKeyMaterial`, `ECKeyMaterial`). See [Crypto providers](providers.md#writing-your-own-provider).

---

## Other questions

**Memory leaks reported at shutdown**

Objects returned by the library belong to you: free the `TJWT` returned by `TJOSE.Verify`,
`VerifyOrRaise`, `DeserializeCompact`, `Decrypt` and `DecryptAndVerify`, and the keys you create
(`TJWK`, `TJSONWebKey`). A `TJSONWebKey` added to a `TJSONWebKeySet` belongs to the set. Each guide
ends with a memory ownership table.

**Random crashes or wrong results under load**

Registering a provider stack, registering an algorithm, or changing `TBase64.StrictURLDecoding`
while other threads sign or verify is not supported. Do all configuration at startup.

**Non-ASCII characters in claims come out wrong**

Claims are UTF-8 JSON and the library handles Unicode correctly. If text is garbled, check how it
enters your program: a string literal with non-ASCII characters in a source file without a BOM is
compiled in the Windows ANSI code page, and an HTTP body decoded with the wrong encoding is garbled
before it reaches the library.

**A token from another library does not verify**

Decode it (the header and payload are plain base64url) and compare `alg`, `kid` and the key. Common
mismatches: an ECDSA signature in DER format instead of JOSE's raw `R || S` (rejected with
`ES256 requires a 64 byte signature`), or an HMAC secret that the other side base64-decodes before
use.

Still stuck? Open an issue at
[github.com/paolo-rossi/delphi-jose-jwt/issues](https://github.com/paolo-rossi/delphi-jose-jwt/issues)
with the Delphi version, the crypto stack, the full error message, and (for test keys only) a token
that reproduces it.
