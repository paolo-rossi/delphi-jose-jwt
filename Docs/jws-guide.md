# JSON Web Signature (JWS) — Practical Guide

How to sign and verify tokens with `TJOSE`, `TJWS` and `TJOSEConsumer`: choosing an algorithm and
a key, producing a compact JWS, verifying it with a key, a certificate or a key set, and keeping
an attacker from choosing the algorithm for you.

This guide is about the signature. What goes inside the token (the claims, custom claim classes)
and how the consumer validates it (`exp`, `aud`, `iss`, ...) is in the [JWT guide](jwt-guide.md).

Every snippet in this document is compiled and executed by the companion sample
**`Samples\JWSGuide\JWSGuide.dproj`**, a console app that runs the whole guide top to bottom
(Delphi 13, default OpenSSL provider stack, keys from `Tests\Keys`).

- [What a JWS is](#what-a-jws-is)
- [Algorithms and keys](#algorithms-and-keys)
- [Signing a token](#signing-a-token)
- [The lower-level `TJWS`](#the-lower-level-tjws)
- [Signing and verifying with RSA keys](#signing-and-verifying-with-rsa-keys)
- [Verifying with an X.509 certificate](#verifying-with-an-x509-certificate)
- [RSA-PSS signatures are randomised](#rsa-pss-signatures-are-randomised)
- [ECDSA](#ecdsa)
- [`Verify` or `VerifyOrRaise`](#verify-or-verifyorraise)
- [Key validation](#key-validation)
- [Algorithm substitution and the allowlist](#algorithm-substitution-and-the-allowlist)
- [Choosing the key by `kid`](#choosing-the-key-by-kid)
- [Strict base64url](#strict-base64url)
- [Error handling](#error-handling)
- [Memory ownership rules](#memory-ownership-rules)
- [Provider requirements](#provider-requirements)
- [Running the sample](#running-the-sample)

---

## What a JWS is

A JWS ([RFC 7515](https://tools.ietf.org/html/rfc7515)) protects a payload against changes: anyone
can read it, only the holder of the key can produce a valid signature for it. A signed JWT is a JWS
whose payload is a JSON claims set. The library uses the compact serialization, three base64url
parts joined by dots:

```
header . payload . signature
```

- The **header** is a JSON object: `alg` (the signing algorithm, always), `typ` (`JWT` by
  default), `kid` (which key signed, optional) and any parameter you add.
- The **payload** is the claims JSON.
- The **signature** is computed over the *signing input*: the encoded header, a dot and the
  encoded payload, exactly as they appear in the token.

```mermaid
flowchart LR
  H["Header JSON<br/>alg, typ, kid"] -->|base64url| HE["header"]
  P["Claims JSON"] -->|base64url| PE["payload"]
  HE & PE --> SI["signing input<br/>header.payload"]
  SI -->|"HMAC, RSA or ECDSA<br/>with the key"| S["signature"]
  HE & PE & S --> T["header.payload.signature"]
```

Since the header is part of the signing input, it is protected like the payload: changing `alg` or
`kid` breaks the signature. It is not secret, though, and it is read *before* the signature is
checked, which is why the [algorithm](#algorithm-substitution-and-the-allowlist) and the
[`kid`](#choosing-the-key-by-kid) need care.

Units you will normally need:

```delphi
uses
  JOSE.Types.Bytes,      // TJOSEBytes
  JOSE.Core.Base,        // EJOSEException
  JOSE.Core.JWA,         // TJOSEAlgorithmId
  JOSE.Core.JWK,         // TJWK, TJSONWebKey, TJSONWebKeySet
  JOSE.Core.JWT,         // TJWT
  JOSE.Core.JWS,         // TJWS (only for the lower-level API)
  JOSE.Core.Builder,     // TJOSE
  JOSE.Consumer,         // TJOSEConsumerBuilder, IJOSEConsumer
  JOSE.Encoding.Base64;  // TBase64
```

---

## Algorithms and keys

| `alg` | Algorithm | Signing key | Verification key | Checked by the library |
|---|---|---|---|---|
| `HS256` / `HS384` / `HS512` | HMAC with SHA-2 | shared secret | the same secret | at least 256 / 384 / 512 bits (32 / 48 / 64 bytes); a PEM is refused |
| `RS256` / `RS384` / `RS512` | RSASSA-PKCS1-v1_5 with SHA-2 | RSA private key (PEM) | RSA public key (PEM) or X.509 certificate | RSA key; modulus of at least 2048 bits and a sound public exponent, for signing and verifying alike |
| `PS256` / `PS384` / `PS512` | RSASSA-PSS with SHA-2 | same keys as `RS*` | same keys as `RS*` | same as `RS*` |
| `ES256` | ECDSA, P-256, SHA-256 | EC private key (PEM) | EC public key (PEM) or X.509 certificate | EC key; signature exactly 64 bytes |
| `ES384` | ECDSA, P-384, SHA-384 | | | signature exactly 96 bytes |
| `ES512` | ECDSA, P-521, SHA-512 | | | signature exactly 132 bytes |
| `ES256K` | ECDSA, secp256k1, SHA-256 | | | signature exactly 64 bytes |
| `none` | no signature | | | **always rejected** |

`none` is not in the algorithm registry at all, so a token claiming it fails to verify whatever
the configuration (`Signing algorithm (none) is not supported.`).

Which one to choose:

- **One party signs and verifies** (your own server issues and checks its session tokens): `HS256`
  with a random secret of at least 32 bytes. Simple and fast, but everyone who can verify can also
  sign.
- **Others verify what you sign** (an identity provider, an API consumed by third parties): an
  asymmetric algorithm, so that you publish only the public key. `ES256` gives short keys and short
  signatures; `RS256` is the one every JOSE implementation supports; `PS256` is RSA with the
  more modern padding.

Keys are PEM: a private key (`BEGIN RSA PRIVATE KEY`, `BEGIN EC PRIVATE KEY`, as the test keys
in `Tests\Keys`) to sign, a public key (`BEGIN PUBLIC KEY`) or a certificate to verify. The library also
works with [JSON Web Keys](jwk-guide.md): `TJSONWebKey.ToKeyPair` gives you the PEM or the secret
that the calls below take, and `TJOSE.Verify` accepts a `TJSONWebKey` or a whole key set directly
(see [Choosing the key by `kid`](#choosing-the-key-by-kid)).

---

## Signing a token

`TJOSE.SerializeCompact` signs a `TJWT` and returns the compact token:

```delphi
function Snippet_SignHMAC: TJOSEBytes;
var
  LKey: TJWK;
  LToken: TJWT;
begin
  LKey := TJWK.Create(HMAC_SECRET);
  LToken := TJWT.Create;
  try
    LToken.Header.KeyID := 'hmac-2026';
    LToken.Header.SetHeaderParam('ver', 2);
    LToken.Claims.Subject := 'paolo.rossi';

    // Header + payload, signed with HS256: the compact token
    Result := TJOSE.SerializeCompact(LKey, TJOSEAlgorithmId.HS256, LToken);

    // The header as it went out, "alg" included
    Writeln('header: ', LToken.Header.JSON.ToJSON);
  finally
    LToken.Free;
    LKey.Free;
  end;
end;
```

```
header: {"typ":"JWT","kid":"hmac-2026","ver":2,"alg":"HS256"}
parts: 3
```

`HMAC_SECRET` is the 32-character `'my_very_long_and_safe_secret_key'`. A `TJWK` is a thin
wrapper over the key bytes: a secret (string or `TBytes`) or a PEM. Every `SerializeCompact`
overload also takes the key as a `TJOSEBytes` directly, which spares you the `TJWK`.

The ways to sign:

| Call | Returns | Notes |
|---|---|---|
| `TJOSE.SerializeCompact(AKey, AAlg, AToken)` | the compact token | the key is validated for `AAlg` |
| `TJOSE.SerializeCompact(AKey, AAlg, AToken, ASkipValidation)` | the compact token | `True` skips the [key validation](#key-validation): avoid |
| `TJOSE.SHA256CompactToken(AKey, AToken)` | the compact token | shortcut for `HS256` (also `SHA384CompactToken`, `SHA512CompactToken`) |
| `TJOSE.Sign(AKey, AAlg, AToken)` | **the signature only** | not the token: use `SerializeCompact` |
| `TJWS.Sign` | the signature | the [lower-level API](#the-lower-level-tjws) |

`SerializeCompact` writes `alg` into the header of the `TJWT` you pass, so after the call the
token's header is the one that was signed. Header parameters you add with `SetHeaderParam` are
signed along with the rest.

The library does not process the `crit` header parameter of a JWS: a token whose `crit` lists
extensions is signed and verified like any other. (A JWE with `crit` is rejected.)

The fluent producer (`TJOSEProcess`, unit `JOSE.Producer`) signs the same way; it is covered in the
[JWT guide](jwt-guide.md).

---

## The lower-level `TJWS`

`TJWS` is what `TJOSE` uses inside. It gives you the three parts and the signing input separately:

```delphi
procedure Snippet_TJWSParts;
var
  LKey: TJWK;
  LToken: TJWT;
  LSigner: TJWS;
begin
  LKey := TJWK.Create(HMAC_SECRET);
  LToken := TJWT.Create;
  LSigner := TJWS.Create(LToken);
  try
    LToken.Claims.Subject := 'paolo.rossi';
    LSigner.Sign(LKey, TJOSEAlgorithmId.HS256);

    Writeln('Header       : ', LSigner.Header.AsString);
    Writeln('Payload      : ', LSigner.Payload.AsString);
    Writeln('Signature    : ', LSigner.Signature.AsString);
    Writeln('SigningInput : ', LSigner.SigningInput.AsString);
    Writeln('CompactToken : ', LSigner.CompactToken.AsString);
  finally
    LSigner.Free;
    LToken.Free;
    LKey.Free;
  end;
end;
```

```
Header       : eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9
Payload      : eyJzdWIiOiJwYW9sby5yb3NzaSJ9
Signature    : 3IBuv3GUbyykcEHMEtaWgaHML7FQqovkX2wmtKJBHcY
SigningInput : eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwYW9sby5yb3NzaSJ9
CompactToken : eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwYW9sby5yb3NzaSJ9.3IBuv3GUbyykcEHMEtaWgaHML7FQqovkX2wmtKJBHcY
```

The other members you may need:

- `Sign` without arguments signs with the key set by `SetKey` and the `alg` already in the token
  header (`SetHeaderAlgorithm` sets it).
- `CompactToken` is writable: assigning it parses a token (three parts, each strict base64url) and
  fills the `TJWT`'s header and claims. Nothing is verified at that point.
- `VerifySignature` checks the signature with the key from `SetKey` or `SetKeyFromCert`, and also
  sets the token's `Verified` property. `VerifySignature(AKey, ACompactToken)` does the three steps
  in one call.
- `SkipKeyValidation` turns the [key validation](#key-validation) off for this object.
- `TJWS.CheckCompactToken` (also `TJOSE.CheckCompactToken`) tells you whether a string has the
  shape of a JWS: three non-empty parts, strict base64url, a JSON header and a JSON payload. It
  verifies nothing.

---

## Signing and verifying with RSA keys

The private key signs, the public key verifies. The same two routines are used for `RS256` and,
further down, `PS256`:

```delphi
function Snippet_SignRSA(AAlg: TJOSEAlgorithmId): TJOSEBytes;
var
  LToken: TJWT;
begin
  LToken := TJWT.Create;
  try
    LToken.Claims.Subject := 'paolo.rossi';

    // The private key PEM signs
    Result := TJOSE.SerializeCompact(TFile.ReadAllBytes('rsa-private.pem'), AAlg, LToken);
  finally
    LToken.Free;
  end;
end;

procedure Snippet_VerifyRSA(const ACompactToken: TJOSEBytes);
var
  LToken: TJWT;
begin
  // The public key PEM verifies
  LToken := TJOSE.Verify(TFile.ReadAllBytes('rsa-public.pem'), ACompactToken);
  // nil: the token could not be read, or the key was refused for its "alg"
  if not Assigned(LToken) then
    Writeln('Verify returned nil')
  else
  try
    Writeln(LToken.Header.Algorithm, ' verified: ', BoolToStr(LToken.Verified, True),
      ', sub: ', LToken.Claims.Subject);
  finally
    LToken.Free;
  end;
end;
```

```
RS256 verified: True, sub: paolo.rossi
```

`TJOSE.Verify` has three outcomes, and the code has to handle all three:

- a token with `Verified = True`: the signature checks out;
- a token with `Verified = False`: the token was read, the signature does not match (see
  [`Verify` or `VerifyOrRaise`](#verify-or-verifyorraise));
- `nil`: the token could not be read **or** the key was refused for the token's algorithm (a key
  of the wrong type, too short, a PEM given to `HS256`, ...). The two are not told apart.

A malformed token (wrong number of parts, a part that is not base64url, a JWE) raises
`EJOSEException` instead of returning `nil`.

**`TJOSE.Verify` takes the algorithm from the token's own header.** That is what RFC 7515
prescribes, and it is also why tokens that come from outside should go through the consumer with
an algorithm allowlist: see [Algorithm substitution](#algorithm-substitution-and-the-allowlist).

---

## Verifying with an X.509 certificate

A PEM certificate can stand in for the public key: `TJWS.SetKeyFromCert` extracts it.

```delphi
procedure Snippet_VerifyWithCertificate(const ACompactToken: TJOSEBytes);
var
  LToken: TJWT;
  LVerifier: TJWS;
begin
  LToken := TJWT.Create;
  LVerifier := TJWS.Create(LToken);
  try
    LVerifier.CompactToken := ACompactToken;
    // The public key inside the certificate: the certificate itself is NOT validated
    LVerifier.SetKeyFromCert(TFile.ReadAllBytes(TPath.Combine('cert', 'rsa-x509.pem')));
    Writeln('verified with the certificate: ', BoolToStr(LVerifier.VerifySignature, True));
  finally
    LVerifier.Free;
    LToken.Free;
  end;
end;
```

```
verified with the certificate: True
```

**The certificate is a key container and nothing more.** Its chain, validity dates, revocation
status, key usage and subject are not checked, here or anywhere else in the library: a token signed
with the matching private key verifies under an expired, self-signed or untrusted certificate
just the same. If the certificate is what makes you trust the key, validate or pin it yourself
before handing it over. RSA and EC certificates both work.

---

## RSA-PSS signatures are randomised

`PS256`/`PS384`/`PS512` use the same RSA keys as `RS*`, with PSS padding: MGF1 over the same hash
and a salt as long as the digest ([RFC 7518 §3.5](https://tools.ietf.org/html/rfc7518#section-3.5)).
The salt is random, so the same token signed twice gives two different signatures, both valid:

```delphi
procedure Snippet_PSSIsRandomised;
var
  LFirst, LSecond: TJOSEBytes;
begin
  LFirst := Snippet_SignRSA(TJOSEAlgorithmId.PS256);
  LSecond := Snippet_SignRSA(TJOSEAlgorithmId.PS256);

  Writeln('same token twice, same signature? ', BoolToStr(LFirst = LSecond, True));
  Snippet_VerifyRSA(LFirst);
  Snippet_VerifyRSA(LSecond);
end;
```

```
same token twice, same signature? False
PS256 verified: True, sub: paolo.rossi
PS256 verified: True, sub: paolo.rossi
```

Don't compare PSS (or ECDSA) tokens byte for byte to decide whether they are "the same token":
verify them. `RS*` and `HS*` signatures are deterministic.

---

## ECDSA

```delphi
procedure Snippet_ECDSA;
var
  LToken: TJWT;
  LCompact: TJOSEBytes;
  LParts: TArray<string>;
begin
  LToken := TJWT.Create;
  try
    LToken.Claims.Subject := 'paolo.rossi';
    LCompact := TJOSE.SerializeCompact(TFile.ReadAllBytes('es256-private.pem'),
      TJOSEAlgorithmId.ES256, LToken);
  finally
    LToken.Free;
  end;

  // JOSE's ECDSA signature is R || S, each half the size of the curve: 64 bytes for P-256
  LParts := LCompact.AsString.Split(['.']);
  Writeln('ES256 signature: ', TBase64.URLDecode(LParts[2]).Size, ' bytes');

  LToken := TJOSE.VerifyOrRaise(TFile.ReadAllBytes('es256-public.pem'), LCompact);
  try
    Writeln('ES256 verified, sub: ', LToken.Claims.Subject);
  finally
    LToken.Free;
  end;
end;
```

```
ES256 signature: 64 bytes
ES256 verified, sub: paolo.rossi
```

JOSE does not use the DER-encoded ECDSA signature that most crypto libraries produce: it is the two
integers `R` and `S` side by side, each padded to the size of the curve
([RFC 7518 §3.4](https://tools.ietf.org/html/rfc7518#section-3.4)). That is the form the library
produces, and on verification it refuses a signature of any other length, so a token signed by a
library that wrongly emits DER fails with
`ES256 requires a 64 byte signature (RFC 7518 par. 3.4), got ... bytes` rather than as a generic
invalid signature. ECDSA signatures are randomised, like PSS.

---

## `Verify` or `VerifyOrRaise`

A token whose payload was replaced, keeping the original signature:

```delphi
procedure Snippet_TamperedToken(const ACompactToken: TJOSEBytes);
var
  LParts: TArray<string>;
  LForged: TJOSEBytes;
  LToken: TJWT;
begin
  // Someone swaps the payload for one of their own, keeping the signature
  LParts := ACompactToken.AsString.Split(['.']);
  LParts[1] := TBase64.URLEncode('{"sub":"admin"}').AsString;
  LForged := string.Join('.', LParts);

  // Verify: the token comes back, with Verified = False
  LToken := TJOSE.Verify(HMAC_SECRET, LForged);
  try
    Writeln('Verify        -> Verified: ', BoolToStr(LToken.Verified, True));
  finally
    LToken.Free;
  end;

  // VerifyOrRaise: no token at all
  try
    TJOSE.VerifyOrRaise(HMAC_SECRET, LForged).Free;
  except
    on E: EJOSEException do
      Writeln('VerifyOrRaise -> ', E.Message);
  end;
end;
```

```
Verify        -> Verified: False
VerifyOrRaise -> The JWS signature is invalid
```

`TJOSE.Verify` hands back the forged token, claims and all, with `Verified` set to `False`: code
that forgets to test `Verified` reads `"sub":"admin"` as if it were genuine. **Prefer
`VerifyOrRaise`**: anything it returns has verified, and every failure (unreadable token, refused
key, bad signature) raises an `EJOSEException` with the reason. `TJOSE.DeserializeCompact` behaves
like `Verify`.

`TJOSE.DeserializeOnly` parses without verifying anything: use it only to read the header before
choosing a key (see [Choosing the key by `kid`](#choosing-the-key-by-kid)), never to read claims
you are going to trust.

---

## Key validation

Before signing or verifying, the key is checked against the algorithm. Some keys that fail:

```delphi
procedure TrySign(const AKey: TJOSEBytes; AAlg: TJOSEAlgorithmId);
var
  LToken: TJWT;
begin
  LToken := TJWT.Create;
  try
    LToken.Claims.Subject := 'paolo.rossi';
    try
      TJOSE.SerializeCompact(AKey, AAlg, LToken);
      Writeln(AAlg.AsString, ': signed');
    except
      on E: EJOSEException do
        Writeln(AAlg.AsString, ': ', E.Message);
    end;
  finally
    LToken.Free;
  end;
end;

procedure Snippet_KeyValidation;
begin
  // 32 bytes: enough for HS256, too short for HS512
  TrySign(HMAC_SECRET, TJOSEAlgorithmId.HS256);
  TrySign(HMAC_SECRET, TJOSEAlgorithmId.HS512);
  // A PEM is never a shared secret
  TrySign(TFile.ReadAllBytes('rsa-public.pem'), TJOSEAlgorithmId.HS256);
  // A public key cannot sign
  TrySign(TFile.ReadAllBytes('rsa-public.pem'), TJOSEAlgorithmId.RS256);
  // The wrong kind of key for the algorithm
  TrySign(TFile.ReadAllBytes('es256-private.pem'), TJOSEAlgorithmId.RS256);
end;
```

```
HS256: signed
HS512: Key is too short (256bit), expected (512bit)
HS256: HMAC key is PEM-armoured key material, not a shared secret. Refusing it: an attacker holding the matching public key could forge tokens (RS256/HS256 algorithm substitution)
RS256: Key is not RSA key in PEM format
RS256: Key is not RSA key in PEM format
```

What is checked (see the [table above](#algorithms-and-keys)): the HMAC secret's length
([RFC 7518 §3.2](https://tools.ietf.org/html/rfc7518#section-3.2) requires at least the hash size)
and that it is not a PEM; for RSA, that the key is an RSA key of the right kind (private to sign,
public to verify), of at least 2048 bits, with a sound public exponent; for ECDSA, that it is an EC
key of the right kind. The RSA size check applies to verification too: a token signed with a
1024-bit key is refused (`RSA signing keys must be at least 2048 bits ...`).

The checks can be switched off: `SkipKeyValidation` on `TJWS`, the four-argument
`SerializeCompact(..., True)`, `SetSkipVerificationKeyValidation` on the consumer. **Don't.** An
HMAC secret shorter than the hash is guessable, and skipping the validation also removes the PEM
check that stops the attack in the next section. The only legitimate use is talking to a legacy
system whose short secret you cannot change, and then only until you can.

---

## Algorithm substitution and the allowlist

This is the attack to know about. You issue `RS256` tokens and verify them with your public key,
which anyone can have. An attacker takes that public key, uses it as an HMAC secret, and signs
claims of their choosing as `HS256`:

```delphi
function Snippet_ForgeHS256: TJOSEBytes;
var
  LToken: TJWT;
  LKey: TJWK;
begin
  // The attacker's side: HS256, keyed with *your* RSA public key, which is public
  LKey := TJWK.Create(TFile.ReadAllBytes('rsa-public.pem'));
  LToken := TJWT.Create;
  try
    LToken.Claims.Subject := 'admin';
    // True = skip the key validation that would refuse a PEM as an HMAC secret
    Result := TJOSE.SerializeCompact(LKey, TJOSEAlgorithmId.HS256, LToken, True);
  finally
    LToken.Free;
    LKey.Free;
  end;
end;
```

Your verifier calls `TJOSE.Verify` with the public key. The algorithm comes from the token's
header, so it computes an HMAC with your public key as the secret, and that HMAC matches. Two
things stand in the way, and only one of them is the real control:

```mermaid
flowchart TD
  T["Token claiming alg: HS256<br/>HMAC keyed with your public key"] --> A{"Consumer:<br/>HS256 in SetExpectedAlgorithms?"}
  A -->|"no: the allowlist"| X1(["Rejected"])
  A -->|"yes, or TJOSE.Verify:<br/>no allowlist"| K{"Key validation:<br/>is the HMAC key a PEM?"}
  K -->|"yes: defence in depth"| X2(["Refused"])
  K -->|"validation skipped"| OK(["Forged token accepted"])
```

1. **The defence in depth.** The `HS*` algorithms refuse a key that looks like a PEM, so
   `TJOSE.Verify` refuses the forged token (it returns `nil`, `VerifyOrRaise` raises):

   ```
   Verify returned nil
   ```

   That check is a backstop. It disappears with every other key check when key validation is
   skipped, and it cannot help when both algorithms are asymmetric.

2. **The control: an algorithm allowlist.** The consumer accepts only the algorithms you list:

```delphi
procedure Snippet_AlgorithmAllowlist(const AForged: TJOSEBytes);
begin
  try
    TJOSEConsumerBuilder.NewConsumer
      .SetVerificationKey(TFile.ReadAllBytes('rsa-public.pem'))
      // Only the algorithms you issue
      .SetExpectedAlgorithms([TJOSEAlgorithmId.RS256, TJOSEAlgorithmId.PS256])
      .Build
      .Process(AForged);
    Writeln('accepted');
  except
    on E: EJOSEException do
      Writeln('consumer: ', E.Message);
  end;
end;
```

```
consumer: JWS algorithm [HS256] is not listed among those expected
```

The `alg` is checked before any cryptography. **The default list is every signing algorithm except
`none`**, so a consumer built without `SetExpectedAlgorithms` takes the algorithm from the token,
just like `TJOSE.Verify`. Always set it to what you actually issue, and keep it to the family of the
verification key: `HS*` for a secret, `RS*`/`PS*` for an RSA key, the one `ES*` of the curve for an
EC key. Adding `HS256` to the list above would leave only the PEM check between you and the forged
token. See [one family per key](security.md#always-set-the-expected-algorithms).

The signature-related consumer options:

| Option | Effect |
|---|---|
| `SetVerificationKey(AKey)` | The key that verifies the signature: secret, public key PEM. Without it a JWS raises `A verification key is required to verify the token` |
| `SetExpectedAlgorithms([...])` | The `alg` values accepted. Default: every signing algorithm except `none` |
| `SetSkipVerificationKeyValidation` | Skips the [key validation](#key-validation). Avoid |
| `SetDisableRequireSignature` | Accepts a token without a signature. With JWS that changes nothing in practice, since `none` is rejected anyway; it matters for [encrypted tokens](jwe-guide.md#validating-encrypted-tokens-with-the-consumer) |
| `SetSkipSignatureVerification` | Does not check the signature at all: for debugging tools, never for tokens you trust |

The claim options (`SetExpectedIssuer`, `SetRequireExpirationTime`, ...) are in the
[JWT guide](jwt-guide.md).

---

## Choosing the key by `kid`

A verifier that holds several keys (key rotation, several issuers) reads the token's `kid` to know
which one to use. The issuer puts it in the header:

```delphi
function Snippet_SignWithKid: TJOSEBytes;
var
  LToken: TJWT;
begin
  LToken := TJWT.Create;
  try
    // The kid tells the verifier which of its keys to use
    LToken.Header.KeyID := 'ec-2026';
    LToken.Claims.Subject := 'paolo.rossi';
    Result := TJOSE.SerializeCompact(TFile.ReadAllBytes('es256-private.pem'),
      TJOSEAlgorithmId.ES256, LToken);
  finally
    LToken.Free;
  end;
end;
```

To read the header yourself before choosing a key, parse the token without verifying it:

```delphi
procedure Snippet_ReadHeaderFirst(const ACompactToken: TJOSEBytes);
var
  LToken: TJWT;
begin
  // Parses without verifying: nil if the token cannot be read
  LToken := TJOSE.DeserializeOnly(ACompactToken);
  if Assigned(LToken) then
  try
    Writeln('unverified header: kid=', LToken.Header.KeyID, ' alg=', LToken.Header.Algorithm);
  finally
    LToken.Free;
  end;
end;
```

```
unverified header: kid=ec-2026 alg=ES256
```

If your keys are a [JSON Web Key Set](jwk-guide.md), let `TJOSE` do the choosing:

```delphi
procedure Snippet_VerifyWithKeySet(const ACompactToken: TJOSEBytes);
var
  LSet: TJSONWebKeySet;
  LKey: TJSONWebKey;
  LToken: TJWT;
begin
  LSet := TJSONWebKeySet.Create;
  try
    LKey := TJSONWebKey.FromPEM(TFile.ReadAllBytes('rsa-public.pem'));
    LKey.Kid := 'rsa-2026';
    LSet.AddKey(LKey);
    LKey := TJSONWebKey.FromPEM(TFile.ReadAllBytes('es256-public.pem'));
    LKey.Kid := 'ec-2026';
    LSet.AddKey(LKey);

    // Picks the key whose kid matches the header, then verifies with it
    LToken := TJOSE.VerifyOrRaise(LSet, ACompactToken);
    try
      Writeln('verified with the key set: kid=', LToken.Header.KeyID, ', sub=', LToken.Claims.Subject);
    finally
      LToken.Free;
    end;
  finally
    LSet.Free;
  end;
end;
```

```
verified with the key set: kid=ec-2026, sub=paolo.rossi
```

`TJOSE.SelectKey(ASet, AToken)` is the choosing step on its own: the key whose `kid` matches,
provided its own `alg` (if it has one) does not contradict the header's. A token with no `kid`
resolves only against a set holding exactly one key; anything else raises `EJOSEException` rather
than guessing. The `TJSONWebKey` overloads of `Verify`/`VerifyOrRaise` also refuse a key whose `use`,
`key_ops` or `alg` rule out verifying this token, or whose type does not fit its algorithm: an `RSA`
key is never used for `HS256`, an `oct` key for `RS256`, or a P-256 key for `ES384`.

**The `kid` is a hint, not a credential.** It is read before anything is verified: use it to pick a
key from the ones you already trust, never to load a key from wherever it points. The signature
check that follows is what decides. Note that the key set overloads have no algorithm allowlist of
their own beyond the key's `alg`: give your keys an `alg`, or verify through the consumer.

---

## Strict base64url

RFC 7515 allows only the `A-Z a-z 0-9 - _` alphabet in the parts, with no padding, whitespace or
line breaks. The library checks every part before decoding anything:

```delphi
procedure Snippet_StrictBase64(const ACompactToken: TJOSEBytes);
var
  LPadded: TJOSEBytes;
begin
  // A base64 padding character: still decodable by a lenient decoder, not base64url
  LPadded := ACompactToken + '=';
  Writeln('CheckCompactToken: ', BoolToStr(TJOSE.CheckCompactToken(ACompactToken), True),
    ' / with padding: ', BoolToStr(TJOSE.CheckCompactToken(LPadded), True));
  try
    TJOSE.VerifyOrRaise(HMAC_SECRET, LPadded).Free;
  except
    on E: EJOSEException do
      Writeln('VerifyOrRaise -> ', E.Message);
  end;
end;
```

```
CheckCompactToken: True / with padding: False
VerifyOrRaise -> Part 3 of the Compact Serialization is not valid base64url
```

Without the check, a lenient decoder that skips stray characters would give one token many textual
forms that all verify, which quietly defeats any denylist, replay cache or log search keyed on the
token text. If you have to accept tokens from an issuer that pads its base64url,
`TBase64.StrictURLDecoding := False` turns the check off for the whole process: set it once at
startup, not while other threads are verifying.

---

## Error handling

| Failure | Exception | Message |
|---|---|---|
| Wrong number of parts, a part that is not base64url, a JWE given to a JWS call | `EJOSEException` | names the problem |
| `alg` missing or not supported (`none` included) | `EJOSEException` | `Signing algorithm (...) is not supported.` |
| `alg` not in the consumer's allowlist | `EJOSEException` | `JWS algorithm [...] is not listed among those expected` |
| Key refused for the algorithm (too short, wrong type, a PEM as HMAC secret, RSA under 2048 bits) | `EJOSEException` | names the problem (`TJOSE.Verify` returns `nil` instead) |
| Invalid signature | `EJOSEException` | `The JWS signature is invalid` (`VerifyOrRaise`), `JWS signature is invalid` (consumer); `TJOSE.Verify` returns the token with `Verified = False` |
| ECDSA signature of the wrong length | `EJOSEException` | `ES256 requires a 64 byte signature ...` |
| No verification key given to the consumer | `EJOSEException` | `A verification key is required to verify the token` |
| Claim validation failures | `EInvalidJWTException` | lists every failed validator ([JWT guide](jwt-guide.md)) |
| No provider registered for RSA/ECDSA | `EJOSEProvidersNotRegistered` | |

```delphi
procedure Snippet_ErrorHandling(AConsumer: IJOSEConsumer; const ACompactToken: TJOSEBytes);
begin
  try
    AConsumer.Process(ACompactToken);
    Writeln('Valid token');
  except
    on E: EInvalidJWTException do
      Writeln('Token rejected: ', E.Message);
    on E: EJOSEException do
      Writeln('JOSE error: ', E.Message);
  end;
end;
```

The sample runs it with a consumer that accepts `RS256` only, on an `RS256` token, on a `PS256`
token signed with the same key, and on the forged `HS256` token:

```
Valid token
JOSE error: JWS algorithm [PS256] is not listed among those expected
JOSE error: JWS algorithm [HS256] is not listed among those expected
```

`EInvalidJWTException` is not an `EJOSEException` (it descends straight from `Exception`), so a
handler for `EJOSEException` alone lets claim failures through: catch both.

---

## Memory ownership rules

| Call | Who frees the result |
|---|---|
| `TJOSE.Verify` / `VerifyOrRaise` / `DeserializeCompact` / `DeserializeOnly` | **you** (`Verify`, `DeserializeCompact` and `DeserializeOnly` may return `nil`) |
| `TJOSE.SerializeCompact` / `Sign` / `SHA256CompactToken` | nothing to free: they return a `TJOSEBytes`; the `TJWT` and `TJWK` you pass stay yours |
| `TJWS.Create(AToken)` | **you**, and `AToken` stays yours: free the `TJWS` first |
| `TJWK.Create(...)` | **you** |
| `TJOSE.SelectKey` | the **key set**: a borrowed reference, don't free it |
| `TJSONWebKeySet.AddKey(AKey)` | the **key set** owns `AKey` from then on |

---

## Provider requirements

The signatures go through the [crypto provider](providers.md) registered in `TJOSEProviders`:

| Provider stack | Unit | `HS*` | `RS*`, `PS*`, `ES*` |
|---|---|---|---|
| `TJOSEDefaultProviders` (registered automatically) | `JOSE.Providers.Default` | RTL (`System.Hash`), no DLL on Delphi 10 Seattle and later | OpenSSL 1.0.x DLLs (`libeay32.dll`/`ssleay32.dll`, 1.0.2 recommended), through Indy |
| `TJOSETaurusTLSProviders` | `JOSE.Providers.TaurusTLS` | RTL | OpenSSL 1.1.x/3.x/4.x DLLs, through TaurusTLS |
| `TJOSECryptoLibProviders` | `JOSE.Providers.CryptoLib` | pure Pascal | pure Pascal, no DLLs |

`PS*` on the default stack needs OpenSSL entry points that are loaded the first time PSS is used:
an OpenSSL build without them makes `PS*` fail with a clear message and leaves the other algorithms
working. RSA and ECDSA are compiled out where `RSA_SIGNING` is switched off in `Source\JOSE.inc`
(XE6 and older, iOS): only `HS*` remains there.

---

## Running the sample

```
msbuild Samples\JWSGuide\JWSGuide.dproj /p:Config=Debug /p:Platform=Win32
Samples\Exe\JWSGuide.exe
```

The executable defaults to the keys in `Tests\Keys`; pass another directory as the first parameter
to use your own `rsa-private.pem`/`rsa-public.pem`, `es256-private.pem`/`es256-public.pem` and
`cert\rsa-x509.pem`. Being built on the default provider stack, it needs `libeay32.dll`/`ssleay32.dll`
(OpenSSL 1.0.2) next to the executable, the same pair used by `Tests\Exe`.

The whole run (the `PS256` and `ES256` signatures change at every run, the rest does not):

```
--- HS256
header: {"typ":"JWT","kid":"hmac-2026","ver":2,"alg":"HS256"}
parts: 3
Header       : eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9
Payload      : eyJzdWIiOiJwYW9sby5yb3NzaSJ9
Signature    : 3IBuv3GUbyykcEHMEtaWgaHML7FQqovkX2wmtKJBHcY
SigningInput : eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwYW9sby5yb3NzaSJ9
CompactToken : eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwYW9sby5yb3NzaSJ9.3IBuv3GUbyykcEHMEtaWgaHML7FQqovkX2wmtKJBHcY
Verify        -> Verified: False
VerifyOrRaise -> The JWS signature is invalid
--- RS256 and the certificate
RS256 verified: True, sub: paolo.rossi
verified with the certificate: True
--- PS256
same token twice, same signature? False
PS256 verified: True, sub: paolo.rossi
PS256 verified: True, sub: paolo.rossi
--- ES256
ES256 signature: 64 bytes
ES256 verified, sub: paolo.rossi
--- key validation
HS256: signed
HS512: Key is too short (256bit), expected (512bit)
HS256: HMAC key is PEM-armoured key material, not a shared secret. Refusing it: an attacker holding the matching public key could forge tokens (RS256/HS256 algorithm substitution)
RS256: Key is not RSA key in PEM format
RS256: Key is not RSA key in PEM format
--- algorithm substitution
Verify returned nil
consumer: JWS algorithm [HS256] is not listed among those expected
--- key selection
unverified header: kid=ec-2026 alg=ES256
verified with the key set: kid=ec-2026, sub=paolo.rossi
--- strict base64url
header: {"typ":"JWT","kid":"hmac-2026","ver":2,"alg":"HS256"}
CheckCompactToken: True / with padding: False
VerifyOrRaise -> Part 3 of the Compact Serialization is not valid base64url
--- error handling
Valid token
JOSE error: JWS algorithm [PS256] is not listed among those expected
JOSE error: JWS algorithm [HS256] is not listed among those expected
```
