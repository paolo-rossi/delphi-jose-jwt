# Delphi JOSE and JWT Library

<p align="center">
  <img src="../logo-full.png" alt="Delphi JOSE and JWT Library" width="250" />
</p>

A [Delphi](https://www.embarcadero.com/products/delphi) implementation of JWT (JSON Web Token,
[RFC 7519](https://tools.ietf.org/html/rfc7519)) and of the JOSE (JSON Object Signing and
Encryption) family of standards: signed tokens (JWS), encrypted tokens (JWE), JSON Web Keys (JWK)
and the JSON Web Algorithms (JWA) behind them.

It is a pure Delphi library, released under the [MIT license](https://github.com/paolo-rossi/delphi-jose-jwt/blob/master/LICENSE),
and it runs on Delphi 10.1 Berlin through Delphi 13 Florence.

```delphi
// Issue a token...
LToken := TJWT.Create;
try
  LToken.Claims.Issuer := 'https://auth.example.com';
  LToken.Claims.Subject := 'paolo.rossi';
  LToken.Claims.Expiration := IncHour(Now, 1);
  LCompact := TJOSE.SHA256CompactToken('my_very_long_and_safe_secret_key', LToken);
finally
  LToken.Free;
end;

// ...and validate it on the other side
TJOSEConsumerBuilder.NewConsumer
  .SetVerificationKey('my_very_long_and_safe_secret_key')
  .SetExpectedAlgorithms([TJOSEAlgorithmId.HS256])
  .SetExpectedIssuer(True, 'https://auth.example.com')
  .SetRequireExpirationTime
  .Build
  .Process(LCompact);
```

---

## Documentation

| Start here | |
|---|---|
| [Installation](installation.md) | Supported Delphi versions, adding the library to a project, packages, OpenSSL deployment |
| [The JOSE standard](jose-standard.md) | What JWT, JWS, JWE, JWK and JWA are, how a token is built, and where each concept lives in the library |

| Guides | |
|---|---|
| [JWT guide](jwt-guide.md) | Building tokens, registered and custom claims, the fluent producer, validating claims with the consumer |
| [JWS guide](jws-guide.md) | Signing and verifying: algorithms, keys, certificates, algorithm allowlists, the `TJWS` class |
| [JWE guide](jwe-guide.md) | Encrypting and decrypting: `dir`, RSA-OAEP, nested JWTs (signed then encrypted), compression |
| [JWK guide](jwk-guide.md) | JSON Web Keys and key sets: PEM import/export, thumbprints, publishing a JWKS, verifying against one |

| Reference | |
|---|---|
| [Crypto providers](providers.md) | The three crypto backends (OpenSSL 1.0.x via Indy, OpenSSL 1.1+/3.x/4.x via TaurusTLS, pure-Pascal CryptoLib4Pascal), and how to write your own |
| [Security best practices](security.md) | What the library protects against, and what is left to you |
| [Troubleshooting](troubleshooting.md) | Common error messages, what they mean and how to fix them |

Every guide comes with a console project under `Samples\` that compiles and runs all of its code,
so the snippets in the documentation are known to work.

---

## Features

- **JWT**: registered claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`), custom claims, and
  custom claim classes for strongly typed access.
- **JWS** (signed tokens), compact serialization, with HMAC, RSA PKCS#1 v1.5, RSA-PSS and ECDSA.
- **JWE** (encrypted tokens), compact serialization: shared-secret (`dir`) and RSA-OAEP key
  management, AES-GCM and AES-CBC-HMAC content encryption, `DEF` compression, nested JWTs.
- **JWK** and **JWKS** (RFC 7517): `oct`, `RSA` and `EC` keys, PEM import and export, RFC 7638
  thumbprints, public key sets, key selection by `kid`.
- **Token validation** with `TJOSEConsumer`: signature, algorithm allowlists, and every
  registered claim, with clock skew and custom validators.
- **Swappable cryptography**: every cryptographic operation goes through a provider registry, so
  you choose between OpenSSL 1.0.x (default), OpenSSL 1.1/3.x/4.x and a pure-Pascal stack with no
  DLLs at all, or plug in your own (an HSM, another crypto library).
- **Safe defaults**: `alg: none` is never accepted, HMAC refuses PEM keys (no RS256 to HS256
  substitution), weak keys are refused, base64url is decoded strictly, JWE errors reveal nothing to
  an attacker. Checked against Google's [Project Wycheproof](https://github.com/C2SP/wycheproof)
  vectors.

### Supported algorithms

| Purpose | Algorithms |
|---|---|
| Signing (JWS `alg`) | `HS256` `HS384` `HS512` · `RS256` `RS384` `RS512` · `PS256` `PS384` `PS512` · `ES256` `ES384` `ES512` `ES256K` |
| Key management (JWE `alg`) | `dir` · `RSA-OAEP` · `RSA-OAEP-256` |
| Content encryption (JWE `enc`) | `A128GCM` `A192GCM` `A256GCM` · `A128CBC-HS256` `A192CBC-HS384` `A256CBC-HS512` |
| Compression (JWE `zip`) | `DEF` |
| JWK key types (`kty`) | `oct` · `RSA` · `EC` (P-256, P-384, P-521, secp256k1) |

Not supported: `none` (refused on purpose), AES key wrap (`A*KW`) and ECDH-ES (planned), `RSA1_5`
(never: it is vulnerable to padding-oracle attacks), the JWS/JWE JSON serializations.

---

## How the library is organized

```mermaid
flowchart TB
  App["Your application"]
  subgraph API["High-level API"]
    Builder["TJOSE<br/>JOSE.Core.Builder"]
    Producer["TJOSEProducerBuilder<br/>JOSE.Producer"]
    Consumer["TJOSEConsumerBuilder<br/>JOSE.Consumer"]
  end
  subgraph Model["Object model"]
    JWTm["TJWT / TJWTClaims"]
    JWSm["TJWS"]
    JWEm["TJWE"]
    JWKm["TJWK / TJSONWebKey / TJSONWebKeySet"]
  end
  Registry["Algorithm registry (JWA)"]
  Providers["TJOSEProviders"]
  subgraph Stacks["Crypto provider stacks"]
    Def["Default<br/>OpenSSL 1.0.x via Indy"]
    Taurus["TaurusTLS<br/>OpenSSL 1.1 / 3.x / 4.x"]
    CL["CryptoLib4Pascal<br/>pure Pascal"]
    Own["Your own"]
  end
  App --> API --> Model --> Registry --> Providers --> Stacks
```

| You want to | Use | Unit |
|---|---|---|
| Sign, verify, encrypt or decrypt in one call | `TJOSE` | `JOSE.Core.Builder` |
| Build a signed token with a fluent interface | `TJOSEProcess` (`TJOSEProducerBuilder`) | `JOSE.Producer` |
| Validate an incoming token and its claims | `TJOSEConsumerBuilder` / `IJOSEConsumer` | `JOSE.Consumer` |
| Work with the token and its claims | `TJWT`, `TJWTClaims`, `TJWTHeader` | `JOSE.Core.JWT` |
| Control the signature step by step | `TJWS` | `JOSE.Core.JWS` |
| Control the encryption step by step | `TJWE` | `JOSE.Core.JWE` |
| Hold a key | `TJWK` (raw bytes), `TJSONWebKey` (RFC 7517) | `JOSE.Core.JWK` |
| Pick an algorithm | `TJOSEAlgorithmId`, `TJOSEEncryptionAlgorithmId` | `JOSE.Core.JWA` |
| Change the crypto backend | `TJOSEProviders` and the provider stacks | `JOSE.Providers*` |

For incoming tokens, prefer the consumer: it is the only API that combines the signature check
with an algorithm allowlist and claim validation. See [Security best practices](security.md).

---

## Quick start

1. [Install](installation.md) the library: add `Source\Common` and `Source\JOSE` to your project's
   search path, or install the runtime package.
2. For RSA, ECDSA or JWE with the default crypto stack, deploy the OpenSSL 1.0.2 DLLs next to your
   executable. HMAC (`HS*`) needs no DLL on Delphi 10 Seattle or later.
3. Issue and validate a token:

```delphi
uses
  System.SysUtils, System.DateUtils,
  JOSE.Types.Bytes,
  JOSE.Core.JWT,
  JOSE.Core.JWA,
  JOSE.Core.Builder,
  JOSE.Consumer;

const
  SECRET = 'my_very_long_and_safe_secret_key'; // 32 bytes: HS256 needs at least 256 bits

var
  LToken: TJWT;
  LCompact: TJOSEBytes;
begin
  LToken := TJWT.Create;
  try
    LToken.Claims.Issuer := 'https://auth.example.com';
    LToken.Claims.Subject := 'paolo.rossi';
    LToken.Claims.IssuedAt := Now;
    LToken.Claims.Expiration := IncHour(Now, 1);

    LCompact := TJOSE.SerializeCompact(SECRET, TJOSEAlgorithmId.HS256, LToken);
  finally
    LToken.Free;
  end;

  // Raises EInvalidJWTException (or EJOSEException) if anything is wrong
  TJOSEConsumerBuilder.NewConsumer
    .SetVerificationKey(SECRET)
    .SetExpectedAlgorithms([TJOSEAlgorithmId.HS256])
    .SetExpectedIssuer(True, 'https://auth.example.com')
    .SetRequireExpirationTime
    .Build
    .Process(LCompact);
end;
```

From here, the [JWT guide](jwt-guide.md) covers claims and validation, and the
[JWS guide](jws-guide.md) covers keys and algorithms.

---

## Projects using the library

- [WiRL](https://github.com/delphi-blocks/WiRL), a RESTful library for Delphi
- [MCPConnect](https://github.com/delphi-blocks/MCPConnect), a framework for building MCP (Model
  Context Protocol) servers in Delphi
- [TMS XData](https://www.tmssoftware.com/site/xdata.asp) and
  [TMS Sparkle](https://www.tmssoftware.com/site/sparkle.asp)

## Articles

- [JWT authentication with Delphi, part 1](https://blog.paolorossi.net/post/jwt-authentication-with-delphi-part-1/): JWT and authentication technologies
- [Part 2](https://blog.paolorossi.net/post/jwt-authentication-with-delphi-part-2/): understanding the JSON Web Token
- [Part 3](https://blog.paolorossi.net/post/jwt-authentication-with-delphi-part-3/): generating and verifying tokens
- [Part 4](https://blog.paolorossi.net/post/jwt-authentication-with-delphi-part-4/): validating claims with the consumer

## Project links

- Source code and issues: [github.com/paolo-rossi/delphi-jose-jwt](https://github.com/paolo-rossi/delphi-jose-jwt)
- License: MIT
- Author: Paolo Rossi
