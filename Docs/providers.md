# Crypto providers

The library does no cryptography itself. Every hash, signature, cipher and base64 operation goes
through a provider registry, `TJOSEProviders` (unit `JOSE.Providers`), and the registry is filled
by a **provider stack**. You choose the stack that suits your deployment, or plug in your own
implementation of a single operation.

- [The three stacks](#the-three-stacks)
- [Choosing a stack](#choosing-a-stack)
- [Default: OpenSSL 1.0.x via Indy](#default-openssl-10x-via-indy)
- [TaurusTLS: OpenSSL 1.1, 3.x, 4.x](#taurustls-openssl-11-3x-4x)
- [CryptoLib4Pascal: pure Pascal](#cryptolib4pascal-pure-pascal)
- [Switching stacks](#switching-stacks)
- [Writing your own provider](#writing-your-own-provider)
- [Threading](#threading)

---

## The three stacks

| Stack | Unit | Backend | Native DLLs | In the `.dpk` |
|---|---|---|---|---|
| `TJOSEDefaultProviders` | `JOSE.Providers.Default` | OpenSSL 1.0.x through Indy's bindings | OpenSSL **1.0.2** (`libeay32.dll`/`ssleay32.dll`) | yes |
| `TJOSETaurusTLSProviders` | `JOSE.Providers.TaurusTLS` | OpenSSL through [TaurusTLS](https://github.com/JPeterMugaas/TaurusTLS) | OpenSSL **1.1.x, 3.x or 4.x** | no |
| `TJOSECryptoLibProviders` | `JOSE.Providers.CryptoLib` | [CryptoLib4Pascal](https://github.com/Xor-el/CryptoLib4Pascal) | **none** | no |

All three implement every feature of the library: HMAC, RSA (PKCS#1 v1.5 and PSS), ECDSA (P-256,
P-384, P-521, secp256k1), X.509 public key extraction, JWK PEM import/export, and JWE (AES-GCM,
AES-CBC, RSA-OAEP). The whole test suite runs on each of them, so they are interchangeable: a token
signed on one stack verifies on the others.

```mermaid
flowchart TB
  Lib["JOSE algorithms<br/>HS*, RS*, PS*, ES*, JWE, JWK"] --> Reg["TJOSEProviders<br/>Base64, HMAC, RSA, ECDSA, Certificate,<br/>RSAKeyMaterial, ECKeyMaterial,<br/>AESGCM, AESCBC, RSAEncryption"]
  Reg --> D["Default<br/>Indy + OpenSSL 1.0.2"]
  Reg --> T["TaurusTLS<br/>OpenSSL 1.1 / 3.x / 4.x"]
  Reg --> C["CryptoLib4Pascal<br/>no DLLs"]
  Reg --> O["Your own provider<br/>for one slot or all"]
```

---

## Choosing a stack

| Situation | Stack |
|---|---|
| HMAC only (`HS*`) on Delphi 10 Seattle or later | Any: HMAC uses `System.Hash` and needs no DLL. Keep the default |
| Your application already deploys OpenSSL 1.0.2 for Indy | Default |
| You deploy (or the OS provides) OpenSSL 3.x, or you must stay on supported OpenSSL versions | TaurusTLS |
| Linux, where only OpenSSL 3.x is available | TaurusTLS |
| No native DLLs at all, or a single-file deployment | CryptoLib4Pascal |
| An HSM, a cloud KMS, another crypto library | [Your own](#writing-your-own-provider), for the operations it covers |

OpenSSL 1.0.2 went out of support in 2019. If you are starting a new project that needs RSA, ECDSA
or JWE, prefer TaurusTLS or CryptoLib4Pascal.

---

## Default: OpenSSL 1.0.x via Indy

Registered automatically when `JOSE.Providers` is initialized: there is nothing to call.

- Uses the OpenSSL bindings of the Indy that ships with Delphi (`IdSSLOpenSSLHeaders`), plus some
  entry points of its own (`JOSE.OpenSSL.Headers`).
- Needs OpenSSL **1.0.2** for RSA, ECDSA, PEM handling and JWE. The Indy that ships with Delphi
  refuses OpenSSL 1.1.0 and later, and the stack reads some OpenSSL 1.0 structures directly.
- HMAC and base64 use the RTL (`System.Hash`, `System.NetEncoding`), so HS* tokens need no DLL from
  Delphi 10 Seattle on.
- Optional OpenSSL functions are loaded on first use, and a missing one is reported only when that
  feature is used: a library without the PSS functions still does RS*, one without the JWE
  functions (before 1.0.2) still does JWS.

Deployment: [Installation, deploying OpenSSL](installation.md#deploying-openssl).

---

## TaurusTLS: OpenSSL 1.1, 3.x, 4.x

[TaurusTLS](https://github.com/JPeterMugaas/TaurusTLS) is an OpenSSL binding for Indy that supports
the current OpenSSL versions. The JOSE stack uses only OpenSSL's accessor functions, never the
internal structures, so it keeps working as OpenSSL evolves.

**Setup**

1. Get TaurusTLS from [its repository](https://github.com/JPeterMugaas/TaurusTLS), and add its
   `Source` folder to your project's search path (or install its runtime package).
2. Add `Source\Common\JOSE.Providers.TaurusTLS.pas` to your project.
3. Deploy the OpenSSL DLLs next to your executable: `libcrypto-3.dll` and `libssl-3.dll` for
   Win32, `libcrypto-3-x64.dll` and `libssl-3-x64.dll` for Win64 (or the `-4`/`-1_1` equivalents).
   TaurusTLS looks for OpenSSL 4.x first, then 3.x, then 1.1. Windows builds are linked from the
   [TaurusTLS OpenSSL distribution](https://github.com/JPeterMugaas/OpenSSL-Distribution/tree/main/binaries/Windows).
   On Linux, the system's OpenSSL is used.
4. Register the stack at startup:

```delphi
uses
  JOSE.Providers.TaurusTLS;

begin
  TJOSETaurusTLSProviders.Register;
  ...
```

HMAC and base64 still use the RTL on this stack; everything else goes through OpenSSL.

---

## CryptoLib4Pascal: pure Pascal

[CryptoLib4Pascal](https://github.com/Xor-el/CryptoLib4Pascal) is a cryptography library written
entirely in Object Pascal. With this stack the library needs no native code at all, on any
platform.

**Setup**

1. Get [CryptoLib4Pascal](https://github.com/Xor-el/CryptoLib4Pascal) and its two dependencies,
   [HashLib4Pascal](https://github.com/Xor-el/HashLib4Pascal) and
   [SimpleBaseLib4Pascal](https://github.com/Xor-el/SimpleBaseLib4Pascal).
2. Make their units available to your project. The three source trees have many nested folders,
   too many for a project search path (the compiler's command line overflows), so either:
   - install their runtime packages in the IDE, or
   - compile them once into a single folder of `.dcu` files and put that folder on the search
     path. The repository's `Libs\build-cryptolib-deps.ps1` does exactly this for the test project
     and is a good starting point.
3. Add `Source\Common\JOSE.Providers.CryptoLib.pas` to your project.
4. Register the stack at startup:

```delphi
uses
  JOSE.Providers.CryptoLib;

begin
  TJOSECryptoLibProviders.Register;
  ...
```

From then on, no OpenSSL DLL is loaded for any JOSE operation.

**Leave CryptoLib's strict PKCS#1 checks on.** `TCryptoLibConfig.Pkcs1.StrictDigestInfo` makes an
`RS256`/`RS384`/`RS512` signature verify only when its DigestInfo is exactly the one RFC 8017
prescribes. It is on by default and the library never changes it, but it is a process-wide
setting: if your application, or another library in it, sets it to `False`, every `RS*`
verification accepts a second encoding of the same signature too. Variant encodings are what
signature forgeries against PKCS#1 v1.5 have historically exploited. `StrictLength`, its
companion, only applies to PKCS#1 v1.5 *encryption*, which JOSE does not use (`RSA1_5` is not
implemented).

---

## Switching stacks

`Register` fills every slot of the registry, replacing whatever was there before. `Unregister`
empties them, and `TJOSEProviders.RegisterProvider` brings back the default stack:

```delphi
uses
  JOSE.Providers,
  JOSE.Providers.CryptoLib;

begin
  TJOSECryptoLibProviders.Register;   // from here on: CryptoLib4Pascal
  ...
  TJOSECryptoLibProviders.Unregister;
  TJOSEProviders.RegisterProvider;    // back to the default stack
end;
```

With the registry empty, any operation raises `EJOSEProvidersNotRegistered` ("JOSE global
providers are not registered").

Tokens and keys do not depend on the stack that produced them: a token signed with one stack
verifies with any other, and a PEM exported by one is read by all.

---

## Writing your own provider

Each slot of `TJOSEProviders` is an interface declared in `JOSE.Providers.Interfaces`. You can
replace a single slot and keep the rest of the current stack:

| Slot (`TJOSEProviders.`) | Interface | Used for |
|---|---|---|
| `Base64` | `IJOSEBase64Provider` | Base64 and base64url encoding |
| `HMAC` | `IJOSEHmacProvider` | `HS256`, `HS384`, `HS512`; the HMAC half of `A*CBC-HS*` |
| `RSA` | `IJOSESignerRSA` | `RS*`, `PS*` signing and verification |
| `ECDSA` | `IJOSESignerECDSA` | `ES*` signing and verification |
| `Certificate` | `IJOSECertificateProvider` | Extracting the public key from an X.509 certificate |
| `RSAKeyMaterial` | `IJOSERSAKeyMaterialProvider` | RSA JWK to and from PEM |
| `ECKeyMaterial` | `IJOSEECKeyMaterialProvider` | EC JWK to and from PEM |
| `AESGCM` | `IJOSEAESGCMProvider` | JWE `A*GCM` |
| `AESCBC` | `IJOSEAESCBCProvider` | JWE `A*CBC-HS*` (the AES part) |
| `RSAEncryption` | `IJOSERSAEncryptionProvider` | JWE `RSA-OAEP`, `RSA-OAEP-256` |

`Base64`, `HMAC`, `RSA`, `ECDSA` and `Certificate` are the core of the stack. The others are
optional capabilities: a stack without them still signs and verifies, and the features that need
them raise `EJOSEProvidersNotRegistered` when used. `TJOSEProviders.HasAESGCM`, `HasAESCBC`,
`HasRSAKeyMaterial` and `HasRSAEncryption` tell you whether one is there.

Keys are passed to providers as raw bytes, in the form the application gave them to the library:
a secret for HMAC, a PEM (or an X.509 certificate, for verification) for RSA and ECDSA. An HSM
provider can define its own convention, for example a key label instead of a PEM, as long as the
application passes the same thing in its `TJWK`.

A minimal example, an HMAC provider built on the RTL:

```delphi
uses
  System.SysUtils, System.Hash,
  JOSE.Crypto.Algorithms,
  JOSE.Providers.Interfaces,
  JOSE.Providers;

type
  TMyHmacProvider = class(TInterfacedObject, IJOSEHmacProvider)
  public
    function Sign(const AInput, AKey: TBytes; AAlg: THMACAlgorithm): TBytes;
  end;

function TMyHmacProvider.Sign(const AInput, AKey: TBytes; AAlg: THMACAlgorithm): TBytes;
begin
  case AAlg of
    THMACAlgorithm.SHA256: Result := THashSHA2.GetHMACAsBytes(AInput, AKey, THashSHA2.TSHA2Version.SHA256);
    THMACAlgorithm.SHA384: Result := THashSHA2.GetHMACAsBytes(AInput, AKey, THashSHA2.TSHA2Version.SHA384);
    THMACAlgorithm.SHA512: Result := THashSHA2.GetHMACAsBytes(AInput, AKey, THashSHA2.TSHA2Version.SHA512);
  else
    raise ENotSupportedException.Create('Unsupported HMAC algorithm');
  end;
end;

begin
  // Replaces only the HMAC slot: RSA, ECDSA and the rest stay as they are
  TJOSEProviders.HMAC := TMyHmacProvider.Create;
end.
```

Rules a provider must follow:

- **Verification returns `False`, it does not raise,** for a signature that does not match. Raise
  `ESignException` (unit `JOSE.Signing.Base`) for a key that cannot be used (unreadable, wrong
  type): that exception reaches the caller as it is.
- **Signatures in JOSE format.** ECDSA signatures are the raw `R || S` concatenation, each half as
  long as the curve's order (64 bytes for P-256), not the DER encoding most libraries produce. The
  provider converts in both directions; the library checks the length before calling `Verify`.
- **JWE decryption raises `EJOSECryptoException`** for any failure caused by the input (bad tag,
  bad padding): the library replaces it with one generic message, so that the error tells an
  attacker nothing. Other exception classes are treated as faults and passed through.
- **Thread safety.** The registry is read by every thread that signs or verifies, without locks:
  a provider must be safe to call from several threads at once.

The stacks that ship with the library (`JOSE.Providers.Default`, `.TaurusTLS`, `.CryptoLib`) are
complete examples of every interface.

---

## Threading

Registering a stack, or assigning a slot, is a **startup operation**: do it once, before any other
thread uses the library. The slots are read on every operation without locking, which keeps
signing and verifying fast, so swapping a provider while other threads are working can hand one of
them half of each stack. Registration itself is serialized, so two threads registering at once
cannot interleave their slots, but there is no guarantee about which one wins.
