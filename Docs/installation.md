# Installation

How to add the library to a Delphi project, which Delphi versions and platforms it supports, and
what you need to deploy with your application (OpenSSL, for some algorithms).

- [Requirements](#requirements)
- [Adding the library to a project](#adding-the-library-to-a-project)
- [Runtime packages](#runtime-packages)
- [Deploying OpenSSL](#deploying-openssl)
- [Using another crypto stack](#using-another-crypto-stack)
- [Checking the installation](#checking-the-installation)
- [Building and running the tests](#building-and-running-the-tests)

---

## Requirements

| | |
|---|---|
| **Delphi** | 10.1 Berlin to 13 Florence. Tested with Delphi 11 Alexandria, 12 Athens and 13 Florence (the whole test suite runs on all three) |
| **Platforms** | Windows 32 and 64 bit, Linux 64 bit. Other platforms compile, but RSA, ECDSA and RSA-OAEP need an OpenSSL build for them |
| **Dependencies** | None beyond what ships with Delphi: the RTL and Indy |

Older versions (XE6 and later) may work but are not tested. On XE6 and older, `Source\JOSE.inc`
switches off `RSA_SIGNING`, which removes RSA and ECDSA signing and RSA-OAEP: only HMAC, `dir` and
the symmetric JWE algorithms remain.

On iOS only the Default provider stack is missing, because iOS does not allow OpenSSL to be loaded
at run time as Indy does. RSA, ECDSA and RSA-OAEP stay available through another stack: the
pure-Pascal [CryptoLib4Pascal](providers.md#cryptolib4pascal-pure-pascal) stack needs no native
library and covers them all, certificates included.

The library uses these parts of the RTL: `System.JSON`, `System.Rtti`, `System.Generics.*`,
`System.NetEncoding`, `System.Hash` (HMAC, from Delphi 10 Seattle), `System.ZLib` (JWE
compression) and the usual `System.SysUtils`/`Classes`/`DateUtils`/`IOUtils`. From Indy, it uses the
OpenSSL bindings (`IdSSLOpenSSLHeaders`) for RSA, ECDSA, JWK PEM handling and JWE; before Delphi 10
Seattle it also uses Indy for HMAC.

---

## Adding the library to a project

### From source (recommended)

1. Get the source: clone [github.com/paolo-rossi/delphi-jose-jwt](https://github.com/paolo-rossi/delphi-jose-jwt)
   or download a release.
2. Add both source folders to your project's search path
   (*Project > Options > Building > Delphi Compiler > Search path*), or to the IDE's library path
   (*Tools > Options > Language > Delphi > Library*) to make them available to every project:

   ```
   <library folder>\Source\Common
   <library folder>\Source\JOSE
   ```

3. Add the units you need to your `uses` clause. The usual ones:

   ```delphi
   uses
     JOSE.Types.Bytes,   // TJOSEBytes
     JOSE.Core.JWT,      // TJWT, TJWTClaims
     JOSE.Core.JWA,      // TJOSEAlgorithmId
     JOSE.Core.JWK,      // TJWK, TJSONWebKey
     JOSE.Core.Builder,  // TJOSE
     JOSE.Consumer;      // TJOSEConsumerBuilder
   ```

`Source\JOSE.inc` must stay next to the two folders: almost every unit includes it as
`..\JOSE.inc`.

### Boss

With the [Boss](https://github.com/HashLoad/boss) package manager:

```sh
boss install github.com/paolo-rossi/delphi-jose-jwt
```

### DPM

The repository has a [DPM](https://github.com/DelphiPackageManager/DPM) package spec,
`delphi-jose-jwt.dspec` (package id `paolo_rossi.delphi_jose_jwt`), targeting Delphi 10.1 to 13 on
Win32, Win64 and Linux64.

---

## Runtime packages

If you build with runtime packages, or want the library installed in the IDE, use the package for
your Delphi version under `Packages\`:

| Delphi | Package |
|---|---|
| 10.1 Berlin | `Packages\10.1Berlin\JOSE.dproj` |
| 10.2 Tokyo | `Packages\10.2Tokyo\JOSE.dproj` |
| 10.3 Rio | `Packages\10.3Rio\JOSE.dproj` |
| 10.4 Sydney | `Packages\10.4Sydney\JOSE.dproj` |
| 11 Alexandria, 12 Athens, 13 Florence | `Packages\11AndLater\JOSE.dproj` |

Open it in the IDE and build it, or from a RAD Studio command prompt:

```
msbuild "Packages\11AndLater\JOSE.dproj" /p:Config=Release /p:Platform=Win32
```

The package requires `rtl`, `IndySystem`, `IndyCore` and `IndyProtocols`. Some units are **not**
in the package and have to be added to your project from source if you use them:

| Unit | What it is |
|---|---|
| `JOSE.Producer` | The fluent token producer (`TJOSEProcess`), see the [JWT guide](jwt-guide.md) |
| `JOSE.Providers.TaurusTLS` | The OpenSSL 1.1/3.x/4.x crypto stack, see [Crypto providers](providers.md) |
| `JOSE.Providers.CryptoLib` | The pure-Pascal crypto stack, see [Crypto providers](providers.md) |

---

## Deploying OpenSSL

The default crypto stack reaches OpenSSL through Indy. Whether you need the OpenSSL libraries
depends on what you do:

| Feature | Needs OpenSSL (default stack) |
|---|---|
| HMAC (`HS256`/`HS384`/`HS512`), Delphi 10 Seattle or later | No: `System.Hash` is used |
| HMAC, before Delphi 10 Seattle | Yes |
| RSA (`RS*`, `PS*`) and ECDSA (`ES*`) | Yes |
| JWK PEM import/export (`TJSONWebKey.FromPEM`/`ToPEM`) | Yes |
| JWE, `dir` included | Yes, **1.0.2** or later |
| Parsing tokens, reading claims, base64url | No |

Only the side that signs, verifies, encrypts or decrypts needs it. A client that just forwards a
token it received needs no OpenSSL at all.

### Which version

The default stack works with **OpenSSL 1.0.2** (the 1.0.x line). The Indy that ships with Delphi
refuses to load 1.1.0 and later, and the stack itself relies on 1.0.x internals. For OpenSSL 1.1,
3.x or 4.x, switch to the [TaurusTLS stack](providers.md#taurustls-openssl-11-3x-4x). To deploy no
DLL at all, switch to the [CryptoLib stack](providers.md#cryptolib4pascal-pure-pascal).

### Windows

Get the 1.0.2 binaries from [Indy's OpenSSL-Binaries repository](https://github.com/IndySockets/OpenSSL-Binaries)
and deploy the two DLLs **next to your executable**, matching its bitness:

| Your executable | Files |
|---|---|
| Win32 | `libeay32.dll`, `ssleay32.dll` (32-bit build) |
| Win64 | `libeay32.dll`, `ssleay32.dll` (64-bit build) |

A 32-bit executable cannot load 64-bit DLLs and the other way round: the error is the same
"could not load OpenSSL" in both cases, so check the bitness first.

### Linux

Linux distributions ship OpenSSL 3.x only. For the default stack, install an OpenSSL 1.0.2 build
separately and put its `libcrypto.so`/`libssl.so` on the library path (for example with
`LD_LIBRARY_PATH`). On Linux the [TaurusTLS stack](providers.md#taurustls-openssl-11-3x-4x), which
uses the system's OpenSSL 3.x, is usually simpler.

---

## Using another crypto stack

The library has three interchangeable crypto backends. The default one is registered
automatically; the other two need their own dependency and one call at startup:

```delphi
uses
  JOSE.Providers.CryptoLib;

begin
  TJOSECryptoLibProviders.Register;  // once, before any other thread uses the library
  ...
```

| Stack | Unit | Needs |
|---|---|---|
| Default | `JOSE.Providers.Default` | OpenSSL 1.0.2 DLLs (for RSA, ECDSA, JWE) |
| TaurusTLS | `JOSE.Providers.TaurusTLS` | [TaurusTLS](https://github.com/JPeterMugaas/TaurusTLS) and the OpenSSL 1.1/3.x/4.x DLLs |
| CryptoLib4Pascal | `JOSE.Providers.CryptoLib` | [CryptoLib4Pascal](https://github.com/Xor-el/CryptoLib4Pascal), [HashLib4Pascal](https://github.com/Xor-el/HashLib4Pascal), [SimpleBaseLib4Pascal](https://github.com/Xor-el/SimpleBaseLib4Pascal). No DLLs |

Neither TaurusTLS nor CryptoLib4Pascal is bundled with the library: get them from their own
repositories. [Crypto providers](providers.md) explains how to set each one up.

---

## Checking the installation

This console program checks that the library compiles, and that OpenSSL is found for the
algorithms that need it:

```delphi
program CheckJOSE;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, System.IOUtils,
  JOSE.Types.Bytes,
  JOSE.Core.JWT,
  JOSE.Core.JWA,
  JOSE.Core.Builder;

var
  LToken: TJWT;
  LCompact: TJOSEBytes;
begin
  try
    LToken := TJWT.Create;
    try
      LToken.Claims.Subject := 'check';

      // HMAC: no OpenSSL needed on Delphi 10 Seattle or later
      LCompact := TJOSE.SerializeCompact('my_very_long_and_safe_secret_key', TJOSEAlgorithmId.HS256, LToken);
      Writeln('HS256 ok: ', LCompact.AsString);

      // RSA: needs OpenSSL with the default stack (pass the path of a PEM private key)
      if ParamCount > 0 then
      begin
        LCompact := TJOSE.SerializeCompact(TFile.ReadAllBytes(ParamStr(1)), TJOSEAlgorithmId.RS256, LToken);
        Writeln('RS256 ok: ', LCompact.AsString);
      end;
    finally
      LToken.Free;
    end;
  except
    on E: Exception do
      Writeln(E.ClassName, ': ', E.Message);
  end;
end.
```

If the RS256 step fails, see [Troubleshooting](troubleshooting.md#openssl-cannot-be-loaded).

---

## Building and running the tests

The DUnitX test suite is split into three console projects, one per crypto stack. Each one runs
the whole suite on its stack:

| Project | Stack | Extra setup |
|---|---|---|
| `Tests\JOSE.Tests.dproj` | Default (OpenSSL 1.0.x) | None on Windows: the OpenSSL 1.0.2 DLLs are in `Tests\Exe` |
| `Tests\JOSE.Tests.TaurusTLS.dproj` | TaurusTLS | TaurusTLS sources in `Libs\TaurusTLS`, OpenSSL 3.x/4.x DLLs in `Tests\Exe` |
| `Tests\JOSE.Tests.CryptoLib.dproj` | CryptoLib4Pascal | The three libraries in `Libs\`, precompiled once with `Libs\build-cryptolib-deps.ps1` |

From a RAD Studio command prompt, with [DUnitX](https://github.com/VSoftTechnologies/DUnitX) on
the library path:

```
msbuild "Tests\JOSE.Tests.dproj" /p:Config=Debug /p:Platform=Win32
cd Tests\Exe
JOSE.Tests.exe
```

Run the executables from `Tests\Exe`: the key fixtures are found relative to the working directory.
DUnitX's own options apply, for example `--run:JOSE.Tests.JWT` to run one unit's fixtures.
