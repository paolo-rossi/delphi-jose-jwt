# JSON Web Token (JWT) — Practical Guide

How to build, read and validate the claims of a token with `TJWT`, `TJOSE`, the fluent producer
and `TJOSEConsumer`: registered and custom claims, custom claims classes, dates, and the claim
validation that every token coming from outside should go through.

This guide is about the token's content. How it is signed (algorithms, keys, the JWS layer) is in
the [JWS guide](jws-guide.md); encrypted tokens are in the [JWE guide](jwe-guide.md) and JSON Web
Keys in the [JWK guide](jwk-guide.md).

Every snippet in this document is compiled and executed by the companion sample
**`Samples\JWTGuide\JWTGuide.dproj`**, a console app that runs the whole guide top to bottom
(Delphi 13, default provider stack, HS256 only).

- [The object model](#the-object-model)
- [Building a token](#building-a-token)
- [Reading claims](#reading-claims)
- [Dates](#dates)
- [Removing a claim](#removing-a-claim)
- [Custom claims classes](#custom-claims-classes)
- [Producing the compact token](#producing-the-compact-token)
- [The fluent producer](#the-fluent-producer)
- [Reading a token without verifying it](#reading-a-token-without-verifying-it)
- [Validating a token with the consumer](#validating-a-token-with-the-consumer)
- [Custom validators](#custom-validators)
- [Keeping the claims after validation](#keeping-the-claims-after-validation)
- [Error handling](#error-handling)
- [Memory ownership rules](#memory-ownership-rules)
- [Running the sample](#running-the-sample)

---

## The object model

A JWT ([RFC 7519](https://tools.ietf.org/html/rfc7519)) is a JSON object of *claims* (statements
about a subject: who issued the token, who it is for, when it expires, ...) carried inside a JWS
(signed) or a JWE (encrypted). In this library:

| Type | Unit | What it is |
|---|---|---|
| `TJWT` | `JOSE.Core.JWT` | The token: a `Header` and a `Claims` object, plus `Verified` after a signature check |
| `TJWTHeader` | `JOSE.Core.JWT` | The JOSE header: `Algorithm` (`alg`), `HeaderType` (`typ`, `JWT` by default), `KeyID` (`kid`) and any custom parameter |
| `TJWTClaims` | `JOSE.Core.JWT` | The claims set: properties for the registered claims, `SetClaim` for the others. Subclass it for typed custom claims |
| `TJOSE` | `JOSE.Core.Builder` | Static methods: sign (`SerializeCompact`), verify (`Verify`, `VerifyOrRaise`), parse (`DeserializeOnly`) |
| `TJOSEProducerBuilder` (`TJOSEProcess`) | `JOSE.Producer` | Fluent builder that produces a signed token in one chain |
| `TJOSEConsumerBuilder` | `JOSE.Consumer` | Fluent builder of an `IJOSEConsumer`, which verifies a token and validates its claims |
| `TJOSEContext` | `JOSE.Context` | A parsed token, as the consumer and the validators see it |

Header and claims both descend from `TJOSEBase`, a wrapper around a `TJSONObject` that is always
available as `.JSON`.

```mermaid
flowchart LR
  subgraph Issuer
    B["TJWT<br/>header + claims"] -->|"TJOSE.SerializeCompact<br/>TJOSEProcess"| C["compact JWS<br/>header.claims.signature"]
  end
  C -->|"HTTP header, cookie, ..."| R
  subgraph Receiver
    R["compact JWS"] -->|"TJOSEConsumer.Process<br/>signature + claims"| OK(["trusted claims"])
    R -.->|"TJOSE.DeserializeOnly<br/>nothing checked"| U(["untrusted claims"])
  end
```

Units you will normally need:

```delphi
uses
  System.JSON,           // TJSONArray, for array claims
  JOSE.Types.Bytes,      // TJOSEBytes
  JOSE.Types.JSON,       // TJSONUtils, for custom claims classes
  JOSE.Core.Base,        // TJOSENumericDate, TJOSETimeUnit, EJOSEException
  JOSE.Core.JWA,         // TJOSEAlgorithmId
  JOSE.Core.JWT,         // TJWT, TJWTClaims
  JOSE.Core.Builder,     // TJOSE
  JOSE.Context,          // TJOSEContext
  JOSE.Consumer,         // TJOSEConsumerBuilder, IJOSEConsumer, EInvalidJWTException
  JOSE.Producer;         // TJOSEProcess (only for the fluent producer)
```

---

## Building a token

```delphi
function Snippet_BuildToken(ANow: TDateTime): TJWT;
begin
  Result := TJWT.Create;
  try
    // Header: "typ":"JWT" is already there, "alg" is added when the token is signed
    Result.Header.KeyID := 'hmac-2027';
    Result.Header.SetHeaderParam('tenant', 'acme');

    // Registered claims
    Result.Claims.Issuer := 'https://auth.example.com';
    Result.Claims.Subject := 'paolo.rossi';
    Result.Claims.AudienceArray := ['orders-api', 'billing-api'];
    Result.Claims.IssuedAt := ANow;
    Result.Claims.NotBefore := ANow;
    Result.Claims.Expiration := IncHour(ANow, 1);
    Result.Claims.JWTId := 'a1b2c3d4';

    // Custom (private) claims
    Result.Claims.SetClaim('role', 'admin');
    Result.Claims.SetClaimOfType<Integer>('level', 3);
    // Arrays and objects: add the JSON value yourself (the claims own it)
    Result.Claims.JSON.AddPair('scopes',
      TJSONArray.Create.Add('orders:read').Add('orders:write'));
  except
    Result.Free;
    raise;
  end;
end;
```

In real code `ANow` is `Now`. The sample passes a fixed instant (2027-01-01T00:00:00Z) so that the
output below is the same on every run:

```delphi
procedure Snippet_PrintJSON(AToken: TJWT);
begin
  Writeln('header: ', TJSONUtils.ToJSON(AToken.Header.JSON));
  Writeln('claims: ', TJSONUtils.ToJSON(AToken.Claims.JSON));
end;
```

```
header: {"typ":"JWT","kid":"hmac-2027","tenant":"acme"}
claims: {"iss":"https://auth.example.com","sub":"paolo.rossi","aud":["orders-api","billing-api"],"iat":1798761600,"nbf":1798761600,"exp":1798765200,"jti":"a1b2c3d4","role":"admin","level":3,"scopes":["orders:read","orders:write"]}
```

The registered claims ([RFC 7519 §4.1](https://tools.ietf.org/html/rfc7519#section-4.1)):

| Claim | Property | Type | Meaning |
|---|---|---|---|
| `iss` | `Issuer` | `string` | Who issued the token |
| `sub` | `Subject` | `string` | Who the token is about (a user id, a client id) |
| `aud` | `Audience`, `AudienceArray` | `string`, `TArray<string>` | Who the token is meant for |
| `exp` | `Expiration` | `TDateTime` | Not valid on or after this instant |
| `nbf` | `NotBefore` | `TDateTime` | Not valid before this instant |
| `iat` | `IssuedAt` | `TDateTime` | When the token was issued |
| `jti` | `JWTId` | `string` | A unique id, to detect replays |

Each one has a `Has...` property (`HasIssuer`, `HasAudience`, `HasExpiration`, ...) that tells
whether the claim is present at all.

**Audience.** `aud` is either a string or an array of strings. `AudienceArray` is the reliable way
to handle it: assigning one value writes a string, several values write an array, and reading
always returns an array. `Audience` is a convenience that joins and splits on commas, so an
audience that contains a comma is split in two by the setter: use `AudienceArray` when you do not
control the values.

**Unique ids.** `Claims.GenerateJWTId` returns a random base64url id (16 random bytes by default)
to put in `JWTId`.

**Custom claims.** `SetClaim(Name, TValue)` handles strings, integers, floats, booleans and
`TDateTime` (stored as a NumericDate); `SetClaimOfType<T>` is the generic form. Arrays and nested
objects go straight into the `JSON` object, as with `scopes` above. Avoid the registered names and
prefer names that cannot collide with other issuers' claims
([RFC 7519 §4.3](https://tools.ietf.org/html/rfc7519#section-4.3)). Custom header parameters work
the same way through `Header.SetHeaderParam`.

---

## Reading claims

```delphi
procedure Snippet_ReadClaims(AToken: TJWT);
var
  LAudience: string;
  LScopes: TJSONArray;
begin
  Writeln('iss       : ', AToken.Claims.Issuer);
  Writeln('aud       : ', AToken.Claims.Audience);
  for LAudience in AToken.Claims.AudienceArray do
    Writeln('  audience: ', LAudience);

  // The date properties are local TDateTime values; the token holds UTC seconds
  Writeln('exp       : ', TJOSENumericDate.Create(AToken.Claims.Expiration).AsISO8601);
  Writeln('exp (raw) : ', AToken.Claims.JSON.GetValue<Int64>('exp'));

  // Custom claims are read from the JSON object
  Writeln('role      : ', AToken.Claims.JSON.GetValue<string>('role'));
  Writeln('level     : ', AToken.Claims.JSON.GetValue<Integer>('level'));
  LScopes := AToken.Claims.JSON.GetValue<TJSONArray>('scopes');
  Writeln('scopes    : ', LScopes.Count, ' (', LScopes.Items[0].Value, ', ...)');
  Writeln('has nonce : ', BoolToStr(AToken.Claims.ClaimExists('nonce'), True));
end;
```

```
iss       : https://auth.example.com
aud       : orders-api,billing-api
  audience: orders-api
  audience: billing-api
exp       : 2027-01-01T01:00:00.000Z
exp (raw) : 1798765200
role      : admin
level     : 3
scopes    : 2 (orders:read, ...)
has nonce : False
```

A missing registered claim reads as an empty string or a zero date: test the `Has...` property
when the difference matters. There is no `GetClaim` method for custom claims: `ClaimExists` tells
whether one is there, and `Claims.JSON.GetValue<T>` reads it (the overload with a default value,
`GetValue<T>(Name, Default)`, does not raise when the claim is absent). For typed access, use a
[custom claims class](#custom-claims-classes).

---

## Dates

The JWT date claims are *NumericDates*: whole seconds since 1970-01-01T00:00:00Z, so the token
itself carries no time zone. The library converts at the edges:

- The `TDateTime` properties (`Expiration`, `NotBefore`, `IssuedAt`) take and return **local
  time**. Assign `Now` or `IncHour(Now, 1)`, never `TTimeZone.Local.ToUniversalTime(Now)`.
- Fractions of a second are dropped when a date is stored. A non-integer NumericDate in an incoming
  token (`"exp":1700000000.5`) is rounded down.
- `TJOSENumericDate` (unit `JOSE.Core.Base`) is the exact form: `FromSeconds`, `FromUTC` and
  `Now` (read from the UTC clock) build one, `AsSeconds`, `AsDateTime` (local) and `AsISO8601`
  (always UTC) read it. The consumer compares dates as `TJOSENumericDate` seconds, never as local
  `TDateTime`.
- A local `TDateTime` is ambiguous in the hour repeated when daylight saving time ends. When an
  exact instant matters, read the raw seconds (`Claims.JSON.GetValue<Int64>('exp')`) and hand the
  consumer a `TJOSENumericDate`.

---

## Removing a claim

Assigning an empty string to a string claim, a zero date to a date claim or an empty array to
`AudienceArray` removes the claim from the JSON, rather than writing an empty value:

```delphi
procedure Snippet_RemoveClaims(AToken: TJWT);
begin
  Writeln('before: HasNotBefore=', BoolToStr(AToken.Claims.HasNotBefore, True),
    ' HasJWTId=', BoolToStr(AToken.Claims.HasJWTId, True));

  // An empty string or a zero date removes the claim
  AToken.Claims.NotBefore := 0;
  AToken.Claims.JWTId := '';

  Writeln('after : HasNotBefore=', BoolToStr(AToken.Claims.HasNotBefore, True),
    ' HasJWTId=', BoolToStr(AToken.Claims.HasJWTId, True));
end;
```

```
before: HasNotBefore=True HasJWTId=True
after : HasNotBefore=False HasJWTId=False
```

A custom claim is removed with `Claims.JSON.RemovePair(Name).Free`. `TJWT.Clear` empties both the
header and the claims; `TJWT.Clone` makes an independent copy (same header and claims classes).

---

## Custom claims classes

When an application has its own claims, a subclass of `TJWTClaims` gives them typed properties.
Store the values in the inherited `JSON` object, with the helpers of `JOSE.Types.JSON`:

```delphi
type
  /// <summary>Claims of this application: two typed properties over private claims</summary>
  TAppClaims = class(TJWTClaims)
  private
    function GetRole: string;
    procedure SetRole(const AValue: string);
    function GetTenantId: Integer;
    procedure SetTenantId(AValue: Integer);
  public
    property Role: string read GetRole write SetRole;
    property TenantId: Integer read GetTenantId write SetTenantId;
  end;

function TAppClaims.GetRole: string;
begin
  Result := TJSONUtils.GetJSONValueAsString('role', JSON);
end;

procedure TAppClaims.SetRole(const AValue: string);
begin
  TJSONUtils.SetJSONValueFrom<string>('role', AValue, JSON);
end;

function TAppClaims.GetTenantId: Integer;
begin
  Result := JSON.GetValue<Integer>('tid', 0);
end;

procedure TAppClaims.SetTenantId(AValue: Integer);
begin
  TJSONUtils.SetJSONValueFrom<Integer>('tid', AValue, JSON);
end;
```

The claims class is chosen when the `TJWT` is created, and `ClaimsAs<T>` returns the claims with
that type:

```delphi
function Snippet_SignCustomClaims(ANow: TDateTime; const ARole: string): TJOSEBytes;
var
  LToken: TJWT;
  LClaims: TAppClaims;
begin
  // The claims class is chosen when the token is created
  LToken := TJWT.Create(TAppClaims);
  try
    LClaims := LToken.ClaimsAs<TAppClaims>;
    LClaims.Issuer := 'https://auth.example.com';
    LClaims.Subject := 'paolo.rossi';
    LClaims.Audience := 'orders-api';
    LClaims.IssuedAt := ANow;
    LClaims.Expiration := IncHour(ANow, 1);
    LClaims.Role := ARole;
    LClaims.TenantId := 42;

    Result := TJOSE.SerializeCompact(HMAC_SECRET, TJOSEAlgorithmId.HS256, LToken);
  finally
    LToken.Free;
  end;
end;
```

On the receiving side, every method that parses a token takes the claims class as an optional
last parameter (`TJOSE.Verify`, `VerifyOrRaise`, `DeserializeOnly`, `DeserializeCompact`,
`Decrypt`, `DecryptAndVerify`), and the consumer has `SetClaimsClass`:

```delphi
procedure Snippet_VerifyCustomClaims(const ACompactToken: TJOSEBytes);
var
  LToken: TJWT;
begin
  // Pass the claims class to get it back
  LToken := TJOSE.VerifyOrRaise(HMAC_SECRET, ACompactToken, TAppClaims);
  try
    Writeln('role=', LToken.ClaimsAs<TAppClaims>.Role,
      ' tid=', LToken.ClaimsAs<TAppClaims>.TenantId);
  finally
    LToken.Free;
  end;
end;
```

```
role=admin tid=42
```

`ClaimsAs<T>` is a checked cast: it raises `EInvalidCast` if the token was parsed with another
claims class. A custom header class works the same way (`TJWT.Create(THeaderClass, TClaimsClass)`,
`HeaderAs<T>`). `Samples\CustomClaims` is a VCL version of the same idea.

---

## Producing the compact token

`TJOSE.SerializeCompact` signs the token and returns the compact serialization,
`header.claims.signature`, each part base64url-encoded:

```delphi
LCompact := TJOSE.SerializeCompact(HMAC_SECRET, TJOSEAlgorithmId.HS256, LToken);
```

```
alg after signing: HS256
parts: 3, length: 423
```

Signing writes `alg` into the header of the `TJWT` you pass, which stays yours to free. The key is
validated for the algorithm (an HS256 secret must be at least 32 bytes, an RSA key at least 2048
bits); the 4-argument overload with `ASkipValidation = True` turns that off. Choosing the algorithm
and the key is the subject of the [JWS guide](jws-guide.md).

The other ways to get the same result:

- `TJOSE.SHA256CompactToken(Key, Token)` (and `SHA384`/`SHA512`): `SerializeCompact` with `HS*`.
- `TJWS` directly, for access to the individual parts (see the JWS guide).
- `TJOSE.Sign` is **not** one of them: it returns only the *signature* part, not the token.

---

## The fluent producer

`TJOSEProcess` (an alias of `TJOSEProducerBuilder`, unit `JOSE.Producer`) builds and signs a token
in one chain:

```delphi
function Snippet_Producer(ANow: TDateTime): string;
begin
  Result := TJOSEProcess.New
    .SetIssuer('https://auth.example.com')
    .SetSubject('paolo.rossi')
    .SetAudience(['orders-api'])
    .SetIssuedAt(ANow)
    .SetExpiration(IncHour(ANow, 1))
    .SetCustomClaim('role', 'admin')
    .SetKeyID('hmac-2027')
    .SetAlgorithm(TJOSEAlgorithmId.HS256)
    .SetKey(HMAC_SECRET)
    .Build
    .GetCompactString;
end;
```

```
eyJ0eXAiOiJKV1QiLCJraWQiOiJobWFjLTIwMjciLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJwYW9sby5yb3NzaSIsImF1ZCI6Im9yZGVycy1hcGkiLCJpYXQiOjE3OTg3NjE2MDAsImV4cCI6MTc5ODc2NTIwMCwicm9sZSI6ImFkbWluIn0.kIjCbWspMJxwvCNFJuxKLIvFVQSEu88tv5SvqyKwTi0
```

- `SetKey` takes an HMAC secret; for RSA and ECDSA use `SetKeyPair(PublicKey, PrivateKey)` with the
  PEM keys (only the private one is used for signing).
- `Build` raises `EJOSEException` when the key or the algorithm is missing. The `IJOSEProducer` it
  returns works on a copy of the claims: `GetCompactToken` (`TJOSEBytes`) and `GetCompactString`
  sign it, `GetToken` returns a new `TJWT` that you free.
- There is no `SetClaimsClass`: the producer always uses `TJWTClaims`, so custom claims go through
  `SetCustomClaim`.
- `JOSE.Producer.pas` is **not** in the `contains` list of the `JOSE.dpk` packages: if you build
  against the package, add the unit to your project (or have `Source\JOSE` on the search path).

---

## Reading a token without verifying it

`TJOSE.DeserializeOnly` parses a compact JWS and returns its header and claims **without checking
anything**: not the signature, not the dates, not the issuer.

```delphi
procedure Snippet_ReadWithoutVerifying(const ACompactToken: TJOSEBytes);
var
  LToken: TJWT;
begin
  // Parses header and claims, checks nothing: never trust what comes out
  LToken := TJOSE.DeserializeOnly(ACompactToken);
  try
    Writeln('kid=', LToken.Header.KeyID, ' iss=', LToken.Claims.Issuer,
      ' verified=', BoolToStr(LToken.Verified, True));
  finally
    LToken.Free;
  end;
end;
```

```
kid=hmac-2027 iss=https://auth.example.com verified=False
```

Anyone can write any claims into a token, so what comes out of `DeserializeOnly` is a claim, not a
fact. Use it for logging and debugging, or to read the `kid` or the `iss` to choose a verification
key, and then verify. A string that does not have the shape of a JWS (wrong number of parts, not
base64url, a JWE) raises `EJOSEException`; a header or claims part that is not readable JSON makes
it return `nil`. `TJOSEContext` gives the
same unverified view (`GetHeader`, `GetClaims`) and is what the consumer works on.

---

## Validating a token with the consumer

For a token that comes from outside, `TJOSEConsumer` does everything in one call: it parses the
token, checks the algorithm against an allowlist, verifies the signature, and runs the claim
validators. The consumer is built once with `TJOSEConsumerBuilder` and can then process any number
of tokens, from any number of threads.

```delphi
function Snippet_Consumer(const AEvaluationTime: TJOSENumericDate): IJOSEConsumer;
begin
  Result := TJOSEConsumerBuilder.NewConsumer
    // Signature: the key and the algorithms you issue (see jws-guide.md)
    .SetVerificationKey(HMAC_SECRET)
    .SetExpectedAlgorithms([TJOSEAlgorithmId.HS256])

    // String claims
    .SetExpectedIssuer(True, 'https://auth.example.com')
    .SetExpectedAudience(True, ['orders-api'])
    .SetRequireSubject

    // Date claims
    .SetRequireExpirationTime
    .SetRequireIssuedAt
    .SetAllowedClockSkew(30, TJOSETimeUnit.Seconds)
    .SetMaxFutureValidity(2, TJOSETimeUnit.Hours)

    // The sample's fixed clock: leave it out to validate against the current time
    .SetEvaluationTime(AEvaluationTime)
    .Build;
end;

procedure Snippet_Process(AConsumer: IJOSEConsumer; const ACompactToken: TJOSEBytes);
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

The sample processes the token of [Building a token](#building-a-token) at its issue time, then
two hours later, then with a consumer that expects another audience and another subject:

```
Valid token
Token rejected: JWT rejected due to invalid claims.
Validation errors:
The JWT is no longer valid - the evaluation time [2027-01-01T02:00:00.000Z] is on or after the Expiration Time [exp=2027-01-01T01:00:00.000Z] claim value (even when providing [30] seconds of leeway to account for clock skew).

Token rejected: JWT rejected due to invalid claims.
Validation errors:
Audience [aud] claim doesn't contain an acceptable identifier. Expected [inventory-api] as aud value.
Subject [sub] claim value [paolo.rossi] doesn't match expected value of [mario.bianchi]
```

What `Process` does, in order. The signature is checked before any claim is looked at, and every
validator runs, so the exception lists every claim that failed (one line each), not just the first:

```mermaid
flowchart TD
  T["Compact token"] --> P["Parse: TJOSEContext"]
  P -->|malformed| X(["EJOSEException"])
  P --> A{"alg in SetExpectedAlgorithms?"}
  A -->|no| X
  A -->|yes| S["Verify the signature<br/>SetVerificationKey"]
  S -->|invalid| X
  S --> V["Validators, in order:<br/>registered ones, aud, iss,<br/>exp / nbf / iat, sub, jti"]
  V -->|"any message"| E(["EInvalidJWTException<br/>one line per failure"])
  V -->|"all empty"| OK(["Token accepted"])
```

### Claim options

| Builder method | Effect |
|---|---|
| `SetExpectedIssuer(Require, Issuer)` | `iss` must equal `Issuer`. With `Require = False` a token without `iss` passes, one with another `iss` does not |
| `SetExpectedIssuers(Require, [...])` | Same, with several acceptable issuers |
| `SetExpectedAudience(Require, [...])` | `aud` (string or array) must contain at least one of the values |
| `SetSkipDefaultAudienceValidation` | Drops the audience validator altogether |
| `SetRequireSubject` | `sub` must be present |
| `SetExpectedSubject(Subject)` | `sub` must be present and equal `Subject` |
| `SetRequireJwtId` / `SetExpectedJwtId(Id)` | The same for `jti` |
| `SetRequireExpirationTime` | `exp` must be present. **Not the default**: without it, a token that carries no `exp` never expires |
| `SetRequireIssuedAt` | `iat` must be present |
| `SetRequireNotBefore` | `nbf` must be present |
| `SetExpectedType(Require, Type)` | The header `typ` must be `Type` (e.g. `at+jwt`), compared case-insensitively and with the `application/` prefix optional. With `Require = False` a token without `typ` passes, one with another `typ` does not. Still applied after `SetSkipAllDefaultValidators` |
| `SetAllowedClockSkew(N, Unit)` | Leeway for every date comparison, for clocks that are not in sync |
| `SetMaxFutureValidity(N, Unit)` | Rejects a token whose `exp` is further than this from the evaluation time (stored in minutes: a value under a minute disables the check) |
| `SetEvaluationTime(...)` | Validates against a fixed instant instead of the clock: for tests and replays. The `TDateTime` overload takes local time; prefer `TJOSENumericDate` |
| `SetClaimsClass(Class)` | The claims class the token is parsed into, for [custom validators](#custom-validators) |
| `RegisterValidator(Validator)` | Adds your own check |
| `SetSkipAllDefaultValidators` | Drops the aud/iss/date/sub/jti validators (registered ones still run) |
| `SetSkipAllValidators` | Same as above, despite the name: validators added with `RegisterValidator` still run |

How the dates are checked, whatever is required:

- `exp`: the token is rejected when the evaluation time is **on or after** `exp` (minus the skew).
- `nbf`: rejected when the evaluation time is before `nbf` (plus the skew).
- `exp` before `iat` or before `nbf` is rejected.
- A date claim that is present but is not a valid NumericDate (`"exp":"tomorrow"`) is rejected even
  when that claim is not required.
- An `iat` in the future is not rejected on its own. Use `SetMaxFutureValidity` to limit how long a
  token can live.

Without any claim option the consumer still checks the dates that are present, an `iss` or an
`aud` only if you configured one, and requires a signature. That is not much: a production
consumer should at least require `exp` and check `iss` and `aud`.

`iss`, `sub` and `jti` must be JSON strings and `aud` a string or an array of strings (RFC 7519
§4.1) whenever they are present: `"aud":[123]` is rejected, not read as the audience `"123"`.

**Explicit typing.** When one issuer signs several kinds of JWT (access tokens, ID tokens, logout
tokens...) with the same key, a token of one kind can be presented where another is expected.
[RFC 8725 §3.11](https://tools.ietf.org/html/rfc8725#section-3.11) answers this with a distinct
`typ` per kind. `SetExpectedType(True, 'at+jwt')` refuses anything else. For a nested JWT the inner
token's `typ` is checked, for a plain JWE the JWE header's.

### Signature options, briefly

`SetVerificationKey` and `SetExpectedAlgorithms` are covered in the [JWS guide](jws-guide.md).
Always set `SetExpectedAlgorithms` to the algorithms you actually issue: the default accepts every
signing algorithm, which opens the door to algorithm-substitution attacks when the key is an RSA or
EC public key. List only algorithms of the key's family: never `HS*` next to `RS*`, `PS*` or `ES*`.
`SetSkipSignatureVerification`, `SetSkipVerificationKeyValidation` and `SetDisableRequireSignature`
exist for testing and special cases; a consumer that uses them does not
authenticate the token.

---

## Custom validators

A validator is a function of the `TJOSEContext` that returns an empty string when the token is
fine and the reason for rejecting it otherwise. Register it with `RegisterValidator`; with
`SetClaimsClass` it can read typed claims:

```delphi
function Snippet_CustomValidator(const AEvaluationTime: TJOSENumericDate): IJOSEConsumer;
begin
  Result := TJOSEConsumerBuilder.NewConsumer
    .SetClaimsClass(TAppClaims)
    .SetVerificationKey(HMAC_SECRET)
    .SetExpectedAlgorithms([TJOSEAlgorithmId.HS256])
    .SetExpectedAudience(True, ['orders-api'])
    .SetRequireExpirationTime
    .SetEvaluationTime(AEvaluationTime)

    // An empty string means "valid", anything else is the reason for rejecting
    .RegisterValidator(
      function (AContext: TJOSEContext): string
      begin
        Result := '';
        if AContext.GetClaims<TAppClaims>.Role <> 'admin' then
          Result := Format('Role [%s] is not allowed', [AContext.GetClaims<TAppClaims>.Role]);
      end)
    .Build;
end;
```

On a token signed with `role` `viewer`, and on a token whose claims were changed to `superuser`
after signing:

```
Token rejected: JWT rejected due to invalid claims.
Validation errors:
Role [viewer] is not allowed

JOSE error: JWS signature is invalid
```

The second token never reaches the validator: the signature check comes first, which is what makes
the claims worth validating.

Validators run only after the signature has been verified, and the same validator can run on
several threads at once: keep its state in local variables. Registered validators run before the
built-in ones, and their messages are added to the same list.

---

## Keeping the claims after validation

`Process` frees the token it parsed. To use the validated claims afterwards, create the
`TJOSEContext` yourself and call `ProcessContext`:

```delphi
procedure Snippet_ProcessContext(AConsumer: IJOSEConsumer; const ACompactToken: TJOSEBytes);
var
  LContext: TJOSEContext;
begin
  // Process frees what it parsed: keep a context to use the claims afterwards
  LContext := TJOSEContext.Create(ACompactToken, TAppClaims);
  try
    AConsumer.ProcessContext(LContext);
    Writeln('accepted: sub=', LContext.GetClaims.Subject,
      ' role=', LContext.GetClaims<TAppClaims>.Role,
      ' alg=', LContext.GetHeader.Algorithm);
  finally
    LContext.Free;
  end;
end;
```

```
accepted: sub=paolo.rossi role=admin alg=HS256
```

Pass the context the same claims class as the consumer's `SetClaimsClass`: the context, not the
consumer, decides which class the claims are parsed into. `TJOSEContext.Create` raises
`EJOSEException` for a malformed token.

---

## Error handling

| Failure | Exception | Message |
|---|---|---|
| Malformed token (part count, base64url, header or claims not JSON) | `EJOSEException` | `Malformed Compact Serialization`, or names the problem |
| `alg` not in `SetExpectedAlgorithms` | `EJOSEException` | `JWS algorithm [HS256] is not listed among those expected` |
| Wrong key, tampered token | `EJOSEException` | `JWS signature is invalid` |
| No signature while one is required | `EJOSEException` | `The JWT has no signature but the JWT Consumer is configured to require one` |
| No verification key configured | `EJOSEException` | `A verification key is required to verify the token` |
| Any claim validator fails | `EInvalidJWTException` | `JWT rejected due to invalid claims.`, `Validation errors:`, then one line per failed validator |
| Producer without key or algorithm | `EJOSEException` | names what is missing |

`EInvalidJWTException` and `EJOSEException` are unrelated classes, so handle both (as
`Snippet_Process` does) or catch `Exception`. The claims themselves are not in the message, since
they often carry personal data and exception messages end up in logs. Set
`TJOSEConsumer.IncludeClaimsInExceptions := True` to add them while debugging.

The errors of the sample, with another key, with an algorithm that is not on the list, and with a
string that is not a token:

```
JOSE error: JWS signature is invalid
JOSE error: JWS algorithm [HS256] is not listed among those expected
JOSE error: Malformed Compact Serialization
```

Outside the consumer: `TJOSE.Verify` and `TJOSE.DeserializeOnly` raise `EJOSEException` for a
string that is not shaped like a JWS (part count, base64url, a JWE) and return `nil` when its
header or claims cannot be read; `Verify` returns a token with `Verified = False` when the
signature does not check out. `TJOSE.VerifyOrRaise` raises `EJOSEException` in all of these cases.

---

## Memory ownership rules

| Call | Who frees the result |
|---|---|
| `TJWT.Create` | **you** |
| `TJWT.Header`, `TJWT.Claims`, `ClaimsAs<T>` | the **TJWT** |
| A `TJSONValue` you add with `Claims.JSON.AddPair` | the **claims** (do not free it) |
| `Claims.JSON.GetValue<TJSONArray>` and other JSON values you read | the **claims**, borrowed reference |
| `TJOSE.SerializeCompact` | nothing to free: it returns a `TJOSEBytes`; the `TJWT` you pass stays yours |
| `TJOSE.Verify`, `VerifyOrRaise`, `DeserializeOnly`, `DeserializeCompact` | **you** (`Verify`, `DeserializeOnly` and `DeserializeCompact` can return `nil`) |
| `IJOSEConsumer`, `IJOSEConsumerBuilder`, `IJOSEProducer`, `IJOSEProducerBuilder` | reference counted: never call `Free` |
| `IJOSEProducer.GetToken` | **you** (a copy) |
| `TJOSEContext.Create` | **you** |
| `TJOSEContext.GetClaims`, `GetHeader` | the **context**, borrowed reference |

---

## Running the sample

```
msbuild Samples\JWTGuide\JWTGuide.dproj /p:Config=Debug /p:Platform=Win32
Samples\Exe\JWTGuide.exe
```

The sample uses HS256 only, so it needs no key files and no OpenSSL DLLs. Like the other guide
samples it makes the keys directory current (`Tests\Keys`, or the first command line parameter).

The whole run:

```
--- building a token
header: {"typ":"JWT","kid":"hmac-2027","tenant":"acme"}
claims: {"iss":"https://auth.example.com","sub":"paolo.rossi","aud":["orders-api","billing-api"],"iat":1798761600,"nbf":1798761600,"exp":1798765200,"jti":"a1b2c3d4","role":"admin","level":3,"scopes":["orders:read","orders:write"]}
iss       : https://auth.example.com
aud       : orders-api,billing-api
  audience: orders-api
  audience: billing-api
exp       : 2027-01-01T01:00:00.000Z
exp (raw) : 1798765200
role      : admin
level     : 3
scopes    : 2 (orders:read, ...)
has nonce : False
--- producing the compact token
alg after signing: HS256
parts: 3, length: 423
--- removing claims
before: HasNotBefore=True HasJWTId=True
after : HasNotBefore=False HasJWTId=False
--- fluent producer
eyJ0eXAiOiJKV1QiLCJraWQiOiJobWFjLTIwMjciLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJwYW9sby5yb3NzaSIsImF1ZCI6Im9yZGVycy1hcGkiLCJpYXQiOjE3OTg3NjE2MDAsImV4cCI6MTc5ODc2NTIwMCwicm9sZSI6ImFkbWluIn0.kIjCbWspMJxwvCNFJuxKLIvFVQSEu88tv5SvqyKwTi0
--- custom claims class
role=admin tid=42
--- reading without verifying
kid=hmac-2027 iss=https://auth.example.com verified=False
--- consumer
Valid token
Token rejected: JWT rejected due to invalid claims.
Validation errors:
The JWT is no longer valid - the evaluation time [2027-01-01T02:00:00.000Z] is on or after the Expiration Time [exp=2027-01-01T01:00:00.000Z] claim value (even when providing [30] seconds of leeway to account for clock skew).

Token rejected: JWT rejected due to invalid claims.
Validation errors:
Audience [aud] claim doesn't contain an acceptable identifier. Expected [inventory-api] as aud value.
Subject [sub] claim value [paolo.rossi] doesn't match expected value of [mario.bianchi]

--- custom validator and ProcessContext
accepted: sub=paolo.rossi role=admin alg=HS256
Token rejected: JWT rejected due to invalid claims.
Validation errors:
Role [viewer] is not allowed

JOSE error: JWS signature is invalid
--- errors
JOSE error: JWS signature is invalid
JOSE error: JWS algorithm [HS256] is not listed among those expected
JOSE error: Malformed Compact Serialization
Press ENTER to exit...
```
