{******************************************************************************}
{                                                                              }
{  Delphi JOSE-JWT Library                                                     }
{  Copyright (c) 2015 Paolo Rossi                                              }
{  https://github.com/paolo-rossi/delphi-jose-jwt                              }
{                                                                              }
{  Licensed under the MIT license                                              }
{                                                                              }
{******************************************************************************}

/// <summary>
///   Runnable companion to Docs\jwt-guide.md: every snippet of the guide, in the
///   order it appears there - building a token, reading its claims, custom
///   claims, producing the compact token, reading it without verifying, and
///   validating it with a consumer, including the rejections the guide shows.
/// </summary>
/// <remarks>
///   The tokens are dated with a fixed instant (2027-01-01T00:00:00Z) and the
///   consumers are given the same fixed clock, so the output is the same on
///   every run. Uses HMAC only: no key files or OpenSSL DLLs are needed, but
///   the keys directory (Tests\Keys, or the first command line parameter) is
///   still made current, as in the other guide samples.
/// </remarks>
program JWTGuide;

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  System.Generics.Collections,
  System.DateUtils,
  System.IOUtils,
  System.Rtti,
  System.JSON,
  JOSE.Types.Bytes,
  JOSE.Types.JSON,
  JOSE.Core.Base,
  JOSE.Core.JWA,
  JOSE.Core.JWT,
  JOSE.Core.Builder,
  JOSE.Context,
  JOSE.Consumer,
  JOSE.Producer;

const
  HMAC_SECRET = 'my_very_long_and_safe_secret_key';

  // 2027-01-01T00:00:00Z: the "now" of every token in this sample
  FIXED_NOW = 1798761600;

// ---------------------------------------------------------------- snippet 1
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

// ---------------------------------------------------------------- snippet 2
procedure Snippet_PrintJSON(AToken: TJWT);
begin
  Writeln('header: ', TJSONUtils.ToJSON(AToken.Header.JSON));
  Writeln('claims: ', TJSONUtils.ToJSON(AToken.Claims.JSON));
end;

// ---------------------------------------------------------------- snippet 3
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

// ---------------------------------------------------------------- snippet 4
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

// ---------------------------------------------------------------- snippet 5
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

// ---------------------------------------------------------------- snippet 6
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

// ---------------------------------------------------------------- snippet 7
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

// ---------------------------------------------------------------- snippet 8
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

// ---------------------------------------------------------------- snippet 9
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

// ---------------------------------------------------------------- snippet 10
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

// ---------------------------------------------------------------- snippet 11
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

// ---------------------------------------------------------------- snippet 12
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

// ---------------------------------------------------------------- snippet 13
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

// ----------------------------------------------------------------

function TamperClaims(const ACompactToken: TJOSEBytes): TJOSEBytes;
var
  LParts: TArray<string>;
  LToken: TJWT;
begin
  // Same header and signature, claims re-encoded with a different role
  LParts := ACompactToken.AsString.Split(['.']);
  LToken := TJOSE.DeserializeOnly(ACompactToken, TAppClaims);
  try
    LToken.ClaimsAs<TAppClaims>.Role := 'superuser';
    LParts[1] := LToken.Claims.URLEncoded.AsString;
  finally
    LToken.Free;
  end;
  Result := string.Join('.', LParts);
end;

procedure RunAll;
var
  LNow: TDateTime;
  LClock: TJOSENumericDate;
  LToken: TJWT;
  LCompact, LCustom: TJOSEBytes;
begin
  LClock := TJOSENumericDate.FromSeconds(FIXED_NOW);
  // Local TDateTime of the fixed instant: the claims properties take local time
  LNow := LClock.AsDateTime;

  Writeln('--- building a token');
  LToken := Snippet_BuildToken(LNow);
  try
    Snippet_PrintJSON(LToken);
    Snippet_ReadClaims(LToken);

    Writeln('--- producing the compact token');
    LCompact := TJOSE.SerializeCompact(HMAC_SECRET, TJOSEAlgorithmId.HS256, LToken);
    Writeln('alg after signing: ', LToken.Header.Algorithm);
    Writeln('parts: ', Length(LCompact.AsString.Split(['.'])), ', length: ', LCompact.Size);

    Writeln('--- removing claims');
    Snippet_RemoveClaims(LToken);
  finally
    LToken.Free;
  end;

  Writeln('--- fluent producer');
  Writeln(Snippet_Producer(LNow));

  Writeln('--- custom claims class');
  LCustom := Snippet_SignCustomClaims(LNow, 'admin');
  Snippet_VerifyCustomClaims(LCustom);

  Writeln('--- reading without verifying');
  Snippet_ReadWithoutVerifying(LCompact);

  Writeln('--- consumer');
  Snippet_Process(Snippet_Consumer(LClock), LCompact);
  // Two hours later: expired
  Snippet_Process(Snippet_Consumer(TJOSENumericDate.FromSeconds(FIXED_NOW + 2 * 3600)), LCompact);
  // A consumer for another audience
  Snippet_Process(
    TJOSEConsumerBuilder.NewConsumer
      .SetVerificationKey(HMAC_SECRET)
      .SetExpectedAlgorithms([TJOSEAlgorithmId.HS256])
      .SetExpectedAudience(True, ['inventory-api'])
      .SetExpectedSubject('mario.bianchi')
      .SetEvaluationTime(LClock)
      .Build,
    LCompact);

  Writeln('--- custom validator and ProcessContext');
  Snippet_ProcessContext(Snippet_CustomValidator(LClock), LCustom);
  Snippet_Process(Snippet_CustomValidator(LClock), Snippet_SignCustomClaims(LNow, 'viewer'));
  // The claims changed after signing
  Snippet_Process(Snippet_CustomValidator(LClock), TamperClaims(LCustom));

  Writeln('--- errors');
  // Another key
  Snippet_Process(
    TJOSEConsumerBuilder.NewConsumer
      .SetVerificationKey('another_very_long_and_safe_secret')
      .SetExpectedAlgorithms([TJOSEAlgorithmId.HS256])
      .SetEvaluationTime(LClock)
      .Build,
    LCompact);
  // An algorithm that is not on the list
  Snippet_Process(
    TJOSEConsumerBuilder.NewConsumer
      .SetVerificationKey(HMAC_SECRET)
      .SetExpectedAlgorithms([TJOSEAlgorithmId.RS256])
      .SetEvaluationTime(LClock)
      .Build,
    LCompact);
  // Not a token at all
  Snippet_Process(Snippet_Consumer(LClock), 'not.a-token');
end;

const
  // The sample builds into Samples\Exe (see the project's DCC_ExeOutput)
  DEFAULT_KEYS_PATH = '..\..\Tests\Keys';

var
  LKeysPath: string;

begin
  try
    LKeysPath := ParamStr(1);
    if LKeysPath.IsEmpty then
      LKeysPath := TPath.Combine(TPath.GetDirectoryName(ParamStr(0)), DEFAULT_KEYS_PATH);

    if not SetCurrentDir(LKeysPath) then
      raise Exception.CreateFmt('Keys directory not found: %s', [LKeysPath]);

    RunAll;
  except
    on E: Exception do
      Writeln('FAILED -> ', E.ClassName, ': ', E.Message);
  end;

  Write('Press ENTER to exit...');
  Readln;
end.
