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
///   Claim validators used by the JOSE Consumer pipeline
/// </summary>
unit JOSE.Consumer.Validators;

{$I ..\JOSE.inc}

interface

uses
  System.SysUtils, System.Generics.Collections,
  JOSE.Types.Bytes,
  JOSE.Core.Base,
  JOSE.Core.Parts,
  JOSE.Core.JWT,
  JOSE.Context;

type
  TJOSEDateClaimsParams = record
  private
    function GetEvaluationTime: TJOSENumericDate;
  public
    RequireExp: Boolean;
    RequireIat: Boolean;
    RequireNbf: Boolean;
    /// <summary>
    ///   A fixed evaluation time as a local TDateTime (0 = none). In the hour
    ///   repeated when daylight saving time ends a local time stands for two
    ///   instants: use SetStaticEvaluationInstant to give an exact one.
    ///   Prefer the setters to writing the fields: they keep the two in step
    /// </summary>
    StaticEvaluationTime: TDateTime;
    /// <summary>
    ///   A fixed evaluation time as an exact instant, used instead of
    ///   StaticEvaluationTime when HasStaticEvaluationInstant is True
    /// </summary>
    StaticEvaluationInstant: TJOSENumericDate;
    HasStaticEvaluationInstant: Boolean;
    AllowedClockSkewSeconds: Integer;
    MaxFutureValidityInMinutes: Integer;

    class function New: TJOSEDateClaimsParams; static;
    function SkewMessage: string;
    /// <summary>Fixes the evaluation time to a local TDateTime</summary>
    procedure SetStaticEvaluationTime(AValue: TDateTime);
    /// <summary>Fixes the evaluation time to an exact instant</summary>
    procedure SetStaticEvaluationInstant(const AValue: TJOSENumericDate);
    /// <summary>
    ///   The instant the claims are evaluated against: the static instant or
    ///   StaticEvaluationTime when one was configured, the current time
    ///   otherwise. Reading it has no side effect, so take a snapshot into a
    ///   local variable to compare several claims against one consistent instant
    /// </summary>
    property EvaluationTime: TJOSENumericDate read GetEvaluationTime;
  end;

  TJOSEValidator = reference to function (AJOSEContext: TJOSEContext): string;

  TJOSEValidatorArray = TArray<TJOSEValidator>;
  TJOSEValidatorArrayHelper = record helper for TJOSEValidatorArray
  public
    function Add(AValue: TJOSEValidator): Integer;
  end;

  TJOSEClaimsValidators = class
    class function DateClaimsValidator(ADateParams: TJOSEDateClaimsParams): TJOSEValidator;

    class function audValidator(AAudience: TJOSEStringArray; ARequired: Boolean = True): TJOSEValidator;
    class function issValidator(const AIssuer: string; ARequired: Boolean = True): TJOSEValidator; overload;
    class function issValidator(AIssuers: TJOSEStringArray; ARequired: Boolean = True): TJOSEValidator; overload;
    class function subValidator(const ASubject: string; ARequired: Boolean): TJOSEValidator; overload;
    class function subValidator(ARequired: Boolean): TJOSEValidator; overload;
    class function jtiValidator(const AJwtId: string; ARequired: Boolean): TJOSEValidator; overload;
    class function jtiValidator(ARequired: Boolean): TJOSEValidator; overload;

    /// <summary>
    ///   Checks the header's "typ" against AType (RFC 8725 par. 3.11, explicit typing), so a JWT issued for one
    ///   purpose cannot be accepted as one of another kind from the same issuer.
    /// </summary>
    /// <remarks>
    ///   Compared as RFC 7515 par. 4.1.9 defines media types: case-insensitively, and with the "application/" prefix
    ///   optional when no other "/" follows it, so "at+jwt" matches "application/at+JWT". An absent "typ" fails only
    ///   when ARequired is True. For a nested JWT the header checked is the inner JWS's, for a plain JWE the JWE's.
    /// </remarks>
    class function typValidator(const AType: string; ARequired: Boolean): TJOSEValidator;
  end;



implementation

uses
  System.DateUtils,
  System.Types,
  System.StrUtils,
  System.JSON,
  JOSE.Types.JSON,
  JOSE.Core.JWE.Header;

resourcestring
  SJOSEOneOf = 'one of ';
  SJOSEClockSkewSuffix = '(even when providing [%d] seconds of leeway to account for clock skew)';
  SJOSENoAudienceClaim = 'No Audience [aud] claim present';
  SJOSEAudienceNotProvided = 'Audience [aud] claim present in the JWT but no expected audience value(s) were provided to the JWT Consumer.';
  SJOSEAudienceMismatch = 'Audience [aud] claim doesn''t contain an acceptable identifier. Expected %s as aud value.';
  SJOSENoExpirationClaim = 'No Expiration Time [exp] claim present';
  SJOSENoIssuedAtClaim = 'No IssuedAt [iat] claim present';
  SJOSENoNotBeforeClaim = 'No NotBefore [nbf] claim present';
  SJOSEExpiredToken = 'The JWT is no longer valid - the evaluation time [%s] is on or after the Expiration Time [exp=%s] claim value%s.';
  SJOSEExpBeforeIat = 'The Expiration Time (exp=%s) claim value cannot be before the IssuedAt (iat=%s) claim value';
  SJOSEExpBeforeNbf = 'The Expiration Time (exp=%s) claim value cannot be before the NotBefore (nbf=%s) claim value';
  SJOSEExpTooFarInFuture = 'The Expiration Time [exp=%s] claim value cannot be more than [%d] minutes in the future relative to the evaluation time [%s]%s.';
  SJOSENotYetValid = 'The JWT is not yet valid as the evaluation time [%s] is before the NotBefore [nbf=%s] claim time%s.';
  SJOSEMalformedDateClaim = 'The [%s] claim is not a valid NumericDate';
  SJOSENoIssuerClaim = 'No Issuer [iss] claim present but was expecting %s';
  SJOSEIssuerMismatch = 'Issuer [iss] claim value [%s] doesn''t match expected value of [%s]';
  SJOSENoJTIClaim = 'No JWT ID [jti] claim present.';
  SJOSEJTIMismatch = 'JWT Id [jti] claim value [%s] doesn''t match expected value of [%s]';
  SJOSENoSubjectClaim = 'No Subject [sub] claim present';
  SJOSESubjectMismatch = 'Subject [sub] claim value [%s] doesn''t match expected value of [%s]';
  SJOSEClaimNotString = 'The [%s] claim is not a string';
  SJOSEAudienceNotStrings = 'The [aud] claim is not a string or an array of strings';
  SJOSENoTypeHeader = 'No Type [typ] header present but was expecting [%s]';
  SJOSETypeNotString = 'The Type [typ] header is not a string';
  SJOSETypeMismatch = 'Type [typ] header value [%s] doesn''t match expected value of [%s]';

/// <summary>
///   A JSON string, and only that: TJSONNumber descends from TJSONString in the RTL, so "is TJSONString" alone would
///   let 123 through as the text "123"
/// </summary>
function IsJSONString(AValue: TJSONValue): Boolean;
begin
  Result := (AValue is TJSONString) and not (AValue is TJSONNumber);
end;

/// <summary>
///   RFC 7519 par. 4.1.1-4.1.3 and 4.1.7: iss, sub and jti are strings, aud a string or an array of strings. A value of
///   another type used to be read as its text, so "aud":[123] matched an expected audience "123"
/// </summary>
function CheckStringClaim(AClaims: TJWTClaims; const AName: string): string;
var
  LValue, LItem: TJSONValue;
begin
  Result := '';
  LValue := AClaims.JSON.GetValue(AName);

  if AName = TReservedClaimNames.AUDIENCE then
  begin
    if LValue is TJSONArray then
    begin
      for LItem in TJSONArray(LValue) do
        if not IsJSONString(LItem) then
          Exit(SJOSEAudienceNotStrings);
    end
    else if not IsJSONString(LValue) then
      Exit(SJOSEAudienceNotStrings);
  end
  else if not IsJSONString(LValue) then
    Result := Format(SJOSEClaimNotString, [AName]);
end;

/// <summary>
///   A media type as RFC 7515 par. 4.1.9 compares it: lower case, without an "application/" prefix that has no other
///   "/" after it
/// </summary>
function NormalizeMediaType(const AType: string): string;
const
  PREFIX = 'application/';
begin
  Result := AType.ToLower;
  if Result.StartsWith(PREFIX) and (Pos('/', Result.Substring(Length(PREFIX))) = 0) then
    Result := Result.Substring(Length(PREFIX));
end;

{ TJOSEDateClaimsParams }

function TJOSEDateClaimsParams.GetEvaluationTime: TJOSENumericDate;
begin
  // Must NOT cache Now into StaticEvaluationTime: the record is captured by the
  // validator closure, so the first evaluation would freeze the clock for every
  // later validation done by the same (long-lived) consumer, and expired tokens
  // would keep being accepted
  if HasStaticEvaluationInstant then
    Result := StaticEvaluationInstant
  else if StaticEvaluationTime <> 0 then
    Result := TJOSENumericDate.Create(StaticEvaluationTime)
  else
    Result := TJOSENumericDate.Now;
end;

procedure TJOSEDateClaimsParams.SetStaticEvaluationInstant(const AValue: TJOSENumericDate);
begin
  // The last setter called wins
  StaticEvaluationInstant := AValue;
  HasStaticEvaluationInstant := True;
  StaticEvaluationTime := 0;
end;

procedure TJOSEDateClaimsParams.SetStaticEvaluationTime(AValue: TDateTime);
begin
  StaticEvaluationTime := AValue;
  HasStaticEvaluationInstant := False;
end;

class function TJOSEDateClaimsParams.New: TJOSEDateClaimsParams;
begin
  Result.RequireExp := False;
  Result.RequireIat := False;
  Result.RequireNbf := False;
  Result.StaticEvaluationTime := 0;
  Result.StaticEvaluationInstant := TJOSENumericDate.FromSeconds(0);
  Result.HasStaticEvaluationInstant := False;
  Result.AllowedClockSkewSeconds := 0;
  Result.MaxFutureValidityInMinutes := 0;
end;

function TJOSEDateClaimsParams.SkewMessage: string;
begin
  if AllowedClockSkewSeconds > 0 then
    Result := ' ' + Format(
      SJOSEClockSkewSuffix,
      [AllowedClockSkewSeconds]
    )
  else
    Result := '';
end;

{ TJOSEClaimsValidators }

class function TJOSEClaimsValidators.audValidator(AAudience: TJOSEStringArray; ARequired: Boolean = True): TJOSEValidator;
begin
  Result :=
    function (AJOSEContext: TJOSEContext): string
    var
      LOk: Boolean;
      LSingleAudience: string;
      LClaims: TJWTClaims;
      LExpected: string;
    begin
      Result := '';
      LClaims := AJOSEContext.GetClaims;

      if not LClaims.HasAudience then
        if ARequired then
          Exit(SJOSENoAudienceClaim)
        else
          Exit('');

      Result := CheckStringClaim(LClaims, TReservedClaimNames.AUDIENCE);
      if Result <> '' then
        Exit;

      // No expected audience was configured, so there is nothing to match the
      // claim against. Only complain when the caller did ask for the audience
      // to be validated: the default consumer must not reject every token that
      // happens to carry an aud claim
      if AAudience.IsEmpty then
        if ARequired then
          Exit(SJOSEAudienceNotProvided)
        else
          Exit('');

      LOk := False;
      for LSingleAudience in LClaims.AudienceArray do
        if AAudience.Contains(LSingleAudience) then
        begin
          LOk := True;
          Break;
        end;

      if not LOk then
      begin
        LExpected := '[' + AAudience.ToStringPluralForm(SJOSEOneOf) + ']';
        Result := Format(SJOSEAudienceMismatch, [LExpected]);
      end;
    end
end;

class function TJOSEClaimsValidators.DateClaimsValidator(ADateParams: TJOSEDateClaimsParams): TJOSEValidator;
begin
  Result :=
    function (AJOSEContext: TJOSEContext): string
    var
      LClaims: TJWTClaims;
      // Every one of these must stay local to this function: the enclosing
      // method's locals live in the closure frame and would be shared by all
      // the validations performed through this validator, including concurrent ones
      LEvaluationTime: TJOSENumericDate;
      LExpiration, LIssuedAt, LNotBefore: TJOSENumericDate;
      LSeconds: Int64;
      LDeltaInSeconds: Int64;
    begin
      Result := '';
      LClaims := AJOSEContext.GetClaims;

      // One snapshot per validation, so all the claims below are compared
      // against the same instant
      LEvaluationTime := ADateParams.EvaluationTime;

      if ADateParams.RequireExp and not LClaims.HasExpiration then
        Exit(SJOSENoExpirationClaim);

      if ADateParams.RequireIat and not LClaims.HasIssuedAt then
        Exit(SJOSENoIssuedAtClaim);

      if ADateParams.RequireNbf and not LClaims.HasNotBefore then
        Exit(SJOSENoNotBeforeClaim);

      // The epoch seconds in the token, not the local TDateTime properties:
      // the round trip through local time is one hour off in the hour
      // repeated when daylight saving time ends.
      // A claim that is present but unreadable is rejected, never read as 0:
      // 0 is a valid instant (1970), so an unreadable nbf would let the token
      // through at any time
      LIssuedAt := TJOSENumericDate.FromSeconds(0);
      LNotBefore := TJOSENumericDate.FromSeconds(0);
      LExpiration := TJOSENumericDate.FromSeconds(0);

      if LClaims.HasIssuedAt then
      begin
        if not TJSONUtils.TryGetJSONValueAsEpochSeconds(TReservedClaimNames.ISSUED_AT, LClaims.JSON, LSeconds) then
          Exit(Format(SJOSEMalformedDateClaim, [TReservedClaimNames.ISSUED_AT]));
        LIssuedAt := TJOSENumericDate.FromSeconds(LSeconds);
      end;

      if LClaims.HasNotBefore then
      begin
        if not TJSONUtils.TryGetJSONValueAsEpochSeconds(TReservedClaimNames.NOT_BEFORE, LClaims.JSON, LSeconds) then
          Exit(Format(SJOSEMalformedDateClaim, [TReservedClaimNames.NOT_BEFORE]));
        LNotBefore := TJOSENumericDate.FromSeconds(LSeconds);
      end;

      if LClaims.HasExpiration then
      begin
        if not TJSONUtils.TryGetJSONValueAsEpochSeconds(TReservedClaimNames.EXPIRATION, LClaims.JSON, LSeconds) then
          Exit(Format(SJOSEMalformedDateClaim, [TReservedClaimNames.EXPIRATION]));
        LExpiration := TJOSENumericDate.FromSeconds(LSeconds);
      end;

      if LClaims.HasExpiration then
      begin

        // RFC 7519 par. 4.1.4: the current time must be *before* exp, so an
        // evaluation time equal to exp is already too late
        if LEvaluationTime.IsOnOrAfter(LExpiration, ADateParams.AllowedClockSkewSeconds) then
          Exit(Format(
            SJOSEExpiredToken,
            [LEvaluationTime.AsISO8601, LExpiration.AsISO8601, ADateParams.SkewMessage])
          );

        if LClaims.HasIssuedAt and LExpiration.IsBefore(LIssuedAt, ADateParams.AllowedClockSkewSeconds) then
          Exit(Format(SJOSEExpBeforeIat,
            [LExpiration.AsISO8601, LIssuedAt.AsISO8601])
          );

        if LClaims.HasNotBefore and LExpiration.IsBefore(LNotBefore, ADateParams.AllowedClockSkewSeconds) then
          Exit(Format(SJOSEExpBeforeNbf,
            [LExpiration.AsISO8601, LNotBefore.AsISO8601])
          );

        if ADateParams.MaxFutureValidityInMinutes > 0 then
        begin
          LDeltaInSeconds :=
            LExpiration.AsSeconds -
            ADateParams.AllowedClockSkewSeconds -
            LEvaluationTime.AsSeconds;

          if LDeltaInSeconds > (Int64(ADateParams.MaxFutureValidityInMinutes) * 60) then
            Exit(Format(SJOSEExpTooFarInFuture,
              [LExpiration.AsISO8601, ADateParams.MaxFutureValidityInMinutes, LEvaluationTime.AsISO8601, ADateParams.SkewMessage])
            );
        end;
      end;

      if LClaims.HasNotBefore then
        if LEvaluationTime.IsBefore(LNotBefore, ADateParams.AllowedClockSkewSeconds) then
          Exit(Format(SJOSENotYetValid,
            [LEvaluationTime.AsISO8601, LNotBefore.AsISO8601, ADateParams.SkewMessage])
          );
    end;
end;

class function TJOSEClaimsValidators.issValidator(const AIssuer: string; ARequired: Boolean): TJOSEValidator;
var
  LIssuers: TJOSEStringArray;
begin
  LIssuers := TJOSEStringArray.Create;
  if not AIssuer.IsEmpty then
  begin
    LIssuers.Push(AIssuer);
  end;
  Result := issValidator(LIssuers, ARequired);
end;

class function TJOSEClaimsValidators.issValidator(AIssuers: TJOSEStringArray; ARequired: Boolean): TJOSEValidator;
begin
  Result :=
    function (AJOSEContext: TJOSEContext): string
    var
      LClaims: TJWTClaims;
      LIssuer: string;
    begin
      Result := '';
      LClaims := AJOSEContext.GetClaims;

      // An absent claim is a "required" question, never a mismatch: without
      // this, an optional issuer would still be rejected as [] <> [expected]
      if not LClaims.HasIssuer then
        if ARequired then
          Exit(Format(SJOSENoIssuerClaim,
            [AIssuers.ToStringPluralForm(SJOSEOneOf)]))
        else
          Exit('');

      Result := CheckStringClaim(LClaims, TReservedClaimNames.ISSUER);
      if Result <> '' then
        Exit;

      LIssuer := LClaims.Issuer;
      if (AIssuers.Size > 0) and not AIssuers.Contains(LIssuer) then
        Exit(Format(SJOSEIssuerMismatch,
          [LIssuer, AIssuers.ToStringPluralForm(SJOSEOneOf)]));
    end
  ;
end;

class function TJOSEClaimsValidators.jtiValidator(const AJwtId: string; ARequired: Boolean): TJOSEValidator;
begin
  Result :=
    function (AJOSEContext: TJOSEContext): string
    var
      LClaims: TJWTClaims;
      LJWTId: string;
    begin
      Result := '';
      LClaims := AJOSEContext.GetClaims;

      if not LClaims.HasJWTId then
        if ARequired then
          Exit(SJOSENoJTIClaim)
        else
          Exit('');

      Result := CheckStringClaim(LClaims, TReservedClaimNames.JWT_ID);
      if Result <> '' then
        Exit;

      LJWTId := LClaims.JWTId;
      if not AJwtId.IsEmpty and not AJwtId.Equals(LJwtId) then
        Exit(Format(
          SJOSEJTIMismatch,
          [LJwtId, AJwtId]));
    end
  ;
end;

class function TJOSEClaimsValidators.jtiValidator(ARequired: Boolean): TJOSEValidator;
begin
  Result :=  TJOSEClaimsValidators.jtiValidator('', ARequired);
end;

class function TJOSEClaimsValidators.subValidator(const ASubject: string; ARequired: Boolean): TJOSEValidator;
begin
  Result :=
    function (AJOSEContext: TJOSEContext): string
    var
      LClaims: TJWTClaims;
      LSubject: string;
    begin
      Result := '';
      LClaims := AJOSEContext.GetClaims;

      if not LClaims.HasSubject then
        if ARequired then
          Exit(SJOSENoSubjectClaim)
        else
          Exit('');

      Result := CheckStringClaim(LClaims, TReservedClaimNames.SUBJECT);
      if Result <> '' then
        Exit;

      LSubject := LClaims.Subject;
      if not ASubject.IsEmpty and not ASubject.Equals(LSubject) then
        Exit(Format(
          SJOSESubjectMismatch,
          [LSubject, ASubject]));
    end
  ;
end;

class function TJOSEClaimsValidators.subValidator(ARequired: Boolean): TJOSEValidator;
begin
  Result := TJOSEClaimsValidators.subValidator('', ARequired);
end;

class function TJOSEClaimsValidators.typValidator(const AType: string; ARequired: Boolean): TJOSEValidator;
begin
  Result :=
    function (AJOSEContext: TJOSEContext): string
    var
      LHeader: TJWTHeader;
      LJWEHeader: TJWEHeader;
      LValue: TJSONValue;
      LType: string;
    begin
      Result := '';

      // A nested JWT has had its inner JWS header copied into GetHeader by the consumer; a plain JWE has only its own
      LHeader := AJOSEContext.GetHeader;
      LJWEHeader := AJOSEContext.GetJWEHeader;
      if Assigned(LJWEHeader) and not LJWEHeader.IsNestedJWT then
        LHeader := LJWEHeader;

      LValue := LHeader.JSON.GetValue(THeaderNames.HEADER_TYPE);
      if not Assigned(LValue) then
        if ARequired then
          Exit(Format(SJOSENoTypeHeader, [AType]))
        else
          Exit('');

      if not IsJSONString(LValue) then
        Exit(SJOSETypeNotString);

      LType := LValue.Value;
      if NormalizeMediaType(LType) <> NormalizeMediaType(AType) then
        Result := Format(SJOSETypeMismatch, [LType, AType]);
    end;
end;

{ TJOSEValidatorArrayHelper }

function TJOSEValidatorArrayHelper.Add(AValue: TJOSEValidator): Integer;
begin
  Result := Length(Self);

  SetLength(Self, Result + 1);
  Self[Result] := AValue;
end;

end.
