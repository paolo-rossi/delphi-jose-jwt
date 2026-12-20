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
///   JSON Web Signature (JWS) RFC implementation (partial)
/// </summary>
/// <seealso href="https://tools.ietf.org/html/rfc7515">
///   JWS RFC Document
/// </seealso>
unit JOSE.Core.JWS;

{$I ..\JOSE.inc}

interface

uses
  System.SysUtils,
  JOSE.Types.Bytes,
  JOSE.Core.Base,
  JOSE.Core.Parts,
  JOSE.Core.JWA,
  JOSE.Core.JWK,
  JOSE.Core.JWT,
  JOSE.Core.JWA.Signing;

type
  /// <summary>
  ///   The TJWS class is used to produce and consume JSON Web Signature (JWS) as defined
  ///   in RFC 7515. <br />
  /// </summary>
  TJWS = class(TJOSEParts)
  private
    const COMPACT_PARTS = 3;
  private
    FKey: TJOSEBytes;
  private
    function GetSigningInput: TJOSEBytes;
    function GetHeader: TJOSEBytes;
    function GetPayload: TJOSEBytes;
    function GetSignature: TJOSEBytes;
    procedure SetHeader(const Value: TJOSEBytes);
    procedure SetPayload(const Value: TJOSEBytes);
    procedure SetSignature(const Value: TJOSEBytes);
  protected
    function GetAlgorithm(AAlgId: TJOSEAlgorithmId): IJOSESigningAlgorithm;
    function GetCompactToken: TJOSEBytes; override;
    procedure SetCompactToken(const Value: TJOSEBytes); override;
  public
    class function CheckCompactToken(const AValue: TJOSEBytes): Boolean; static;
  public
    constructor Create(AToken: TJWT); override;

    procedure SetKey(const AKey: TBytes); overload;
    procedure SetKey(const AKey: TJOSEBytes); overload;
    procedure SetKey(const AKey: TJWK); overload;
{$IFDEF RSA_SIGNING}
    /// <summary>
    ///   Uses the public key carried by a PEM X.509 certificate as the
    ///   verification key
    /// </summary>
    /// <remarks>
    ///   The certificate is a key container and nothing more: its chain,
    ///   validity dates, revocation status, key usage and subject are NOT
    ///   checked, here or anywhere else in the library. A token verifies
    ///   whenever the signature matches that public key, expired or untrusted
    ///   certificate alike. Validate the certificate yourself (or pin it)
    ///   before handing it over, if that matters to your threat model.
    /// </remarks>
    procedure SetKeyFromCert(const ACert: TJOSEBytes); overload;
{$ENDIF}

    function Sign: TJOSEBytes; overload;
    function Sign(AKey: TJWK; AAlgId: TJOSEAlgorithmId): TJOSEBytes; overload;

    function VerifySignature: Boolean; overload;
    function VerifySignature(AKey: TJWK; const ACompactToken: TJOSEBytes): Boolean; overload;

    property Key: TJOSEBytes read FKey;
    property Header: TJOSEBytes read GetHeader write SetHeader;
    property Payload: TJOSEBytes read GetPayload write SetPayload;
    property Signature: TJOSEBytes read GetSignature write SetSignature;
    property SigningInput: TJOSEBytes read GetSigningInput;
  end;

implementation

uses
  System.Types,
  System.StrUtils,
  JOSE.Types.JSON,
  JOSE.Providers,
  JOSE.Encoding.Base64,
  JOSE.Hashing.HMAC,
  JOSE.Core.JWA.Factory;

resourcestring
  SJOSEAlgorithmHeaderNotSet = 'Signature algorithm header (%s) not set.';
  SJOSESigningAlgorithmNotSupported = 'Signing algorithm (%s) is not supported.';
  SJOSECompactSerializationEmpty = 'The JWS Compact Serialization is empty';
  SJOSECompactSerializationPartCount = 'A JWS Compact Serialization must have %d parts';
  SJOSEKeyRequired = 'A key is required to sign or verify the token';
  SJOSEJWSCriticalNotSupported = 'The JWS header has a "crit" member: critical extensions are not supported';

class function TJWS.CheckCompactToken(const AValue: TJOSEBytes): Boolean;
var
  LCompact: TJOSECompactSerialization;
  LIndex: Integer;
  LPart: TJOSEBytes;
begin
  Result := True;

  if AValue.IsEmpty then
    Exit(False);

  LCompact := TJOSECompactSerialization.Split(AValue);
  if LCompact.Kind <> TJOSECompactKind.JWS then
    Exit(False);

  for LIndex := 0 to LCompact.Count - 1 do
  begin
    if LCompact[LIndex].IsEmpty then
      Exit(False);
  end;

  if not LCompact.PartsAreBase64URL then
    Exit(False);

  LPart := TBase64.TryURLDecode(LCompact[0]);
  if LPart.IsEmpty then
    Exit(False);

  // Before the JSON check: the string conversion it needs raises
  // EEncodingError on invalid UTF-8, and this function must only answer
  if not TJOSEBytes.IsValidString(LPart) then
    Exit(False);

  if not TJSONUtils.IsValidJSONObject(LPart) then
    Exit(False);

  LPart := TBase64.TryURLDecode(LCompact[1]);
  if LPart.IsEmpty then
    Exit(False);

  // Before the JSON check: the string conversion it needs raises
  // EEncodingError on invalid UTF-8, and this function must only answer
  if not TJOSEBytes.IsValidString(LPart) then
    Exit(False);

  if not TJSONUtils.IsValidJSONObject(LPart) then
    Exit(False);
end;

constructor TJWS.Create(AToken: TJWT);
var
  LIndex: Integer;
begin
  inherited Create(AToken);

  for LIndex := 0 to COMPACT_PARTS - 1 do
    FParts.Add(TJOSEBytes.Empty);
end;

function TJWS.GetAlgorithm(AAlgId: TJOSEAlgorithmId): IJOSESigningAlgorithm;
var
  LAlgId: string;
begin
  LAlgId := FToken.Header.Algorithm;

  if LAlgId.IsEmpty then
    raise EJOSEException.CreateFmt(SJOSEAlgorithmHeaderNotSet,
      [THeaderNames.ALGORITHM]);

  Result := TJOSEAlgorithmRegistryFactory.Instance
    .SigningAlgorithmRegistry
    .GetAlgorithm(LAlgId);

  if Result = nil then
    raise EJOSEException.CreateFmt(SJOSESigningAlgorithmNotSupported,
      [LAlgId]);
end;

function TJWS.GetCompactToken: TJOSEBytes;
begin
  Result := Header + PART_SEPARATOR + Payload + PART_SEPARATOR + Signature;
end;

function TJWS.GetHeader: TJOSEBytes;
begin
  Result := FParts[0]
end;

function TJWS.GetPayload: TJOSEBytes;
begin
  Result := FParts[1];
end;

function TJWS.GetSignature: TJOSEBytes;
begin
  Result := FParts[2];
end;

function TJWS.GetSigningInput: TJOSEBytes;
begin
  Result := Header + PART_SEPARATOR + Payload;
end;

procedure TJWS.SetCompactToken(const Value: TJOSEBytes);
var
  LRes: TStringDynArray;
  LIndex: Integer;
begin
  if Value.IsEmpty then
    raise EJOSEException.Create(SJOSECompactSerializationEmpty);

  LRes := SplitString(Value, PART_SEPARATOR);
  if Length(LRes) = COMPACT_PARTS then
  begin
    // Every segment is checked here, at the boundary, so that a malformed token
    // is one clean error rather than three different failures further in - and
    // so that the signature segment is known good before an algorithm decodes
    // it (a lenient decoder would let several texts stand for one signature)
    for LIndex := 0 to COMPACT_PARTS - 1 do
      if not TBase64.IsValidURLEncoded(LRes[LIndex]) then
        raise EJOSEException.CreateFmt(SJOSECompactPartNotBase64URL, [LIndex + 1]);

    FParts[0] := LRes[0];
    FParts[1] := LRes[1];
    FParts[2] := LRes[2];

    FToken.Header.URLEncoded := LRes[0];
    FToken.Claims.URLEncoded := LRes[1];
  end
  else
    raise EJOSEException.CreateFmt(SJOSECompactSerializationPartCount, [COMPACT_PARTS]);
end;

procedure TJWS.SetHeader(const Value: TJOSEBytes);
begin
  FParts[0] := Value;
end;

procedure TJWS.SetKey(const AKey: TBytes);
begin
  FKey := AKey;
end;

procedure TJWS.SetKey(const AKey: TJOSEBytes);
begin
  FKey := AKey;
end;

procedure TJWS.SetKey(const AKey: TJWK);
begin
  // A nil key used to raise an access violation here (reading AKey.Key). The
  // rest of the API reports a missing key as an EJOSEException, and so must
  // the lowest common point of every signing and verifying path
  if not Assigned(AKey) then
    raise EJOSEException.Create(SJOSEKeyRequired);

  FKey := AKey.Key;
end;

{$IFDEF RSA_SIGNING}
procedure TJWS.SetKeyFromCert(const ACert: TJOSEBytes);
begin
  FKey.AsBytes := TJOSEProviders.Certificate.PublicKeyFromCertificate(ACert.AsBytes);
end;
{$ENDIF}

procedure TJWS.SetPayload(const Value: TJOSEBytes);
begin
  FParts[1] := Value;
end;

procedure TJWS.SetSignature(const Value: TJOSEBytes);
begin
  FParts[2] := Value;
end;

function TJWS.Sign(AKey: TJWK; AAlgId: TJOSEAlgorithmId): TJOSEBytes;
begin
  SetKey(AKey);
  SetHeaderAlgorithm(AAlgId);

  Result := Sign();
end;

function TJWS.Sign: TJOSEBytes;
var
  LAlgId: TJOSEAlgorithmId;
  LAlg: IJOSESigningAlgorithm;
begin
  LAlgId.AsString := FToken.Header.Algorithm;
  LAlg := GetAlgorithm(LAlgId);

  if not FSkipKeyValidation then
    LAlg.ValidateSigningKey(FKey);

  Header := TBase64.URLEncode(ToJSON(FToken.Header.JSON));
  Payload := TBase64.URLEncode(ToJSON(FToken.Claims.JSON));
  Signature := LAlg.Sign(FKey, SigningInput);

  Result := Signature;
end;

function TJWS.VerifySignature(AKey: TJWK; const ACompactToken: TJOSEBytes): Boolean;
begin
  SetKey(AKey);
  SetCompactToken(ACompactToken);

  Result := VerifySignature;
end;

function TJWS.VerifySignature: Boolean;
var
  LAlgId: TJOSEAlgorithmId;
  LAlg: IJOSESigningAlgorithm;
begin
  // RFC 7515 par. 4.1.11: a recipient must refuse a token whose "crit" names an extension it does
  // not understand, and this library understands none. Ignoring it would accept, for instance, an
  // unencoded payload ("b64": false, RFC 7797) as if it were the usual base64url one
  if Assigned(FToken.Header.JSON.GetValue(THeaderNames.CRITICAL)) then
    raise EJOSEException.Create(SJOSEJWSCriticalNotSupported);

  LAlgId.AsString := FToken.Header.Algorithm;
  LAlg := GetAlgorithm(LAlgId);

  if not FSkipKeyValidation then
    LAlg.ValidateVerificationKey(FKey);

  Result := LAlg.VerifySignature(FKey, SigningInput, Signature);
  FToken.Verified := Result;
end;

end.
