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
///   Runnable companion to Docs\jws-guide.md: every snippet of the guide, in the
///   order it appears there - signing with HMAC, RSA, RSA-PSS and ECDSA keys,
///   verifying with TJOSE, TJWS and a certificate, key selection from a key set,
///   the consumer's algorithm allowlist, and the failures the guide shows.
/// </summary>
/// <remarks>
///   Uses the test keys in Tests\Keys (pass a different directory as the first
///   command line parameter). The default provider stack needs the OpenSSL 1.0.2
///   DLLs next to the executable - see Tests\Exe.
/// </remarks>
program JWSGuide;

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  System.IOUtils,
  System.JSON,
  JOSE.Types.Bytes,
  JOSE.Core.Base,
  JOSE.Core.JWA,
  JOSE.Core.JWK,
  JOSE.Core.JWT,
  JOSE.Core.JWS,
  JOSE.Core.Builder,
  JOSE.Consumer,
  JOSE.Encoding.Base64;

const
  HMAC_SECRET = 'my_very_long_and_safe_secret_key';

// ---------------------------------------------------------------- snippet 1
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

// ---------------------------------------------------------------- snippet 2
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

// ---------------------------------------------------------------- snippet 3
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

// ---------------------------------------------------------------- snippet 4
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

// ---------------------------------------------------------------- snippet 5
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

// ---------------------------------------------------------------- snippet 6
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

// ---------------------------------------------------------------- snippet 7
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

// ---------------------------------------------------------------- snippet 8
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

// ---------------------------------------------------------------- snippet 9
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

// --------------------------------------------------------------- snippet 10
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

// --------------------------------------------------------------- snippet 11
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

// --------------------------------------------------------------- snippet 12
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

// ------------------------------------------------------- end-to-end run
function RS256Consumer: IJOSEConsumer;
begin
  Result := TJOSEConsumerBuilder.NewConsumer
    .SetVerificationKey(TFile.ReadAllBytes('rsa-public.pem'))
    .SetExpectedAlgorithms([TJOSEAlgorithmId.RS256])
    .SetRequireSubject
    .Build;
end;

procedure RunAll;
var
  LCompact, LForged: TJOSEBytes;
begin
  Writeln('--- HS256');
  LCompact := Snippet_SignHMAC;
  Writeln('parts: ', Length(LCompact.AsString.Split(['.'])));
  Snippet_TJWSParts;
  Snippet_TamperedToken(LCompact);

  Writeln('--- RS256 and the certificate');
  LCompact := Snippet_SignRSA(TJOSEAlgorithmId.RS256);
  Snippet_VerifyRSA(LCompact);
  Snippet_VerifyWithCertificate(LCompact);

  Writeln('--- PS256');
  Snippet_PSSIsRandomised;

  Writeln('--- ES256');
  Snippet_ECDSA;

  Writeln('--- key validation');
  Snippet_KeyValidation;

  Writeln('--- algorithm substitution');
  LForged := Snippet_ForgeHS256;
  Snippet_VerifyRSA(LForged);
  Snippet_AlgorithmAllowlist(LForged);

  Writeln('--- key selection');
  LCompact := Snippet_SignWithKid;
  Snippet_ReadHeaderFirst(LCompact);
  Snippet_VerifyWithKeySet(LCompact);

  Writeln('--- strict base64url');
  Snippet_StrictBase64(Snippet_SignHMAC);

  Writeln('--- error handling');
  Snippet_ErrorHandling(RS256Consumer, Snippet_SignRSA(TJOSEAlgorithmId.RS256));
  Snippet_ErrorHandling(RS256Consumer, Snippet_SignRSA(TJOSEAlgorithmId.PS256));
  Snippet_ErrorHandling(RS256Consumer, LForged);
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
