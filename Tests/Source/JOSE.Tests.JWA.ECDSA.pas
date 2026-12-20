{******************************************************************************}
{                                                                              }
{  Delphi JOSE-JWT Library                                                     }
{  Copyright (c) 2015 Paolo Rossi                                              }
{  https://github.com/paolo-rossi/delphi-jose-jwt                              }
{                                                                              }
{  Licensed under the MIT license                                              }
{                                                                              }
{******************************************************************************}
unit JOSE.Tests.JWA.ECDSA;

interface

uses
  System.Rtti, System.SysUtils, DUnitX.TestFramework,

  JOSE.Types.Bytes,
  JOSE.Core.Base,
  JOSE.Core.JWT,
  JOSE.Core.JWS,
  JOSE.Core.JWK,
  JOSE.Core.JWA,
  JOSE.Signing.Base,
  JOSE.Signing.ECDSA,
  JOSE.Crypto.Algorithms,
  JOSE.Encoding.Base64,

  JOSE.Tests.Classes;

type
  [TestFixture]
  TTestJWA = class(TTestBase)
  private const
    TOKEN_ES256 =
      'eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.' +
      'eyJpYXQiOjE1MTYyMzkwMjIsImV4cCI6MTUxNjI0OTAyMiwiaXNzIjoiRGVscGhpIEpPU0UgYW5kIEpXVCBMaWJyYXJ5In0.' +
      '4QDMKAvHwb6pA5fN0oQjlzuKmPIlNpmIQ8vPH7zy4fjZdtcPVJMtfiVhztwQldQL9A5yzBKI8q2puVygm-2Adw';
    TOKEN_ES384 =
      'eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzM4NCJ9.' +
      'eyJpYXQiOjE1MTYyMzkwMjIsImV4cCI6MTUxNjI0OTAyMiwiaXNzIjoiRGVscGhpIEpPU0UgYW5kIEpXVCBMaWJyYXJ5In0.' +
      'aZ1qDq43VbGj_xI1uO7r8oX7PmPSGfKPdY0sP2KgPuDNlvr7O2JDZ_Nt8guzcl5wHszvCGswE5B85Q2f6TADpyu6eXMjEJHJ9h6PjJkQDMPndOg8H90muDCI69cWVZAQ';
    TOKEN_ES512 =
      'eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzUxMiJ9.' +
      'eyJpYXQiOjE1MTYyMzkwMjIsImV4cCI6MTUxNjI0OTAyMiwiaXNzIjoiRGVscGhpIEpPU0UgYW5kIEpXVCBMaWJyYXJ5In0.' +
      'ABozcDdHtfGvpwgtjaZ_tcGPls5BBJDUs9lTFiF1adiZJuBKdRRgeO6mINopLvHY5bc5EjQPqb9NTIPss7eJdbZ2AJnrcomRl6_9g26CMWVAoqFxeAlYV6XIP_gP7tdYNx2DdtogdbGOmbj_2yYOAjdDeCblojkUilFs5vYnN59KvMoZ';

    TOKEN_ES256K =
      'eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NksifQ.' +
      'eyJpYXQiOjE1MTYyMzkwMjIsImV4cCI6MTUxNjI0OTAyMiwiaXNzIjoiRGVscGhpIEpPU0UgYW5kIEpXVCBMaWJyYXJ5In0.' +
      'Vw5OtIPlWbA8szsuYH8LpUnTRvo1kJiqmGOGV9-kZbDGcaBpkz2uajpp_5XdLtUN8PKVm0Wl1EAMyOKoKTAfGQ';
  private
    FKeys: TKeyPair;
    procedure LoadKeys(AAlg: TJOSEAlgorithmId);
    function KeyFile(AKeyAlg: TJOSEAlgorithmId; APrivate: Boolean): TBytes;
  public
    [Setup]
    procedure Setup;
    [TearDown]
    procedure TearDown;

    [Test]
    [TestCase('TestECDSAVerify256', 'ES256,' + TOKEN_ES256)]
    [TestCase('TestECDSAVerify384', 'ES384,' + TOKEN_ES384)]
    [TestCase('TestECDSAVerify512', 'ES512,' + TOKEN_ES512)]
    [TestCase('TestECDSAVerify256K', 'ES256K,' + TOKEN_ES256K)]
    procedure TestECDSAVerify(AAlg: TJOSEAlgorithmId; const AToken: string);

    // SkipKeyValidation is the caller's policy: the ES* implementation must not
    // validate the key on its own account, as HMAC and RSA already don't
    [Test]
    procedure TestECDSAVerifyHonoursSkipKeyValidation;
    [Test]
    procedure TestECDSAVerifyValidatesTheKeyWhenNotSkipped;

    // The private key check used to free an EC_KEY as an EVP_PKEY. On Win64
    // that crashed depending on where OpenSSL's heap landed: this caught it
    // in most runs (9 of 13 when checked), not all, and never on Win32,
    // where the same bug only leaked
    [Test]
    procedure TestPrivateKeyCheckCanBeRepeated;

    // RFC 7518 par. 3.4: R||S, each half the curve's field size
    [Test]
    [TestCase('ES256 truncated', 'ES256,1')]
    [TestCase('ES256 padded',    'ES256,-1')]
    [TestCase('ES384 truncated', 'ES384,1')]
    [TestCase('ES512 truncated', 'ES512,1')]
    procedure TestSignatureOfTheWrongWidthIsRejected(AAlg: TJOSEAlgorithmId; ABytesRemoved: Integer);
    [Test]
    [TestCase('ES256', 'ES256,64')]
    [TestCase('ES256K','ES256K,64')]
    [TestCase('ES384', 'ES384,96')]
    [TestCase('ES512', 'ES512,132')]
    procedure TestSignatureWidthIsTheCurveFieldSize(AAlg: TJOSEAlgorithmId; AExpectedBytes: Integer);

    // ES256 -> HS256 substitution with an EC public key file that has text before the PEM
    // armour (the RSA unit covers each prefix shape)
    [Test]
    procedure TestPrefixedECPublicKeyIsRejectedAsHmacSecret;

    // RFC 7518 par. 3.4 (and RFC 8812 for ES256K) defines each algorithm on one curve. A larger
    // curve used to overflow the R||S buffer while signing on the OpenSSL stacks. SkipKeyValidation
    // is set: the check must hold even then
    [Test]
    [TestCase('ES256 with P-384',      'ES256,ES384')]
    [TestCase('ES256 with P-521',      'ES256,ES512')]
    [TestCase('ES256 with secp256k1',  'ES256,ES256K')]
    [TestCase('ES256K with P-256',     'ES256K,ES256')]
    [TestCase('ES384 with P-256',      'ES384,ES256')]
    [TestCase('ES384 with P-521',      'ES384,ES512')]
    [TestCase('ES512 with P-384',      'ES512,ES384')]
    procedure TestSigningWithAKeyOnTheWrongCurveIsRejected(AAlg, AKeyAlg: TJOSEAlgorithmId);

    // Same signature width on both curves, so only the curve check can refuse it
    [Test]
    [TestCase('ES256 token, secp256k1 key', 'ES256,ES256K')]
    [TestCase('ES256K token, P-256 key',    'ES256K,ES256')]
    procedure TestVerifyingWithAKeyOnTheWrongCurveIsRejected(AAlg, AKeyAlg: TJOSEAlgorithmId);

    // The provider's own guard, below the JOSE layer: it must refuse, never write outside R||S
    [Test]
    [TestCase('ES256 with P-384', 'ES256,ES384')]
    [TestCase('ES256 with P-521', 'ES256,ES512')]
    [TestCase('ES384 with P-521', 'ES384,ES512')]
    procedure TestProviderRefusesToSignWithAKeyOnTheWrongCurve(AAlg, AKeyAlg: TJOSEAlgorithmId);

    // The OpenSSL providers used to read AKey[0] of an empty key: nil with range checks off, ERangeError with them on
    [Test]
    procedure TestProviderRefusesAnEmptyKey;
  end;

implementation

uses
  System.DateUtils, System.IOUtils,
  JOSE.Hashing.HMAC,
  JOSE.Providers,
  JOSE.Tests.Utils;

procedure TTestJWA.TestProviderRefusesAnEmptyKey;
var
  LInput: TBytes;
  LVerified: Boolean;
begin
  LInput := TEncoding.ASCII.GetBytes('input');

  Assert.IsNotNull(TTestUtils.RaisedClass(
    procedure
    begin
      TJOSEProviders.ECDSA.Sign(LInput, [], TECDSAAlgorithm.ES256);
    end), 'Signing with an empty key must raise');

  // The OpenSSL stacks raise, CryptoLib answers False: either is a refusal
  LVerified := False;
  TTestUtils.RaisedClass(
    procedure
    begin
      LVerified := TJOSEProviders.ECDSA.Verify(LInput, LInput, [], TECDSAAlgorithm.ES256);
    end);
  Assert.IsFalse(LVerified, 'Verifying with an empty key must not succeed');

  Assert.IsFalse(TJOSEProviders.ECDSA.VerifyPrivateKey([]), 'An empty private key is not valid');
  Assert.IsFalse(TJOSEProviders.ECDSA.VerifyPublicKey([]), 'An empty public key is not valid');
end;

function CurveName(AAlg: TJOSEAlgorithmId): string;
begin
  case AAlg of
    TJOSEAlgorithmId.ES256K: Result := 'secp256k1';
    TJOSEAlgorithmId.ES384: Result := 'P-384';
    TJOSEAlgorithmId.ES512: Result := 'P-521';
  else
    Result := 'P-256';
  end;
end;

procedure TTestJWA.TestPrefixedECPublicKeyIsRejectedAsHmacSecret;
var
  LKeyBytes: TBytes;
  LSigningInput, LSignature: TJOSEBytes;
  LToken: TJWT;
  LSigner: TJWS;
  LJOSEError: string;
begin
  LoadKeys(TJOSEAlgorithmId.ES256);
  LKeyBytes := TEncoding.ASCII.GetBytes('Bag Attributes'#10'    friendlyName: issuer'#10) +
    FKeys.PublicKey.Key.AsBytes;

  LSigningInput := TBase64.URLEncode('{"typ":"JWT","alg":"HS256"}') + '.' +
    TBase64.URLEncode('{"iss":"Delphi JOSE and JWT Library","sub":"attacker"}');
  LSignature := THMAC.Sign(LSigningInput, LKeyBytes, THMACAlgorithm.SHA256);

  LToken := TJWT.Create;
  try
    LSigner := TJWS.Create(LToken);
    try
      LSigner.SetKey(LKeyBytes);
      LSigner.CompactToken := LSigningInput + '.' + TBase64.URLEncode(LSignature.AsBytes);

      LJOSEError := '';
      try
        LSigner.VerifySignature;
      except
        on E: EJOSEException do
          LJOSEError := E.Message;
      end;

      Assert.Contains(LJOSEError, 'PEM-armoured',
        'An EC public key file must be refused as an HMAC secret, whatever precedes the armour');
    finally
      LSigner.Free;
    end;
  finally
    LToken.Free;
  end;
end;

function TTestJWA.KeyFile(AKeyAlg: TJOSEAlgorithmId; APrivate: Boolean): TBytes;
const
  SUFFIX: array [Boolean] of string = ('-public.pem', '-private.pem');
begin
  Result := TFile.ReadAllBytes(TPath.Combine(FKeysPath, LowerCase(AKeyAlg.AsString) + SUFFIX[APrivate]));
end;

procedure TTestJWA.TestSigningWithAKeyOnTheWrongCurveIsRejected(AAlg, AKeyAlg: TJOSEAlgorithmId);
var
  LToken: TJWT;
  LSigner: TJWS;
begin
  LToken := TJWT.Create;
  try
    LSigner := TJWS.Create(LToken);
    try
      LSigner.SetKey(KeyFile(AKeyAlg, True));
      LSigner.SetHeaderAlgorithm(AAlg);
      LSigner.SkipKeyValidation := True;

      Assert.WillRaiseWithMessage(
        procedure begin LSigner.Sign end,
        EJOSEException, Format('%s requires a key on the %s curve (RFC 7518 par. 3.4), got a %s key',
          [AAlg.AsString, CurveName(AAlg), CurveName(AKeyAlg)]));
    finally
      LSigner.Free;
    end;
  finally
    LToken.Free;
  end;
end;

procedure TTestJWA.TestVerifyingWithAKeyOnTheWrongCurveIsRejected(AAlg, AKeyAlg: TJOSEAlgorithmId);
var
  LToken: TJWT;
  LSigner: TJWS;
  LSigned: TJOSEBytes;
begin
  // A genuine token of the key's own algorithm, with its header relabelled: the width still fits
  LToken := TJWT.Create;
  try
    LSigner := TJWS.Create(LToken);
    try
      LSigner.SetKey(KeyFile(AKeyAlg, True));
      LSigner.SetHeaderAlgorithm(AKeyAlg);
      LSigner.Sign;
      LSigned := LSigner.Signature;
    finally
      LSigner.Free;
    end;
  finally
    LToken.Free;
  end;

  LToken := TJWT.Create;
  try
    LSigner := TJWS.Create(LToken);
    try
      LSigner.SetKey(KeyFile(AKeyAlg, False));
      LSigner.SkipKeyValidation := True;
      LSigner.CompactToken := TBase64.URLEncode('{"alg":"' + AAlg.AsString + '"}') + '.' +
        TBase64.URLEncode('{"sub":"alice"}') + '.' + LSigned;

      Assert.WillRaiseWithMessage(
        procedure begin LSigner.VerifySignature end,
        EJOSEException, Format('%s requires a key on the %s curve (RFC 7518 par. 3.4), got a %s key',
          [AAlg.AsString, CurveName(AAlg), CurveName(AKeyAlg)]));
      Assert.IsFalse(LToken.Verified, 'A token refused for its key''s curve must not be marked as verified');
    finally
      LSigner.Free;
    end;
  finally
    LToken.Free;
  end;
end;

procedure TTestJWA.TestProviderRefusesToSignWithAKeyOnTheWrongCurve(AAlg, AKeyAlg: TJOSEAlgorithmId);
var
  LAlg: TECDSAAlgorithm;
  LKey, LSignature: TBytes;
  LRaised: Boolean;
begin
  LAlg.FromString(AAlg.AsString);
  LKey := KeyFile(AKeyAlg, True);

  // Any exception will do: what matters is that no signature comes back
  LRaised := False;
  try
    LSignature := TECDSA.Sign(TEncoding.ASCII.GetBytes('input'), LKey, LAlg);
  except
    LRaised := True;
  end;

  Assert.IsTrue(LRaised, 'The provider must refuse a key on another curve than the algorithm''s');
end;

procedure TTestJWA.LoadKeys(AAlg: TJOSEAlgorithmId);
var
  LPrefix, LFileName: string;
begin
  case AAlg of
    TJOSEAlgorithmId.ES256:  LPrefix := 'es256';
    TJOSEAlgorithmId.ES256K: LPrefix := 'es256k';
    TJOSEAlgorithmId.ES384:  LPrefix := 'es384';
    TJOSEAlgorithmId.ES512:  LPrefix := 'es512';
  end;
  FKeys := TKeyPair.Create;

  LFileName := TPath.Combine(FKeysPath, LPrefix + '-private.pem');
  FKeys.PrivateKey.Key :=  TFile.ReadAllBytes(LFileName);

  LFileName := TPath.Combine(FKeysPath, LPrefix + '-public.pem');
  FKeys.PublicKey.Key :=  TFile.ReadAllBytes(LFileName);
end;

procedure TTestJWA.Setup;
begin
end;

procedure TTestJWA.TearDown;
begin
  FreeAndNil(FKeys);
end;

procedure TTestJWA.TestECDSAVerify(AAlg: TJOSEAlgorithmId; const AToken: string);
var
  LToken: TJWT;
  LSigner: TJWS;
begin
  LoadKeys(AAlg);

  LToken := TJWT.Create;
  try
    LSigner := TJWS.Create(LToken);
    try
      LSigner.SetKey(FKeys.PublicKey);
      LSigner.SkipKeyValidation := True;
      LSigner.CompactToken := AToken;

      Assert.IsTrue(LSigner.VerifySignature, 'Signature (RSA) should validate');
    finally
      LSigner.Free;
    end;
  finally
    LToken.Free;
  end;
end;

procedure TTestJWA.TestECDSAVerifyHonoursSkipKeyValidation;
var
  LToken: TJWT;
  LSigner: TJWS;
  LKey: TJOSEBytes;
  LJOSEError: string;
begin
  // An empty key is refused by ValidateVerificationKey itself, before any
  // provider call, so an EJOSEException here can only mean the check ran
  LKey := TJOSEBytes.Empty;

  LToken := TJWT.Create;
  try
    LSigner := TJWS.Create(LToken);
    try
      LSigner.SetKey(LKey);
      LSigner.SkipKeyValidation := True;
      LSigner.CompactToken := TOKEN_ES256;

      LJOSEError := '';
      try
        // Failing inside the provider is fine - what must not happen is the
        // library-level key check firing despite the flag
        LSigner.VerifySignature;
      except
        on E: EJOSEException do
          LJOSEError := E.Message;
        on E: Exception do
          ;
      end;

      Assert.AreEqual('', LJOSEError,
        'SkipKeyValidation must suppress the ECDSA key check');
    finally
      LSigner.Free;
    end;
  finally
    LToken.Free;
  end;
end;

procedure TTestJWA.TestECDSAVerifyValidatesTheKeyWhenNotSkipped;
var
  LToken: TJWT;
  LSigner: TJWS;
  LKey: TJOSEBytes;
begin
  LKey := TJOSEBytes.Empty;

  LToken := TJWT.Create;
  try
    LSigner := TJWS.Create(LToken);
    try
      LSigner.SetKey(LKey);
      LSigner.CompactToken := TOKEN_ES256;

      Assert.WillRaise(
        procedure begin LSigner.VerifySignature end,
        EJOSEException, 'Without the flag the key must still be validated');
    finally
      LSigner.Free;
    end;
  finally
    LToken.Free;
  end;
end;

procedure TTestJWA.TestSignatureWidthIsTheCurveFieldSize(AAlg: TJOSEAlgorithmId; AExpectedBytes: Integer);
var
  LToken: TJWT;
  LSigner: TJWS;
begin
  LoadKeys(AAlg);

  LToken := TJWT.Create;
  try
    LSigner := TJWS.Create(LToken);
    try
      LSigner.SetKey(FKeys.PrivateKey);
      LSigner.SetHeaderAlgorithm(AAlg);
      LSigner.Sign;

      Assert.AreEqual(AExpectedBytes, TBase64.URLDecode(LSigner.Signature).Size,
        'The signer must emit R||S at the curve width');
    finally
      LSigner.Free;
    end;
  finally
    LToken.Free;
  end;
end;

procedure TTestJWA.TestSignatureOfTheWrongWidthIsRejected(AAlg: TJOSEAlgorithmId; ABytesRemoved: Integer);
var
  LToken: TJWT;
  LSigner: TJWS;
  LSignature: TBytes;
  LTampered: TJOSEBytes;
begin
  LoadKeys(AAlg);

  LToken := TJWT.Create;
  try
    LSigner := TJWS.Create(LToken);
    try
      LSigner.SetKey(FKeys.PrivateKey);
      LSigner.SetHeaderAlgorithm(AAlg);
      LSigner.Sign;

      // Take a byte off the decoded signature (or add one), then re-encode:
      // still valid base64url, but no longer a pair of field-sized components
      LSignature := TBase64.URLDecode(LSigner.Signature).AsBytes;
      SetLength(LSignature, Length(LSignature) - ABytesRemoved);
      LTampered := TBase64.URLEncode(LSignature);

      LSigner.SetKey(FKeys.PublicKey);
      LSigner.Signature := LTampered;

      Assert.WillRaise(
        procedure begin LSigner.VerifySignature end,
        EJOSEException, 'A signature of the wrong width must be reported as such');
    finally
      LSigner.Free;
    end;
  finally
    LToken.Free;
  end;
end;

procedure TTestJWA.TestPrivateKeyCheckCanBeRepeated;
var
  LIndex: Integer;
begin
  LoadKeys(TJOSEAlgorithmId.ES256);
  for LIndex := 1 to 64 do
    Assert.IsTrue(TECDSA.VerifyPrivateKey(FKeys.PrivateKey.Key.AsBytes), 'The ES256 private key should be accepted');
end;

initialization
  TDUnitX.RegisterTestFixture(TTestJWA);

end.

