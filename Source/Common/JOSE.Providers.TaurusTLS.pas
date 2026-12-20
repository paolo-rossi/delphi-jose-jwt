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
///   OpenSSL 3.x/4.x-capable crypto provider stack, backed by the TaurusTLS
///   binding for Indy (vendored under Libs\TaurusTLS). Unlike
///   JOSE.Providers.Default (which pokes raw RSA/EC_KEY struct fields and
///   only reliably targets OpenSSL 1.0.x/1.1.x), every RSA/EC key access here
///   goes through OpenSSL's accessor functions (RSA_get0_key/RSA_set0_key,
///   EC_KEY_get0_public_key, EC_POINT_get/set_affine_coordinates, ...),
///   because OpenSSL 3.0 made those structs opaque. TaurusTLS itself already
///   probes for "-4" (OpenSSL 4.x) libcrypto/libssl DLLs before falling back
///   to "-3"/"-1_1"/"-1" (see TaurusTLSConsts.DefaultLibVersions).
///
///   Optional, opt-in stack: NOT part of the .dpk package `contains` list and
///   NOT auto-registered. Consumers add Libs\TaurusTLS's runtime package (and
///   this unit) to their project manually and call
///   TJOSETaurusTLSProviders.Register, exactly like TJOSECryptoLibProviders.
/// </summary>
unit JOSE.Providers.TaurusTLS;

{$I ..\JOSE.inc}

interface

uses
  System.SysUtils,
  JOSE.Types.Bytes,
  JOSE.Providers.Interfaces,
  JOSE.Crypto.Algorithms;

{$IFDEF RSA_SIGNING}

type
  /// <summary>X.509 public-key extraction/verification via TaurusTLS.</summary>
  TTaurusTLSCertificateProvider = class(TInterfacedObject, IJOSECertificateProvider)
  public
    function PublicKeyFromCertificate(const ACertificate: TBytes): TBytes;
    function VerifyCertificate(const ACertificate: TBytes; AExpected: TJOSECertificatePublicKey): Boolean;
  end;

  /// <summary>RSA signing/verification (RS256/384/512) via TaurusTLS.</summary>
  TTaurusTLSRSAProvider = class(TInterfacedObject, IJOSESignerRSA)
  private
    FCertificate: IJOSECertificateProvider;
    class function StartsWith(const ABuf, APrefix: TBytes): Boolean; static;
    function LoadPrivateKey(const AKey: TBytes): Pointer;
    function LoadPublicKey(const AKey: TBytes): Pointer;
    function LoadRSAPublicKeyFromCert(const ACertificate: TBytes): Pointer;
    function InternalSign(const AInput: TBytes; AKey: Pointer; AAlg: TRSAAlgorithm): TBytes;
    function InternalVerify(const AInput, ASignature: TBytes; AKey: Pointer; AAlg: TRSAAlgorithm): Boolean;
  public
    constructor Create(const ACertificate: IJOSECertificateProvider);
    function Sign(const AInput, AKey: TBytes; AAlg: TRSAAlgorithm): TBytes;
    function Verify(const AInput, ASignature, AKey: TBytes; AAlg: TRSAAlgorithm): Boolean;
    function VerifyWithCertificate(const AInput, ASignature, ACertificate: TBytes; AAlg: TRSAAlgorithm): Boolean;
    function VerifyPublicKey(const AKey: TBytes): Boolean;
    function VerifyPrivateKey(const AKey: TBytes): Boolean;
  end;

  /// <summary>ECDSA signing/verification (ES256/384/512/256K) via TaurusTLS.</summary>
  TTaurusTLSECDSAProvider = class(TInterfacedObject, IJOSESignerECDSA)
  private
    FCertificate: IJOSECertificateProvider;
    function LoadPrivateKey(const AKey: TBytes): Pointer;
    function LoadPublicKey(const AKey: TBytes): Pointer;
    function InternalSign(const AInput: TBytes; AKey: Pointer; AAlg: TECDSAAlgorithm): TBytes;
    function InternalVerify(const AInput, ASignature: TBytes; APublicKey: Pointer; AAlg: TECDSAAlgorithm): Boolean;
    function HashFromBytes(const AInput: TBytes; AAlg: TECDSAAlgorithm): TBytes;
    function Sig2OctetSequence(ASignature: Pointer; AAlg: TECDSAAlgorithm): TBytes;
    function OctetSequence2Sig(const ASignature: TBytes; AAlg: TECDSAAlgorithm): Pointer;
    procedure CheckKeyCurve(AECKey: Pointer; AAlg: TECDSAAlgorithm);
  public
    constructor Create(const ACertificate: IJOSECertificateProvider);
    function Sign(const AInput, APrivateKey: TBytes; AAlg: TECDSAAlgorithm): TBytes;
    function Verify(const AInput, ASignature, APublicKey: TBytes; AAlg: TECDSAAlgorithm): Boolean;
    function VerifyWithCertificate(const AInput, ASignature, ACertificate: TBytes; AAlg: TECDSAAlgorithm): Boolean;
    function VerifyPublicKey(const AKey: TBytes): Boolean;
    function VerifyPrivateKey(const AKey: TBytes): Boolean;
  end;

  /// <summary>Raw RSA key import/export to/from PEM (JWK support), accessor-based (RSA_get0_key/RSA_set0_key/...).</summary>
  TTaurusTLSRSAKeyMaterialProvider = class(TInterfacedObject, IJOSERSAKeyMaterialProvider)
  public
    function ImportPEM(const APEM: TBytes): TJOSERSAKeyMaterial;
    function ExportPEM(const AKeyMaterial: TJOSERSAKeyMaterial; AIncludePrivate: Boolean): TBytes;
  end;

  /// <summary>Raw EC key import/export to/from PEM (JWK support) via TaurusTLS.</summary>
  TTaurusTLSECKeyMaterialProvider = class(TInterfacedObject, IJOSEECKeyMaterialProvider)
  private
    class function CurveToNID(ACurve: TECCurve): Integer; static;
    class function NIDToCurve(ANID: Integer): TECCurve; static;
  public
    function ImportPEM(const APEM: TBytes): TJOSEECKeyMaterial;
    function ExportPEM(const AKeyMaterial: TJOSEECKeyMaterial; AIncludePrivate: Boolean): TBytes;
  end;

  /// <summary>AES-GCM (JWE A128GCM/A192GCM/A256GCM) via the TaurusTLS EVP cipher API.</summary>
  TTaurusTLSAESGCMProvider = class(TInterfacedObject, IJOSEAESGCMProvider)
  public
    function Encrypt(const APlaintext, AKey, AIV, AAdditionalData: TBytes; out ATag: TBytes): TBytes;
    function Decrypt(const ACiphertext, AKey, AIV, AAdditionalData, ATag: TBytes): TBytes;
  end;

  /// <summary>AES-CBC with PKCS#7 padding (JWE A*CBC-HS*) via the TaurusTLS EVP cipher API.</summary>
  TTaurusTLSAESCBCProvider = class(TInterfacedObject, IJOSEAESCBCProvider)
  public
    function Encrypt(const APlaintext, AKey, AIV: TBytes): TBytes;
    function Decrypt(const ACiphertext, AKey, AIV: TBytes): TBytes;
  end;

  /// <summary>
  ///   RSAES-OAEP (JWE RSA-OAEP/RSA-OAEP-256) via TaurusTLS. Uses the EVP_PKEY API, with the
  ///   OAEP and MGF1 digests set explicitly: the legacy RSA_public_encrypt only does SHA-1.
  /// </summary>
  TTaurusTLSRSAEncryptionProvider = class(TInterfacedObject, IJOSERSAEncryptionProvider)
  private
    FCertificate: IJOSECertificateProvider;
    function LoadPublicKey(const AKey: TBytes): Pointer;
    function LoadPrivateKey(const AKey: TBytes): Pointer;
  public
    constructor Create(const ACertificate: IJOSECertificateProvider);
    function PublicKeyBits(const APublicKey: TBytes): Integer;
    function PrivateKeyBits(const APrivateKey: TBytes): Integer;
    function Encrypt(const APlaintext, APublicKey: TBytes; ADigest: TJOSEOAEPDigest): TBytes;
    function Decrypt(const ACiphertext, APrivateKey: TBytes; ADigest: TJOSEOAEPDigest): TBytes;
  end;

{$ENDIF}

  /// <summary>Wires TaurusTLS-backed implementations (OpenSSL 3.x/4.x capable) into TJOSEProviders.</summary>
  TJOSETaurusTLSProviders = class
  public
    class procedure Register; static;
    class procedure Unregister; static;
  end;

implementation

uses
{$IFDEF RSA_SIGNING}
  IdCTypes,
  TaurusTLS,
  TaurusTLSHeaders_types,
  TaurusTLSHeaders_bio,
  TaurusTLSHeaders_bn,
  TaurusTLSHeaders_rsa,
  TaurusTLSHeaders_ec,
  TaurusTLSHeaders_evp,
  TaurusTLSHeaders_pem,
  TaurusTLSHeaders_x509,
  TaurusTLSHeaders_sha,
  TaurusTLSHeaders_obj_mac,
  TaurusTLSHeaders_crypto,
  JOSE.Signing.Base,
{$ENDIF}
  JOSE.Providers,
  JOSE.Providers.Default;

{$IFDEF RSA_SIGNING}

resourcestring
  SJOSETaurusTLSLoadFailed = '[TaurusTLS] Unable to load the OpenSSL libraries';
  SJOSETaurusTLSNotAValidCertificate = '[TaurusTLS] Not a valid X509 certificate';
  SJOSETaurusTLSCertLoadError = '[TaurusTLS] Error loading X509 certificate';
  SJOSETaurusTLSCertKeyAlgMismatch = '[TaurusTLS] Certificate public key algorithm does not match expected type';
  SJOSETaurusTLSCertExtractPublicKeyError = '[TaurusTLS] Error extracting public key from X509 certificate';
  SJOSETaurusTLSRSAUnsupportedAlgorithm = '[RSA] Unsupported signing algorithm!';
  SJOSETaurusTLSRSASignFailed = '[RSA] Unable to sign RSA message digest';
  SJOSETaurusTLSRSAPSSUnavailable = '[RSA] The loaded OpenSSL library does not provide the RSASSA-PSS functions';
  SJOSETaurusTLSRSAPSSPaddingFailed = '[RSA] Unable to apply RSASSA-PSS padding';
  SJOSETaurusTLSRSAPSSKeyTooSmall = '[RSA] %s needs an RSA key of at least %d bytes, this one is %d';
  SJOSETaurusTLSRSALoadPrivateKeyError = '[RSA] Unable to load private key';
  SJOSETaurusTLSRSALoadPublicKeyError = '[RSA] Unable to load public key';
  SJOSETaurusTLSRSAExtractFromEVPError = '[RSA] Error extracting RSA key from EVP_PKEY';
  SJOSETaurusTLSECDSAUnsupportedAlgorithm = '[ECDSA] Unsupported signing algorithm!';
  SJOSETaurusTLSECDSALoadPrivateKeyError = '[ECDSA] Unable to load private key';
  SJOSETaurusTLSECDSALoadPublicKeyError = '[ECDSA] Unable to load public key';
  SJOSETaurusTLSECDSAKeyError = '[ECDSA] Error getting EC Key';
  SJOSETaurusTLSECDSASignFailed = '[ECDSA] Digest signing failed';
  SJOSETaurusTLSECDSACurveMismatch = '[ECDSA] EC key curve does not match the selected JOSE algorithm';
  SJOSETaurusTLSECDSAComponentTooLong = '[ECDSA] Signature component longer than the algorithm allows';
  SJOSETaurusTLSJWKMissingKeyComponent = '[JWK] Missing required key component';
  SJOSETaurusTLSJWKBignumConversionError = '[JWK] Unable to convert key component to BIGNUM';
  SJOSETaurusTLSJWKECNoGroup = '[JWK] EC key has no group/curve';
  SJOSETaurusTLSJWKECNoPublicPoint = '[JWK] EC key has no public point';
  SJOSETaurusTLSJWKECReadPublicPointError = '[JWK] Unable to read the EC public point';
  SJOSETaurusTLSJWKECCreateKeyError = '[JWK] Unable to create an EC key for the requested curve';
  SJOSETaurusTLSJWKECInvalidPublicPoint = '[JWK] Invalid EC public point';
  SJOSETaurusTLSJWKECSetPublicKeyError = '[JWK] Unable to set the EC public key';
  SJOSETaurusTLSJWKECSetPrivateKeyError = '[JWK] Unable to set the EC private key';
  SJOSETaurusTLSJWKECKeyCheckFailed = '[JWK] Invalid EC key: the point is not on the curve or does not match the private key';
  SJOSETaurusTLSJWKEmptyPEMData = '[JWK] Empty PEM data';
  SJOSETaurusTLSJWKUnrecognizedPEMFormat = '[JWK] Unable to parse PEM: unrecognized or unsupported key format';
  SJOSETaurusTLSJWKPEMContainsECNotRSA = '[JWK] PEM contains an EC key, not an RSA key';
  SJOSETaurusTLSJWKUnsupportedPEMKeyType = '[JWK] Unsupported PEM key type';
  SJOSETaurusTLSJWKAllocateRSAError = '[JWK] Unable to allocate an RSA key';
  SJOSETaurusTLSJWKWriteRSAPrivateError = '[JWK] Unable to write the RSA private key PEM';
  SJOSETaurusTLSJWKWriteRSAPublicError = '[JWK] Unable to write the RSA public key PEM';
  SJOSETaurusTLSJWKUnsupportedECCurve = '[JWK] Unsupported EC curve';
  SJOSETaurusTLSJWKUnsupportedECCurveNID = '[JWK] Unsupported EC curve (NID %d)';
  SJOSETaurusTLSJWKPEMContainsRSANotEC = '[JWK] PEM contains an RSA key, not an EC key';
  SJOSETaurusTLSJWKPEMNoECKey = '[JWK] PEM does not contain an EC key';
  SJOSETaurusTLSJWKExtractECKeyError = '[JWK] Unable to extract the EC key from the PEM';
  SJOSETaurusTLSJWKAllocateEVPPKeyError = '[JWK] Unable to allocate an EVP_PKEY';
  SJOSETaurusTLSJWKWrapECKeyError = '[JWK] Unable to wrap the EC key';
  SJOSETaurusTLSJWKWriteECPrivateError = '[JWK] Unable to write the EC private key PEM';
  SJOSETaurusTLSJWKWriteECPublicError = '[JWK] Unable to write the EC public key PEM';
  SJOSETaurusTLSBIOReadError = '[TaurusTLS] Error reading from a memory BIO';
  SJOSETaurusTLSGCMKeyLength = '[TaurusTLS] AES-GCM key must be 16, 24 or 32 bytes, not %d';
  SJOSETaurusTLSGCMIVLength = '[TaurusTLS] AES-GCM IV must be 12 bytes, not %d';
  SJOSETaurusTLSGCMTagLength = '[TaurusTLS] AES-GCM authentication tag must be 16 bytes, not %d';
  SJOSETaurusTLSGCMEncryptError = '[TaurusTLS] AES-GCM encryption error (%s)';
  // Deliberately without detail: see IJOSEAESGCMProvider.Decrypt
  SJOSETaurusTLSGCMDecryptFailed = '[TaurusTLS] AES-GCM decryption failed';
  SJOSETaurusTLSCBCKeyLength = '[TaurusTLS] AES-CBC key must be 16, 24 or 32 bytes, not %d';
  SJOSETaurusTLSCBCIVLength = '[TaurusTLS] AES-CBC IV must be 16 bytes, not %d';
  SJOSETaurusTLSCBCEncryptError = '[TaurusTLS] AES-CBC encryption error (%s)';
  // Deliberately without detail: see IJOSEAESCBCProvider.Decrypt
  SJOSETaurusTLSCBCDecryptFailed = '[TaurusTLS] AES-CBC decryption failed';
  SJOSETaurusTLSOAEPKeyNotRSA = '[TaurusTLS] RSA-OAEP needs an RSA key';
  SJOSETaurusTLSOAEPLoadPublicKeyError = '[TaurusTLS] RSA-OAEP: unable to load the public key';
  SJOSETaurusTLSOAEPLoadPrivateKeyError = '[TaurusTLS] RSA-OAEP: unable to load the private key';
  SJOSETaurusTLSOAEPEncryptError = '[TaurusTLS] RSA-OAEP encryption error (%s)';
  // Deliberately without detail: see IJOSERSAEncryptionProvider.Decrypt
  SJOSETaurusTLSOAEPDecryptFailed = '[TaurusTLS] RSA-OAEP decryption failed';

{ Shared helpers }

/// <summary>OpenSSL's BN_num_bytes is a macro ((BN_num_bits(a)+7)/8), not an exported symbol.</summary>
function TaurusBNNumBytes(ABN: PBIGNUM): Integer;
begin
  Result := (BN_num_bits(ABN) + 7) div 8;
end;

function BignumToBytes(ABN: PBIGNUM): TBytes;
var
  LLen: Integer;
begin
  Result := nil;
  if not Assigned(ABN) then
    Exit;

  LLen := TaurusBNNumBytes(ABN);
  SetLength(Result, LLen);
  if LLen > 0 then
    BN_bn2bin(ABN, PByte(@Result[0]));
end;

/// <summary>
///   <c>BignumToBytes</c> left-padded to <paramref name="ALength" /> bytes. EC key components are
///   fixed-width octet strings - the coordinate size of the curve for x/y (RFC 7518 6.2.1.2) and
///   the order size for d (RFC 7518 6.2.2.1) - but <c>BN_bn2bin</c> emits the minimal encoding, so
///   a component with a leading zero byte would otherwise come out short. Short components are not
///   just non-conformant on the wire: they also change the canonical JSON that the RFC 7638
///   thumbprint is computed over.
/// </summary>
function BignumToFixedBytes(ABN: PBIGNUM; ALength: Integer): TBytes;
var
  LRaw: TBytes;
begin
  LRaw := BignumToBytes(ABN);
  if Length(LRaw) >= ALength then
    Exit(LRaw);

  SetLength(Result, ALength);
  FillChar(Result[0], ALength, 0);
  if Length(LRaw) > 0 then
    Move(LRaw[0], Result[ALength - Length(LRaw)], Length(LRaw));
end;

function BytesToBignum(const AValue: TBytes): PBIGNUM;
begin
  if Length(AValue) = 0 then
    raise ESignException.Create(SJOSETaurusTLSJWKMissingKeyComponent);

  Result := BN_bin2bn(PByte(@AValue[0]), Length(AValue), nil);
  if not Assigned(Result) then
    raise ESignException.Create(SJOSETaurusTLSJWKBignumConversionError);
end;

function NewBIOFromBytes(const AData: TBytes): PBIO;
begin
  Result := BIO_new(BIO_s_mem);
  if Length(AData) > 0 then
    BIO_write(Result, AData[0], Length(AData));
end;

function ReadBIOToBytes(ABio: PBIO): TBytes;
var
  LBuffer: TBytes;
  LBytesRead, LTotal: Integer;
begin
  Result := [];
  LTotal := 0;
  SetLength(LBuffer, 255);
  repeat
    LBytesRead := BIO_read(ABio, LBuffer[0], 255);
    if LBytesRead > 0 then
    begin
      SetLength(Result, LTotal + LBytesRead);
      Move(LBuffer[0], Result[LTotal], LBytesRead);
      Inc(LTotal, LBytesRead);
    end;
  until LBytesRead <= 0;

  // BIO_read returns -1 both at EOF and on a real failure: data still in the BIO
  // means the read failed partway and Result is a truncated PEM
  if BIO_eof(ABio) = 0 then
    raise ESignException.Create(SJOSETaurusTLSBIOReadError);
end;

/// <summary>Extracts the RSA/EC NID for a certificate's public key without touching the
///   (opaque-in-3.x) X509 struct fields: X509_get0_pubkey + EVP_PKEY_base_id.</summary>
function CertPublicKeyBaseId(ACert: PX509): Integer;
var
  LPKey: PEVP_PKEY;
begin
  LPKey := X509_get0_pubkey(ACert);
  if not Assigned(LPKey) then
    Exit(0);
  Result := EVP_PKEY_base_id(LPKey);
end;

function ExpectedNidForCertPublicKey(const AExpected: TJOSECertificatePublicKey): Integer;
begin
  case AExpected of
    TJOSECertificatePublicKey.RSA: Result := NID_rsaEncryption;
    TJOSECertificatePublicKey.EC:  Result := NID_X9_62_id_ecPublicKey;
  else
    Result := 0;
  end;
end;

type
  TTaurusTLSPem = class
  strict private
    class var
      FPEM_X509_CERTIFICATE: TBytes;
      FPEM_PUBKEY_PKCS1: TBytes;
    class constructor Create;
  public
    class procedure LoadOpenSSL;
    class function LoadCertificate(const ACertificate: TBytes): PX509;
    class function LoadPublicKeyFromCert(const ACertificate: TBytes; AExpected: TJOSECertificatePublicKey): PEVP_PKEY; overload;
    class function LoadPublicKeyFromCert(const ACertificate: TBytes): PEVP_PKEY; overload;
    class function PublicKeyPemBytesFromKeyOrCert(const AKey: TBytes; const ACert: IJOSECertificateProvider): TBytes;
    class function PublicKeyFromCertificate(const ACertificate: TBytes): TBytes;
    class function VerifyCertificate(const ACertificate: TBytes; AExpected: TJOSECertificatePublicKey): Boolean;
    class property PEM_PUBKEY_PKCS1: TBytes read FPEM_PUBKEY_PKCS1;
  end;

class constructor TTaurusTLSPem.Create;
begin
  FPEM_X509_CERTIFICATE := TEncoding.ASCII.GetBytes('-----BEGIN CERTIFICATE-----');
  FPEM_PUBKEY_PKCS1 := TEncoding.ASCII.GetBytes('-----BEGIN RSA PUBLIC KEY-----');
end;

class procedure TTaurusTLSPem.LoadOpenSSL;
begin
  if not TaurusTLS.LoadOpenSSLLibrary then
    raise ESignException.Create(SJOSETaurusTLSLoadFailed);
end;

class function TTaurusTLSPem.LoadCertificate(const ACertificate: TBytes): PX509;
var
  LBio: PBIO;
begin
  if (Length(ACertificate) < Length(FPEM_X509_CERTIFICATE)) or
    not CompareMem(@FPEM_X509_CERTIFICATE[0], @ACertificate[0], Length(FPEM_X509_CERTIFICATE)) then
    raise ESignException.Create(SJOSETaurusTLSNotAValidCertificate);

  LBio := BIO_new(BIO_s_mem);
  try
    BIO_write(LBio, ACertificate[0], Length(ACertificate));
    Result := PEM_read_bio_X509(LBio, nil, nil, nil);
    if Result = nil then
      raise ESignException.Create(SJOSETaurusTLSCertLoadError);
  finally
    BIO_free(LBio);
  end;
end;

class function TTaurusTLSPem.LoadPublicKeyFromCert(const ACertificate: TBytes; AExpected: TJOSECertificatePublicKey): PEVP_PKEY;
var
  LCer: PX509;
  LExpectedNid: Integer;
begin
  LoadOpenSSL;

  LCer := LoadCertificate(ACertificate);
  try
    LExpectedNid := ExpectedNidForCertPublicKey(AExpected);
    if CertPublicKeyBaseId(LCer) <> LExpectedNid then
      raise ESignException.Create(SJOSETaurusTLSCertKeyAlgMismatch);

    Result := X509_get0_pubkey(LCer);
    if not Assigned(Result) then
      raise ESignException.Create(SJOSETaurusTLSCertExtractPublicKeyError)
    else
      EVP_PKEY_up_ref(Result);
  finally
    X509_free(LCer);
  end;
end;

class function TTaurusTLSPem.LoadPublicKeyFromCert(const ACertificate: TBytes): PEVP_PKEY;
var
  LCer: PX509;
begin
  LoadOpenSSL;

  LCer := LoadCertificate(ACertificate);
  try
    Result := X509_get0_pubkey(LCer);
    if not Assigned(Result) then
      raise ESignException.Create(SJOSETaurusTLSCertExtractPublicKeyError)
    else
      EVP_PKEY_up_ref(Result);
  finally
    X509_free(LCer);
  end;
end;

class function TTaurusTLSPem.PublicKeyPemBytesFromKeyOrCert(const AKey: TBytes; const ACert: IJOSECertificateProvider): TBytes;
begin
  if (Length(AKey) >= Length(FPEM_X509_CERTIFICATE)) and
    CompareMem(@FPEM_X509_CERTIFICATE[0], @AKey[0], Length(FPEM_X509_CERTIFICATE)) then
    Result := ACert.PublicKeyFromCertificate(AKey)
  else
    Result := AKey;
end;

class function TTaurusTLSPem.PublicKeyFromCertificate(const ACertificate: TBytes): TBytes;
var
  LKey: PEVP_PKEY;
  LBio: PBIO;
begin
  LKey := LoadPublicKeyFromCert(ACertificate);
  try
    LBio := BIO_new(BIO_s_mem);
    try
      // A failed write leaves the BIO empty, which would read back as an empty public key
      if PEM_write_bio_PUBKEY(LBio, LKey) <> 1 then
        raise ESignException.Create(SJOSETaurusTLSCertExtractPublicKeyError);
      Result := ReadBIOToBytes(LBio);
    finally
      BIO_free(LBio);
    end;
  finally
    EVP_PKEY_free(LKey);
  end;
end;

class function TTaurusTLSPem.VerifyCertificate(const ACertificate: TBytes; AExpected: TJOSECertificatePublicKey): Boolean;
var
  LCer: PX509;
  LExpectedNid: Integer;
begin
  LoadOpenSSL;

  LCer := LoadCertificate(ACertificate);
  try
    LExpectedNid := ExpectedNidForCertPublicKey(AExpected);
    Result := Assigned(LCer) and (CertPublicKeyBaseId(LCer) = LExpectedNid);
  finally
    X509_free(LCer);
  end;
end;

{ TTaurusTLSCertificateProvider }

function TTaurusTLSCertificateProvider.PublicKeyFromCertificate(const ACertificate: TBytes): TBytes;
begin
  Result := TTaurusTLSPem.PublicKeyFromCertificate(ACertificate);
end;

function TTaurusTLSCertificateProvider.VerifyCertificate(const ACertificate: TBytes; AExpected: TJOSECertificatePublicKey): Boolean;
begin
  Result := TTaurusTLSPem.VerifyCertificate(ACertificate, AExpected);
end;

{ TTaurusTLSRSAProvider }

constructor TTaurusTLSRSAProvider.Create(const ACertificate: IJOSECertificateProvider);
begin
  inherited Create;
  FCertificate := ACertificate;
end;

class function TTaurusTLSRSAProvider.StartsWith(const ABuf, APrefix: TBytes): Boolean;
begin
  Result := (Length(ABuf) >= Length(APrefix)) and CompareMem(@APrefix[0], @ABuf[0], Length(APrefix));
end;

/// <summary>
///   Digests AInput with the hash AAlg names, producing both identifiers the two padding schemes
///   want: PKCS#1 v1.5 signs by NID, PSS by EVP_MD.
/// </summary>
procedure DigestForRSA(const AInput: TBytes; AAlg: TRSAAlgorithm; out AHash: TBytes;
  out ANID: Integer; out AMd: PEVP_MD);
begin
  SetLength(AHash, AAlg.DigestBytes);
  case AAlg of
    RS256, PS256:
    begin
      ANID := NID_sha256;
      AMd := EVP_sha256();
      SHA256(@AInput[0], Length(AInput), @AHash[0]);
    end;
    RS384, PS384:
    begin
      ANID := NID_sha384;
      AMd := EVP_sha384();
      SHA384(@AInput[0], Length(AInput), @AHash[0]);
    end;
    RS512, PS512:
    begin
      ANID := NID_sha512;
      AMd := EVP_sha512();
      SHA512(@AInput[0], Length(AInput), @AHash[0]);
    end;
  else
    raise ESignException.Create(SJOSETaurusTLSRSAUnsupportedAlgorithm);
  end;
end;

/// <summary>Fails before any of the PSS entry points is called through a nil pointer.</summary>
procedure RequirePSSSupport;
begin
  if not (Assigned(RSA_padding_add_PKCS1_PSS) and Assigned(RSA_verify_PKCS1_PSS) and
          Assigned(RSA_private_encrypt) and Assigned(RSA_public_decrypt) and
          Assigned(EVP_sha256) and Assigned(EVP_sha384) and Assigned(EVP_sha512)) then
    raise ESignException.Create(SJOSETaurusTLSRSAPSSUnavailable);
end;

function TTaurusTLSRSAProvider.InternalSign(const AInput: TBytes; AKey: Pointer; AAlg: TRSAAlgorithm): TBytes;
var
  LHash, LEM: TBytes;
  LNID: Integer;
  LMd: PEVP_MD;
  LSize, LWritten: Integer;
  LSigLen: TIdC_UINT;
begin
  DigestForRSA(AInput, AAlg, LHash, LNID, LMd);
  LSize := RSA_size(AKey);

  if AAlg.IsPSS then
  begin
    RequirePSSSupport;
    // OpenSSL's own complaint about an undersized key here is opaque, so say it plainly.
    if LSize < AAlg.MinPSSKeyBytes then
      raise ESignException.CreateFmt(SJOSETaurusTLSRSAPSSKeyTooSmall,
        [AAlg.ToString, AAlg.MinPSSKeyBytes, LSize]);

    // PSS has no one-call signing primitive: build the encoded message, then apply the private
    // key to it raw. The salt length is the digest size, per RFC 7518 3.5.
    SetLength(LEM, LSize);
    if RSA_padding_add_PKCS1_PSS(AKey, @LEM[0], @LHash[0], LMd, AAlg.DigestBytes) <> 1 then
      raise ESignException.Create(SJOSETaurusTLSRSAPSSPaddingFailed);

    SetLength(Result, LSize);
    LWritten := RSA_private_encrypt(LSize, @LEM[0], @Result[0], AKey, RSA_NO_PADDING);
    if LWritten < 0 then
      raise ESignException.Create(SJOSETaurusTLSRSASignFailed);
    SetLength(Result, LWritten);
    Exit;
  end;

  LSigLen := LSize;
  SetLength(Result, LSize);
  if RSA_sign(LNID, @LHash[0], Length(LHash), @Result[0], @LSigLen, AKey) = 0 then
    raise ESignException.Create(SJOSETaurusTLSRSASignFailed);
  SetLength(Result, LSigLen);
end;

function TTaurusTLSRSAProvider.InternalVerify(const AInput, ASignature: TBytes; AKey: Pointer; AAlg: TRSAAlgorithm): Boolean;
var
  LHash, LEM: TBytes;
  LNID: Integer;
  LMd: PEVP_MD;
  LSize: Integer;
begin
  DigestForRSA(AInput, AAlg, LHash, LNID, LMd);

  if AAlg.IsPSS then
  begin
    RequirePSSSupport;
    LSize := RSA_size(AKey);

    // A signature of the wrong width simply is not one this key produced. Checked here because
    // RSA_public_decrypt would report it as an error rather than a mismatch, and because it
    // guards the fixed-size buffer below.
    if Length(ASignature) <> LSize then
      Exit(False);

    SetLength(LEM, LSize);
    if RSA_public_decrypt(Length(ASignature), @ASignature[0], @LEM[0], AKey, RSA_NO_PADDING) < 0 then
      Exit(False);

    Exit(RSA_verify_PKCS1_PSS(AKey, @LHash[0], LMd, @LEM[0], AAlg.DigestBytes) = 1);
  end;

  Result := RSA_verify(LNID, @LHash[0], Length(LHash), @ASignature[0], Length(ASignature), AKey) = 1;
end;

function TTaurusTLSRSAProvider.LoadPrivateKey(const AKey: TBytes): Pointer;
var
  LBio: PBIO;
begin
  LBio := NewBIOFromBytes(AKey);
  try
    Result := PEM_read_bio_RSAPrivateKey(LBio, nil, nil, nil);
    if Result = nil then
      raise ESignException.Create(SJOSETaurusTLSRSALoadPrivateKeyError);
  finally
    BIO_free(LBio);
  end;
end;

function TTaurusTLSRSAProvider.LoadPublicKey(const AKey: TBytes): Pointer;
var
  LBio: PBIO;
  LPem: TBytes;
begin
  LPem := TTaurusTLSPem.PublicKeyPemBytesFromKeyOrCert(AKey, FCertificate);
  LBio := NewBIOFromBytes(LPem);
  try
    if StartsWith(LPem, TTaurusTLSPem.PEM_PUBKEY_PKCS1) then
      Result := PEM_read_bio_RSAPublicKey(LBio, nil, nil, nil)
    else
      Result := PEM_read_bio_RSA_PUBKEY(LBio, nil, nil, nil);

    if Result = nil then
      raise ESignException.Create(SJOSETaurusTLSRSALoadPublicKeyError);
  finally
    BIO_free(LBio);
  end;
end;

function TTaurusTLSRSAProvider.LoadRSAPublicKeyFromCert(const ACertificate: TBytes): Pointer;
var
  LKey: PEVP_PKEY;
begin
  LKey := TTaurusTLSPem.LoadPublicKeyFromCert(ACertificate, TJOSECertificatePublicKey.RSA);
  try
    Result := EVP_PKEY_get1_RSA(LKey);
    if not Assigned(Result) then
      raise ESignException.Create(SJOSETaurusTLSRSAExtractFromEVPError);
  finally
    EVP_PKEY_free(LKey);
  end;
end;

function TTaurusTLSRSAProvider.Sign(const AInput, AKey: TBytes; AAlg: TRSAAlgorithm): TBytes;
var
  LRsa: PRSA;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LRsa := LoadPrivateKey(AKey);
  try
    Result := InternalSign(AInput, LRsa, AAlg);
  finally
    RSA_free(LRsa);
  end;
end;

function TTaurusTLSRSAProvider.Verify(const AInput, ASignature, AKey: TBytes; AAlg: TRSAAlgorithm): Boolean;
var
  LRsa: PRSA;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LRsa := LoadPublicKey(AKey);
  try
    Result := InternalVerify(AInput, ASignature, LRsa, AAlg);
  finally
    RSA_free(LRsa);
  end;
end;

function TTaurusTLSRSAProvider.VerifyPrivateKey(const AKey: TBytes): Boolean;
var
  LBio: PBIO;
  LRsa: PRSA;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LBio := NewBIOFromBytes(AKey);
  try
    LRsa := PEM_read_bio_RSAPrivateKey(LBio, nil, nil, nil);
    Result := (LRsa <> nil);
    if Result then
      RSA_free(LRsa);
  finally
    BIO_free(LBio);
  end;
end;

function TTaurusTLSRSAProvider.VerifyPublicKey(const AKey: TBytes): Boolean;
var
  LBio: PBIO;
  LRsa: PRSA;
  LPem: TBytes;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LPem := TTaurusTLSPem.PublicKeyPemBytesFromKeyOrCert(AKey, FCertificate);
  LBio := NewBIOFromBytes(LPem);
  try
    if StartsWith(LPem, TTaurusTLSPem.PEM_PUBKEY_PKCS1) then
      LRsa := PEM_read_bio_RSAPublicKey(LBio, nil, nil, nil)
    else
      LRsa := PEM_read_bio_RSA_PUBKEY(LBio, nil, nil, nil);

    Result := (LRsa <> nil);
    if Result then
      RSA_free(LRsa);
  finally
    BIO_free(LBio);
  end;
end;

function TTaurusTLSRSAProvider.VerifyWithCertificate(const AInput, ASignature, ACertificate: TBytes; AAlg: TRSAAlgorithm): Boolean;
var
  LRsa: PRSA;
begin
  LRsa := LoadRSAPublicKeyFromCert(ACertificate);
  try
    Result := InternalVerify(AInput, ASignature, LRsa, AAlg);
  finally
    RSA_free(LRsa);
  end;
end;

{ TTaurusTLSECDSAProvider }

constructor TTaurusTLSECDSAProvider.Create(const ACertificate: IJOSECertificateProvider);
begin
  inherited Create;
  FCertificate := ACertificate;
end;

function TTaurusTLSECDSAProvider.HashFromBytes(const AInput: TBytes; AAlg: TECDSAAlgorithm): TBytes;
var
  LShaLen: Integer;
begin
  case AAlg of
    ES256, ES256K:
    begin
      LShaLen := SHA256_DIGEST_LENGTH;
      SetLength(Result, LShaLen);
      SHA256(@AInput[0], Length(AInput), @Result[0]);
    end;
    ES384:
    begin
      LShaLen := SHA384_DIGEST_LENGTH;
      SetLength(Result, LShaLen);
      SHA384(@AInput[0], Length(AInput), @Result[0]);
    end;
    ES512:
    begin
      LShaLen := SHA512_DIGEST_LENGTH;
      SetLength(Result, LShaLen);
      SHA512(@AInput[0], Length(AInput), @Result[0]);
    end;
  else
    raise ESignException.Create(SJOSETaurusTLSECDSAUnsupportedAlgorithm);
  end;
end;

function TTaurusTLSECDSAProvider.OctetSequence2Sig(const ASignature: TBytes; AAlg: TECDSAAlgorithm): Pointer;
var
  LKeyLength: Integer;
  LR, LS: PBIGNUM;
begin
  Result := ECDSA_SIG_new();
  LKeyLength := Length(ASignature) div 2;

  LR := BN_bin2bn(PByte(@ASignature[0]), LKeyLength, nil);
  LS := BN_bin2bn(PByte(@ASignature[LKeyLength]), LKeyLength, nil);
  ECDSA_SIG_set0(Result, LR, LS);
end;

function TTaurusTLSECDSAProvider.Sig2OctetSequence(ASignature: Pointer; AAlg: TECDSAAlgorithm): TBytes;
var
  LSigLength, LRLength, LSLength: Integer;
  LR, LS: PBIGNUM;
begin
  case AAlg of
    ES256:  LSigLength := 32 * 2;
    ES256K: LSigLength := 32 * 2;
    ES384:  LSigLength := 48 * 2;
    ES512:  LSigLength := 66 * 2;
  else
    raise ESignException.Create(SJOSETaurusTLSECDSAUnsupportedAlgorithm);
  end;

  ECDSA_SIG_get0(ASignature, @LR, @LS);
  LRLength := TaurusBNNumBytes(LR);
  LSLength := TaurusBNNumBytes(LS);

  // Each component is written right-aligned in its half: a longer one would land before the
  // buffer, or across the other half. CheckKeyCurve already prevents it; this keeps the write in
  // bounds whatever the caller did
  if (LSigLength = 0) or (LRLength > LSigLength div 2) or (LSLength > LSigLength div 2) then
    raise ESignException.Create(SJOSETaurusTLSECDSAComponentTooLong);

  SetLength(Result, LSigLength);
  FillChar(Result[0], LSigLength, #0);

  BN_bn2bin(LR, PByte(@Result[(LSigLength div 2) - LRLength]));
  BN_bn2bin(LS, PByte(@Result[LSigLength - LSLength]));
end;

procedure TTaurusTLSECDSAProvider.CheckKeyCurve(AECKey: Pointer; AAlg: TECDSAAlgorithm);
var
  LExpected: Integer;
begin
  case AAlg of
    TECDSAAlgorithm.ES256:  LExpected := NID_X9_62_prime256v1;
    TECDSAAlgorithm.ES256K: LExpected := NID_secp256k1;
    TECDSAAlgorithm.ES384:  LExpected := NID_secp384r1;
    TECDSAAlgorithm.ES512:  LExpected := NID_secp521r1;
  else
    raise ESignException.Create(SJOSETaurusTLSECDSAUnsupportedAlgorithm);
  end;

  if EC_GROUP_get_curve_name(EC_KEY_get0_group(AECKey)) <> LExpected then
    raise ESignException.Create(SJOSETaurusTLSECDSACurveMismatch);
end;

function TTaurusTLSECDSAProvider.InternalSign(const AInput: TBytes; AKey: Pointer; AAlg: TECDSAAlgorithm): TBytes;
var
  LECKey: PEC_KEY;
  LSig: PECDSA_SIG;
  LShaHash: TBytes;
begin
  Result := [];
  LECKey := EVP_PKEY_get1_EC_KEY(AKey);
  if LECKey = nil then
    raise ESignException.Create(SJOSETaurusTLSECDSAKeyError);
  try
    CheckKeyCurve(LECKey, AAlg);
    LShaHash := HashFromBytes(AInput, AAlg);

    LSig := ECDSA_do_sign(@LShaHash[0], Length(LShaHash), LECKey);
    if LSig = nil then
      raise ESignException.Create(SJOSETaurusTLSECDSASignFailed);
    try
      Result := Sig2OctetSequence(LSig, AAlg);
    finally
      ECDSA_SIG_free(LSig);
    end;
  finally
    EC_KEY_free(LECKey);
  end;
end;

function TTaurusTLSECDSAProvider.InternalVerify(const AInput, ASignature: TBytes; APublicKey: Pointer; AAlg: TECDSAAlgorithm): Boolean;
var
  LECKey: PEC_KEY;
  LSig: PECDSA_SIG;
  LShaHash: TBytes;
begin
  LECKey := EVP_PKEY_get1_EC_KEY(APublicKey);
  if LECKey = nil then
    raise ESignException.Create(SJOSETaurusTLSECDSAKeyError);
  try
    CheckKeyCurve(LECKey, AAlg);
    LSig := OctetSequence2Sig(ASignature, AAlg);
    try
      LShaHash := HashFromBytes(AInput, AAlg);
      Result := ECDSA_do_verify(@LShaHash[0], Length(LShaHash), LSig, LECKey) = 1;
    finally
      ECDSA_SIG_free(LSig);
    end;
  finally
    EC_KEY_free(LECKey);
  end;
end;

function TTaurusTLSECDSAProvider.LoadPrivateKey(const AKey: TBytes): Pointer;
var
  LBio: PBIO;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LBio := NewBIOFromBytes(AKey);
  try
    Result := PEM_read_bio_PrivateKey(LBio, nil, nil, nil);
    if Result = nil then
      raise ESignException.Create(SJOSETaurusTLSECDSALoadPrivateKeyError);
  finally
    BIO_free(LBio);
  end;
end;

function TTaurusTLSECDSAProvider.LoadPublicKey(const AKey: TBytes): Pointer;
var
  LKeyBuffer: PBIO;
  LPem: TBytes;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LPem := TTaurusTLSPem.PublicKeyPemBytesFromKeyOrCert(AKey, FCertificate);
  LKeyBuffer := NewBIOFromBytes(LPem);
  try
    Result := PEM_read_bio_PUBKEY(LKeyBuffer, nil, nil, nil);
    if Result = nil then
      raise ESignException.Create(SJOSETaurusTLSECDSALoadPublicKeyError);
  finally
    BIO_free(LKeyBuffer);
  end;
end;

function TTaurusTLSECDSAProvider.Sign(const AInput, APrivateKey: TBytes; AAlg: TECDSAAlgorithm): TBytes;
var
  LKey: PEVP_PKEY;
begin
  Result := [];

  LKey := LoadPrivateKey(APrivateKey);
  try
    Result := InternalSign(AInput, LKey, AAlg);
  finally
    EVP_PKEY_free(LKey);
  end;
end;

function TTaurusTLSECDSAProvider.Verify(const AInput, ASignature, APublicKey: TBytes; AAlg: TECDSAAlgorithm): Boolean;
var
  LPubKey: PEVP_PKEY;
begin
  LPubKey := LoadPublicKey(APublicKey);
  try
    Result := InternalVerify(AInput, ASignature, LPubKey, AAlg);
  finally
    EVP_PKEY_free(LPubKey);
  end;
end;

function TTaurusTLSECDSAProvider.VerifyPrivateKey(const AKey: TBytes): Boolean;
var
  LBio: PBIO;
  LPrivKey: PEVP_PKEY;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LBio := NewBIOFromBytes(AKey);
  try
    LPrivKey := PEM_read_bio_PrivateKey(LBio, nil, nil, nil);
    Result := (LPrivKey <> nil);
    if Result then
      EVP_PKEY_free(LPrivKey);
  finally
    BIO_free(LBio);
  end;
end;

function TTaurusTLSECDSAProvider.VerifyPublicKey(const AKey: TBytes): Boolean;
var
  LBio: PBIO;
  LKey: PEVP_PKEY;
  LPem: TBytes;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LPem := TTaurusTLSPem.PublicKeyPemBytesFromKeyOrCert(AKey, FCertificate);
  LBio := NewBIOFromBytes(LPem);
  try
    LKey := PEM_read_bio_PUBKEY(LBio, nil, nil, nil);

    Result := (LKey <> nil);
    if Result then
      EVP_PKEY_free(LKey);
  finally
    BIO_free(LBio);
  end;
end;

function TTaurusTLSECDSAProvider.VerifyWithCertificate(const AInput, ASignature, ACertificate: TBytes; AAlg: TECDSAAlgorithm): Boolean;
var
  LKey: PEVP_PKEY;
begin
  LKey := TTaurusTLSPem.LoadPublicKeyFromCert(ACertificate, TJOSECertificatePublicKey.EC);
  try
    Result := InternalVerify(AInput, ASignature, LKey, AAlg);
  finally
    EVP_PKEY_free(LKey);
  end;
end;

{ RSA key material (accessor-based: RSA_get0_key/RSA_set0_key/... instead of raw struct fields) }

function RSAKeyToMaterial(ARsa: PRSA): TJOSERSAKeyMaterial;
var
  LN, LE, LD, LP, LQ, LDmp1, LDmq1, LIqmp: PBIGNUM;
begin
  // The result is written straight into the caller's variable, so the private components have to be
  // cleared rather than left over from whatever that variable held before: importing a public key
  // into a reused record would otherwise report IsPrivate and carry the previous key's secrets.
  Result := Default(TJOSERSAKeyMaterial);

  RSA_get0_key(ARsa, @LN, @LE, @LD);
  Result.Modulus := BignumToBytes(LN);
  Result.PublicExponent := BignumToBytes(LE);
  if Assigned(LD) then
  begin
    Result.PrivateExponent := BignumToBytes(LD);
    RSA_get0_factors(ARsa, @LP, @LQ);
    RSA_get0_crt_params(ARsa, @LDmp1, @LDmq1, @LIqmp);
    Result.P := BignumToBytes(LP);
    Result.Q := BignumToBytes(LQ);
    Result.DP := BignumToBytes(LDmp1);
    Result.DQ := BignumToBytes(LDmq1);
    Result.QI := BignumToBytes(LIqmp);
  end;
end;

function TryLoadRSA(const APEM: TBytes): PRSA;
var
  LBio: PBIO;
begin
  LBio := NewBIOFromBytes(APEM);
  try
    Result := PEM_read_bio_RSAPrivateKey(LBio, nil, nil, nil);
  finally
    BIO_free(LBio);
  end;
  if Assigned(Result) then
    Exit;

  LBio := NewBIOFromBytes(APEM);
  try
    Result := PEM_read_bio_RSAPublicKey(LBio, nil, nil, nil);
  finally
    BIO_free(LBio);
  end;
  if Assigned(Result) then
    Exit;

  LBio := NewBIOFromBytes(APEM);
  try
    Result := PEM_read_bio_RSA_PUBKEY(LBio, nil, nil, nil);
  finally
    BIO_free(LBio);
  end;
end;

function TryLoadGenericPKey(const APEM: TBytes): PEVP_PKEY;
var
  LBio: PBIO;
begin
  LBio := NewBIOFromBytes(APEM);
  try
    Result := PEM_read_bio_PrivateKey(LBio, nil, nil, nil);
  finally
    BIO_free(LBio);
  end;
  if Assigned(Result) then
    Exit;

  LBio := NewBIOFromBytes(APEM);
  try
    Result := PEM_read_bio_PUBKEY(LBio, nil, nil, nil);
  finally
    BIO_free(LBio);
  end;
end;

{ TTaurusTLSRSAKeyMaterialProvider }

function TTaurusTLSRSAKeyMaterialProvider.ImportPEM(const APEM: TBytes): TJOSERSAKeyMaterial;
var
  LRsa: PRSA;
  LPKey: PEVP_PKEY;
begin
  TTaurusTLSPem.LoadOpenSSL;

  if Length(APEM) = 0 then
    raise ESignException.Create(SJOSETaurusTLSJWKEmptyPEMData);

  LRsa := TryLoadRSA(APEM);
  if Assigned(LRsa) then
  begin
    try
      Result := RSAKeyToMaterial(LRsa);
    finally
      RSA_free(LRsa);
    end;
    Exit;
  end;

  LPKey := TryLoadGenericPKey(APEM);
  if not Assigned(LPKey) then
    raise ESignException.Create(SJOSETaurusTLSJWKUnrecognizedPEMFormat);
  try
    if EVP_PKEY_base_id(LPKey) = NID_X9_62_id_ecPublicKey then
      raise ESignException.Create(SJOSETaurusTLSJWKPEMContainsECNotRSA);

    LRsa := EVP_PKEY_get1_RSA(LPKey);
    if not Assigned(LRsa) then
      raise ESignException.Create(SJOSETaurusTLSJWKUnsupportedPEMKeyType);
    try
      Result := RSAKeyToMaterial(LRsa);
    finally
      RSA_free(LRsa);
    end;
  finally
    EVP_PKEY_free(LPKey);
  end;
end;

function TTaurusTLSRSAKeyMaterialProvider.ExportPEM(const AKeyMaterial: TJOSERSAKeyMaterial; AIncludePrivate: Boolean): TBytes;
var
  LBio: PBIO;
  LRsa: PRSA;
  LWritePrivate: Boolean;
  LN, LE, LD, LP, LQ, LDmp1, LDmq1, LIqmp: PBIGNUM;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LWritePrivate := AIncludePrivate and AKeyMaterial.IsPrivate;

  LBio := BIO_new(BIO_s_mem);
  try
    LRsa := RSA_new;
    if not Assigned(LRsa) then
      raise ESignException.Create(SJOSETaurusTLSJWKAllocateRSAError);
    try
      LN := BytesToBignum(AKeyMaterial.Modulus);
      LE := BytesToBignum(AKeyMaterial.PublicExponent);
      if LWritePrivate then
      begin
        LD := BytesToBignum(AKeyMaterial.PrivateExponent);
        RSA_set0_key(LRsa, LN, LE, LD);

        LP := BytesToBignum(AKeyMaterial.P);
        LQ := BytesToBignum(AKeyMaterial.Q);
        RSA_set0_factors(LRsa, LP, LQ);

        LDmp1 := BytesToBignum(AKeyMaterial.DP);
        LDmq1 := BytesToBignum(AKeyMaterial.DQ);
        LIqmp := BytesToBignum(AKeyMaterial.QI);
        RSA_set0_crt_params(LRsa, LDmp1, LDmq1, LIqmp);

        if PEM_write_bio_RSAPrivateKey(LBio, LRsa, nil, nil, 0, nil, nil) <> 1 then
          raise ESignException.Create(SJOSETaurusTLSJWKWriteRSAPrivateError);
      end
      else
      begin
        RSA_set0_key(LRsa, LN, LE, nil);
        if PEM_write_bio_RSAPublicKey(LBio, LRsa) <> 1 then
          raise ESignException.Create(SJOSETaurusTLSJWKWriteRSAPublicError);
      end;
    finally
      RSA_free(LRsa);
    end;

    Result := ReadBIOToBytes(LBio);
  finally
    BIO_free(LBio);
  end;
end;

{ EC key material helpers }

function ECKeyToMaterial(ACurve: TECCurve; AEC: PEC_KEY): TJOSEECKeyMaterial;
var
  LGroup: PEC_GROUP;
  LPoint: PEC_POINT;
  LPriv, LX, LY: PBIGNUM;
  LCtx: PBN_CTX;
  LComponentLen: Integer;
begin
  // See RSAKeyToMaterial: clear before filling, so a reused record cannot keep a previous key's D.
  Result := Default(TJOSEECKeyMaterial);

  Result.Curve := ACurve;

  LGroup := EC_KEY_get0_group(AEC);
  if not Assigned(LGroup) then
    raise ESignException.Create(SJOSETaurusTLSJWKECNoGroup);

  LPoint := EC_KEY_get0_public_key(AEC);
  if not Assigned(LPoint) then
    raise ESignException.Create(SJOSETaurusTLSJWKECNoPublicPoint);

  // For every curve JOSE supports (P-256/P-384/P-521/secp256k1) the group order is the same width
  // as a coordinate, so the field degree sizes x, y and d alike.
  LComponentLen := (EC_GROUP_get_degree(LGroup) + 7) div 8;

  LX := BN_new();
  LY := BN_new();
  LCtx := BN_CTX_new();
  try
    if EC_POINT_get_affine_coordinates(LGroup, LPoint, LX, LY, LCtx) <> 1 then
      raise ESignException.Create(SJOSETaurusTLSJWKECReadPublicPointError);
    Result.X := BignumToFixedBytes(LX, LComponentLen);
    Result.Y := BignumToFixedBytes(LY, LComponentLen);
  finally
    BN_free(LX);
    BN_free(LY);
    BN_CTX_free(LCtx);
  end;

  LPriv := EC_KEY_get0_private_key(AEC);
  if Assigned(LPriv) then
    Result.D := BignumToFixedBytes(LPriv, LComponentLen);
end;

function BuildECKey(const AKeyMaterial: TJOSEECKeyMaterial; ANID: Integer; AIncludePrivate: Boolean): PEC_KEY;
var
  LGroup: PEC_GROUP;
  LPoint: PEC_POINT;
  LCtx: PBN_CTX;
  LX, LY, LD: PBIGNUM;
begin
  Result := EC_KEY_new_by_curve_name(ANID);
  if not Assigned(Result) then
    raise ESignException.Create(SJOSETaurusTLSJWKECCreateKeyError);

  // Force named-curve (OID-referenced) encoding rather than explicit domain parameters, so
  // EC_GROUP_get_curve_name can recover the NID after a PEM write/read round-trip.
  EC_KEY_set_asn1_flag(Result, OPENSSL_EC_NAMED_CURVE);

  try
    LGroup := EC_KEY_get0_group(Result);
    LCtx := BN_CTX_new();
    LPoint := EC_POINT_new(LGroup);
    try
      LX := BytesToBignum(AKeyMaterial.X);
      LY := BytesToBignum(AKeyMaterial.Y);
      try
        if EC_POINT_set_affine_coordinates(LGroup, LPoint, LX, LY, LCtx) <> 1 then
          raise ESignException.Create(SJOSETaurusTLSJWKECInvalidPublicPoint);
        if EC_KEY_set_public_key(Result, LPoint) <> 1 then
          raise ESignException.Create(SJOSETaurusTLSJWKECSetPublicKeyError);
      finally
        BN_free(LX);
        BN_free(LY);
      end;

      if AIncludePrivate then
      begin
        LD := BytesToBignum(AKeyMaterial.D);
        try
          if EC_KEY_set_private_key(Result, LD) <> 1 then
            raise ESignException.Create(SJOSETaurusTLSJWKECSetPrivateKeyError);
        finally
          BN_free(LD);
        end;
      end;

      // With a private key the point must equal d*G: nothing else checks it, and a mismatched d would sign for another
      // public key. The check also covers the point being on the curve and of the group's order
      if EC_KEY_check_key(Result) <> 1 then
        raise ESignException.Create(SJOSETaurusTLSJWKECKeyCheckFailed);
    finally
      EC_POINT_free(LPoint);
      BN_CTX_free(LCtx);
    end;
  except
    EC_KEY_free(Result);
    raise;
  end;
end;

{ TTaurusTLSECKeyMaterialProvider }

class function TTaurusTLSECKeyMaterialProvider.CurveToNID(ACurve: TECCurve): Integer;
begin
  case ACurve of
    TECCurve.P256:      Result := NID_X9_62_prime256v1;
    TECCurve.P384:      Result := NID_secp384r1;
    TECCurve.P521:      Result := NID_secp521r1;
    TECCurve.secp256k1: Result := NID_secp256k1;
  else
    raise ESignException.Create(SJOSETaurusTLSJWKUnsupportedECCurve);
  end;
end;

class function TTaurusTLSECKeyMaterialProvider.NIDToCurve(ANID: Integer): TECCurve;
begin
  if ANID = NID_X9_62_prime256v1 then
    Result := TECCurve.P256
  else if ANID = NID_secp384r1 then
    Result := TECCurve.P384
  else if ANID = NID_secp521r1 then
    Result := TECCurve.P521
  else if ANID = NID_secp256k1 then
    Result := TECCurve.secp256k1
  else
    raise ESignException.CreateFmt(SJOSETaurusTLSJWKUnsupportedECCurveNID, [ANID]);
end;

function TTaurusTLSECKeyMaterialProvider.ImportPEM(const APEM: TBytes): TJOSEECKeyMaterial;
var
  LEC: PEC_KEY;
  LPKey: PEVP_PKEY;
  LGroup: PEC_GROUP;
  LRsa: PRSA;
begin
  TTaurusTLSPem.LoadOpenSSL;

  if Length(APEM) = 0 then
    raise ESignException.Create(SJOSETaurusTLSJWKEmptyPEMData);

  LRsa := TryLoadRSA(APEM);
  if Assigned(LRsa) then
  begin
    RSA_free(LRsa);
    raise ESignException.Create(SJOSETaurusTLSJWKPEMContainsRSANotEC);
  end;

  LPKey := TryLoadGenericPKey(APEM);
  if not Assigned(LPKey) then
    raise ESignException.Create(SJOSETaurusTLSJWKUnrecognizedPEMFormat);
  try
    if EVP_PKEY_base_id(LPKey) <> NID_X9_62_id_ecPublicKey then
      raise ESignException.Create(SJOSETaurusTLSJWKPEMNoECKey);

    LEC := EVP_PKEY_get1_EC_KEY(LPKey);
    if not Assigned(LEC) then
      raise ESignException.Create(SJOSETaurusTLSJWKExtractECKeyError);
    try
      LGroup := EC_KEY_get0_group(LEC);
      if not Assigned(LGroup) then
        raise ESignException.Create(SJOSETaurusTLSJWKECNoGroup);

      Result := ECKeyToMaterial(NIDToCurve(EC_GROUP_get_curve_name(LGroup)), LEC);
    finally
      EC_KEY_free(LEC);
    end;
  finally
    EVP_PKEY_free(LPKey);
  end;
end;

function TTaurusTLSECKeyMaterialProvider.ExportPEM(const AKeyMaterial: TJOSEECKeyMaterial; AIncludePrivate: Boolean): TBytes;
var
  LBio: PBIO;
  LEC: PEC_KEY;
  LPKey: PEVP_PKEY;
  LWritePrivate: Boolean;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LWritePrivate := AIncludePrivate and AKeyMaterial.IsPrivate;

  LBio := BIO_new(BIO_s_mem);
  try
    LEC := BuildECKey(AKeyMaterial, CurveToNID(AKeyMaterial.Curve), LWritePrivate);
    try
      LPKey := EVP_PKEY_new;
      if not Assigned(LPKey) then
        raise ESignException.Create(SJOSETaurusTLSJWKAllocateEVPPKeyError);
      try
        if EVP_PKEY_set1_EC_KEY(LPKey, LEC) <> 1 then
          raise ESignException.Create(SJOSETaurusTLSJWKWrapECKeyError);

        if LWritePrivate then
        begin
          if PEM_write_bio_PrivateKey(LBio, LPKey, nil, nil, 0, nil, nil) <> 1 then
            raise ESignException.Create(SJOSETaurusTLSJWKWriteECPrivateError);
        end
        else
        begin
          if PEM_write_bio_PUBKEY(LBio, LPKey) <> 1 then
            raise ESignException.Create(SJOSETaurusTLSJWKWriteECPublicError);
        end;
      finally
        EVP_PKEY_free(LPKey);
      end;
    finally
      EC_KEY_free(LEC);
    end;

    Result := ReadBIOToBytes(LBio);
  finally
    BIO_free(LBio);
  end;
end;

{ AES-GCM }

const
  // JOSE fixes both (RFC 7518 par. 5.3): a 96-bit IV and a 128-bit tag
  TAURUS_GCM_IV_BYTES = 12;
  TAURUS_GCM_TAG_BYTES = 16;

function TaurusGCMCipher(AKeyLength: Integer): PEVP_CIPHER;
begin
  case AKeyLength of
    16: Result := EVP_aes_128_gcm;
    24: Result := EVP_aes_192_gcm;
    32: Result := EVP_aes_256_gcm;
  else
    raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSGCMKeyLength, [AKeyLength]);
  end;
end;

// Sets up ACtx for one AES-GCM operation: cipher, IV length, key, IV, AAD
function TaurusGCMInit(ACtx: PEVP_CIPHER_CTX; AForEncryption: Boolean;
  const AKey, AIV, AAdditionalData: TBytes): Boolean;
var
  LCipher: PEVP_CIPHER;
  LLen: TIdC_INT;
begin
  LCipher := TaurusGCMCipher(Length(AKey));

  // Cipher first, IV length next, then key and IV: the IV length has to be
  // set before the IV is (96 bits is GCM's default, set anyway for clarity)
  if AForEncryption then
    Result :=
      (EVP_EncryptInit_ex(ACtx, LCipher, nil, nil, nil) = 1) and
      (EVP_CIPHER_CTX_ctrl(ACtx, EVP_CTRL_GCM_SET_IVLEN, TAURUS_GCM_IV_BYTES, nil) = 1) and
      (EVP_EncryptInit_ex(ACtx, nil, nil, @AKey[0], @AIV[0]) = 1)
  else
    Result :=
      (EVP_DecryptInit_ex(ACtx, LCipher, nil, nil, nil) = 1) and
      (EVP_CIPHER_CTX_ctrl(ACtx, EVP_CTRL_GCM_SET_IVLEN, TAURUS_GCM_IV_BYTES, nil) = 1) and
      (EVP_DecryptInit_ex(ACtx, nil, nil, @AKey[0], @AIV[0]) = 1);

  // The AAD goes through Update with no output buffer
  if Result and (Length(AAdditionalData) > 0) then
  begin
    if AForEncryption then
      Result := EVP_EncryptUpdate(ACtx, PByte(nil)^, LLen, AAdditionalData[0], Length(AAdditionalData)) = 1
    else
      Result := EVP_DecryptUpdate(ACtx, PByte(nil)^, LLen, AAdditionalData[0], Length(AAdditionalData)) = 1;
  end;
end;

{ TTaurusTLSAESGCMProvider }

function TTaurusTLSAESGCMProvider.Encrypt(const APlaintext, AKey, AIV, AAdditionalData: TBytes;
  out ATag: TBytes): TBytes;
var
  LCtx: PEVP_CIPHER_CTX;
  LLen, LTotal: TIdC_INT;
  LFinal: array[0..TAURUS_GCM_TAG_BYTES - 1] of Byte;
begin
  TTaurusTLSPem.LoadOpenSSL;
  TaurusGCMCipher(Length(AKey));
  if Length(AIV) <> TAURUS_GCM_IV_BYTES then
    raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSGCMIVLength, [Length(AIV)]);

  LCtx := EVP_CIPHER_CTX_new;
  if LCtx = nil then
    raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSGCMEncryptError, ['context']);
  try
    if not TaurusGCMInit(LCtx, True, AKey, AIV, AAdditionalData) then
      raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSGCMEncryptError, ['init']);

    SetLength(Result, Length(APlaintext));
    LTotal := 0;
    if Length(APlaintext) > 0 then
    begin
      if EVP_EncryptUpdate(LCtx, Result[0], LLen, APlaintext[0], Length(APlaintext)) <> 1 then
        raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSGCMEncryptError, ['update']);
      LTotal := LLen;
    end;

    // GCM is a stream mode: Final writes nothing, but wants a buffer anyway
    if EVP_EncryptFinal_ex(LCtx, LFinal[0], LLen) <> 1 then
      raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSGCMEncryptError, ['final']);
    SetLength(Result, LTotal + LLen);

    SetLength(ATag, TAURUS_GCM_TAG_BYTES);
    if EVP_CIPHER_CTX_ctrl(LCtx, EVP_CTRL_GCM_GET_TAG, TAURUS_GCM_TAG_BYTES, @ATag[0]) <> 1 then
      raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSGCMEncryptError, ['tag']);
  finally
    EVP_CIPHER_CTX_free(LCtx);
  end;
end;

function TTaurusTLSAESGCMProvider.Decrypt(const ACiphertext, AKey, AIV, AAdditionalData,
  ATag: TBytes): TBytes;
var
  LCtx: PEVP_CIPHER_CTX;
  LTag, LOutput: TBytes;
  LLen, LTotal: TIdC_INT;
  LFinal: array[0..TAURUS_GCM_TAG_BYTES - 1] of Byte;
  LOk: Boolean;
begin
  TTaurusTLSPem.LoadOpenSSL;
  TaurusGCMCipher(Length(AKey));
  if Length(AIV) <> TAURUS_GCM_IV_BYTES then
    raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSGCMIVLength, [Length(AIV)]);
  if Length(ATag) <> TAURUS_GCM_TAG_BYTES then
    raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSGCMTagLength, [Length(ATag)]);

  LCtx := EVP_CIPHER_CTX_new;
  if LCtx = nil then
    raise EJOSECryptoException.Create(SJOSETaurusTLSGCMDecryptFailed);
  try
    SetLength(LOutput, Length(ACiphertext));
    LTotal := 0;

    LOk := TaurusGCMInit(LCtx, False, AKey, AIV, AAdditionalData);
    if LOk and (Length(ACiphertext) > 0) then
    begin
      LOk := EVP_DecryptUpdate(LCtx, LOutput[0], LLen, ACiphertext[0], Length(ACiphertext)) = 1;
      LTotal := LLen;
    end;

    // The expected tag, set before Final, which is where it is checked
    LTag := Copy(ATag);
    LOk := LOk and (EVP_CIPHER_CTX_ctrl(LCtx, EVP_CTRL_GCM_SET_TAG, TAURUS_GCM_TAG_BYTES, @LTag[0]) = 1);
    // Declared by TaurusTLS with a PEVP_MD_CTX parameter: it is the cipher context
    LOk := LOk and (EVP_DecryptFinal_ex(PEVP_MD_CTX(LCtx), LFinal[0], LLen) > 0);

    // Update has already written plaintext: none of it may survive a failure
    if not LOk then
    begin
      if Length(LOutput) > 0 then
        FillChar(LOutput[0], Length(LOutput), 0);
      raise EJOSECryptoException.Create(SJOSETaurusTLSGCMDecryptFailed);
    end;

    SetLength(LOutput, LTotal + LLen);
    Result := LOutput;
  finally
    EVP_CIPHER_CTX_free(LCtx);
  end;
end;

{ AES-CBC }

const
  TAURUS_CBC_IV_BYTES = 16;
  TAURUS_AES_BLOCK_BYTES = 16;

function TaurusCBCCipher(AKeyLength: Integer): PEVP_CIPHER;
begin
  case AKeyLength of
    16: Result := EVP_aes_128_cbc;
    24: Result := EVP_aes_192_cbc;
    32: Result := EVP_aes_256_cbc;
  else
    raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSCBCKeyLength, [AKeyLength]);
  end;
end;

// One AES-CBC pass with PKCS#7 padding (OpenSSL's default). Returns False on
// any failure; on decryption the output written so far is wiped
function TaurusCBCProcess(AForEncryption: Boolean; const AInput, AKey, AIV: TBytes;
  out AOutput: TBytes): Boolean;
var
  LCtx: PEVP_CIPHER_CTX;
  LCipher: PEVP_CIPHER;
  LLen, LTotal: TIdC_INT;
begin
  LCipher := TaurusCBCCipher(Length(AKey));
  if Length(AIV) <> TAURUS_CBC_IV_BYTES then
    raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSCBCIVLength, [Length(AIV)]);

  // Room for the input plus one padding block
  SetLength(AOutput, Length(AInput) + TAURUS_AES_BLOCK_BYTES);
  LTotal := 0;
  LLen := 0;

  LCtx := EVP_CIPHER_CTX_new;
  if LCtx = nil then
    Exit(False);
  try
    if AForEncryption then
      Result := EVP_EncryptInit_ex(LCtx, LCipher, nil, @AKey[0], @AIV[0]) = 1
    else
      Result := EVP_DecryptInit_ex(LCtx, LCipher, nil, @AKey[0], @AIV[0]) = 1;

    if Result and (Length(AInput) > 0) then
    begin
      if AForEncryption then
        Result := EVP_EncryptUpdate(LCtx, AOutput[0], LLen, AInput[0], Length(AInput)) = 1
      else
        Result := EVP_DecryptUpdate(LCtx, AOutput[0], LLen, AInput[0], Length(AInput)) = 1;
      LTotal := LLen;
    end;

    if Result then
    begin
      // Final writes the padding block (encryption) or checks it (decryption).
      // AOutput has room for the whole input plus one block, and Update writes
      // at most the input length, so AOutput[LTotal] is always in range
      LLen := 0;
      if AForEncryption then
        Result := EVP_EncryptFinal_ex(LCtx, AOutput[LTotal], LLen) = 1
      else
        Result := EVP_DecryptFinal_ex(PEVP_MD_CTX(LCtx), AOutput[LTotal], LLen) > 0;
      Inc(LTotal, LLen);
    end;
  finally
    EVP_CIPHER_CTX_free(LCtx);
  end;

  if Result then
    SetLength(AOutput, LTotal)
  else
  begin
    if Length(AOutput) > 0 then
      FillChar(AOutput[0], Length(AOutput), 0);
    AOutput := nil;
  end;
end;

{ TTaurusTLSAESCBCProvider }

function TTaurusTLSAESCBCProvider.Encrypt(const APlaintext, AKey, AIV: TBytes): TBytes;
begin
  TTaurusTLSPem.LoadOpenSSL;
  if not TaurusCBCProcess(True, APlaintext, AKey, AIV, Result) then
    raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSCBCEncryptError, ['encrypt']);
end;

function TTaurusTLSAESCBCProvider.Decrypt(const ACiphertext, AKey, AIV: TBytes): TBytes;
begin
  TTaurusTLSPem.LoadOpenSSL;
  // Bad padding, a length that is not a multiple of the block: one message
  if not TaurusCBCProcess(False, ACiphertext, AKey, AIV, Result) then
    raise EJOSECryptoException.Create(SJOSETaurusTLSCBCDecryptFailed);
end;

{ RSAES-OAEP }

function BytesStartWith(const ABuf, APrefix: TBytes): Boolean;
begin
  Result := (Length(ABuf) >= Length(APrefix)) and (Length(APrefix) > 0) and
    CompareMem(@ABuf[0], @APrefix[0], Length(APrefix));
end;

// EVP_PKEY_OP_ENCRYPT or EVP_PKEY_OP_DECRYPT, for the OpenSSL actually loaded.
// TaurusTLS declares the 1.x values (1 shl 8, 1 shl 9). OpenSSL 3.0 added
// EVP_PKEY_OP_FROMDATA as 1 shl 3 and moved every later operation up one bit,
// so there they are 1 shl 9 and 1 shl 10. With the 1.x mask a decryption
// context fails the operation check ("command not supported") while an
// encryption context happens to pass it
function TaurusCryptOperations: Integer;
const
  OPENSSL_3_VERSION_NUMBER = $30000000;
begin
  if OpenSSL_version_num >= OPENSSL_3_VERSION_NUMBER then
    Result := (1 shl 9) or (1 shl 10)
  else
    Result := EVP_PKEY_OP_TYPE_CRYPT;
end;

// Padding OAEP, with the OAEP digest and the MGF1 digest both ADigest
// (RFC 7518 par. 4.3). The EVP_PKEY_CTX_set_rsa_* helpers are macros in
// OpenSSL 1.x and are not declared by TaurusTLS, so the controls they wrap
// are sent directly
function TaurusConfigureOAEP(ACtx: PEVP_PKEY_CTX; ADigest: TJOSEOAEPDigest): Boolean;
var
  LMd: PEVP_MD;
  LCrypt: Integer;
begin
  case ADigest of
    TJOSEOAEPDigest.SHA1: LMd := EVP_sha1;
    TJOSEOAEPDigest.SHA256: LMd := EVP_sha256;
  else
    Exit(False);
  end;

  LCrypt := TaurusCryptOperations;
  Result :=
    (EVP_PKEY_CTX_ctrl(ACtx, EVP_PKEY_RSA, -1, EVP_PKEY_CTRL_RSA_PADDING, RSA_PKCS1_OAEP_PADDING, nil) > 0) and
    (EVP_PKEY_CTX_ctrl(ACtx, EVP_PKEY_RSA, LCrypt, EVP_PKEY_CTRL_RSA_OAEP_MD, 0, LMd) > 0) and
    (EVP_PKEY_CTX_ctrl(ACtx, EVP_PKEY_RSA, LCrypt, EVP_PKEY_CTRL_RSA_MGF1_MD, 0, LMd) > 0);
end;

// EVP_PKEY_encrypt/EVP_PKEY_decrypt as OpenSSL declares them. TaurusTLS 1.1.0.55 changed its
// declaration of the output buffer from an untyped var to PByte (issue #109); both pass a pointer, so
// calling through this type compiles and works with TaurusTLS releases before and after the change
type
  TTaurusEVPPKEYCrypt = function(ctx: PEVP_PKEY_CTX; out_: PByte; var outlen: TIdC_SIZET; in_: PByte;
    inlen: TIdC_SIZET): TIdC_INT; cdecl;

function TaurusPKEYEncrypt(ACtx: PEVP_PKEY_CTX; AOut: PByte; var AOutLen: TIdC_SIZET; AIn: PByte;
  AInLen: TIdC_SIZET): TIdC_INT;
begin
  Result := TTaurusEVPPKEYCrypt(@EVP_PKEY_encrypt)(ACtx, AOut, AOutLen, AIn, AInLen);
end;

function TaurusPKEYDecrypt(ACtx: PEVP_PKEY_CTX; AOut: PByte; var AOutLen: TIdC_SIZET; AIn: PByte;
  AInLen: TIdC_SIZET): TIdC_INT;
begin
  Result := TTaurusEVPPKEYCrypt(@EVP_PKEY_decrypt)(ACtx, AOut, AOutLen, AIn, AInLen);
end;

{ TTaurusTLSRSAEncryptionProvider }

constructor TTaurusTLSRSAEncryptionProvider.Create(const ACertificate: IJOSECertificateProvider);
begin
  inherited Create;
  FCertificate := ACertificate;
end;

function TTaurusTLSRSAEncryptionProvider.LoadPublicKey(const AKey: TBytes): Pointer;
var
  LPem: TBytes;
  LBio: PBIO;
  LRsa: PRSA;
begin
  // An X.509 certificate is read as a container for the public key
  LPem := TTaurusTLSPem.PublicKeyPemBytesFromKeyOrCert(AKey, FCertificate);

  LBio := NewBIOFromBytes(LPem);
  try
    if BytesStartWith(LPem, TTaurusTLSPem.PEM_PUBKEY_PKCS1) then
    begin
      // "BEGIN RSA PUBLIC KEY" (PKCS#1) has no EVP_PKEY reader: wrap the RSA
      LRsa := PEM_read_bio_RSAPublicKey(LBio, nil, nil, nil);
      if LRsa = nil then
        raise EJOSECryptoException.Create(SJOSETaurusTLSOAEPLoadPublicKeyError);
      try
        Result := EVP_PKEY_new;
        if (Result <> nil) and (EVP_PKEY_set1_RSA(Result, LRsa) <> 1) then
        begin
          EVP_PKEY_free(Result);
          Result := nil;
        end;
      finally
        RSA_free(LRsa);
      end;
    end
    else
      Result := PEM_read_bio_PUBKEY(LBio, nil, nil, nil);
  finally
    BIO_free(LBio);
  end;

  if Result = nil then
    raise EJOSECryptoException.Create(SJOSETaurusTLSOAEPLoadPublicKeyError);

  if EVP_PKEY_base_id(Result) <> EVP_PKEY_RSA then
  begin
    EVP_PKEY_free(Result);
    raise EJOSECryptoException.Create(SJOSETaurusTLSOAEPKeyNotRSA);
  end;
end;

function TTaurusTLSRSAEncryptionProvider.LoadPrivateKey(const AKey: TBytes): Pointer;
var
  LBio: PBIO;
begin
  // PEM_read_bio_PrivateKey reads both PKCS#1 and PKCS#8
  LBio := NewBIOFromBytes(AKey);
  try
    Result := PEM_read_bio_PrivateKey(LBio, nil, nil, nil);
  finally
    BIO_free(LBio);
  end;

  if Result = nil then
    raise EJOSECryptoException.Create(SJOSETaurusTLSOAEPLoadPrivateKeyError);

  if EVP_PKEY_base_id(Result) <> EVP_PKEY_RSA then
  begin
    EVP_PKEY_free(Result);
    raise EJOSECryptoException.Create(SJOSETaurusTLSOAEPKeyNotRSA);
  end;
end;

function TTaurusTLSRSAEncryptionProvider.PublicKeyBits(const APublicKey: TBytes): Integer;
var
  LKey: PEVP_PKEY;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LKey := LoadPublicKey(APublicKey);
  try
    Result := EVP_PKEY_bits(LKey);
  finally
    EVP_PKEY_free(LKey);
  end;
end;

function TTaurusTLSRSAEncryptionProvider.PrivateKeyBits(const APrivateKey: TBytes): Integer;
var
  LKey: PEVP_PKEY;
begin
  TTaurusTLSPem.LoadOpenSSL;

  LKey := LoadPrivateKey(APrivateKey);
  try
    Result := EVP_PKEY_bits(LKey);
  finally
    EVP_PKEY_free(LKey);
  end;
end;

function TTaurusTLSRSAEncryptionProvider.Encrypt(const APlaintext, APublicKey: TBytes;
  ADigest: TJOSEOAEPDigest): TBytes;
var
  LKey: PEVP_PKEY;
  LCtx: PEVP_PKEY_CTX;
  LOutLen: TIdC_SIZET;
begin
  TTaurusTLSPem.LoadOpenSSL;
  if Length(APlaintext) = 0 then
    raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSOAEPEncryptError, ['empty plaintext']);

  LKey := LoadPublicKey(APublicKey);
  try
    LCtx := EVP_PKEY_CTX_new(LKey, nil);
    if LCtx = nil then
      raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSOAEPEncryptError, ['context']);
    try
      if (EVP_PKEY_encrypt_init(LCtx) <= 0) or not TaurusConfigureOAEP(LCtx, ADigest) then
        raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSOAEPEncryptError, ['init']);

      SetLength(Result, EVP_PKEY_size(LKey));
      LOutLen := Length(Result);
      if TaurusPKEYEncrypt(LCtx, @Result[0], LOutLen, @APlaintext[0], Length(APlaintext)) <= 0 then
        raise EJOSECryptoException.CreateFmt(SJOSETaurusTLSOAEPEncryptError, ['encrypt']);
      SetLength(Result, LOutLen);
    finally
      EVP_PKEY_CTX_free(LCtx);
    end;
  finally
    EVP_PKEY_free(LKey);
  end;
end;

function TTaurusTLSRSAEncryptionProvider.Decrypt(const ACiphertext, APrivateKey: TBytes;
  ADigest: TJOSEOAEPDigest): TBytes;
var
  LKey: PEVP_PKEY;
  LCtx: PEVP_PKEY_CTX;
  LOutput: TBytes;
  LOutLen: TIdC_SIZET;
  LOk: Boolean;
begin
  TTaurusTLSPem.LoadOpenSSL;

  // Key errors keep their message: the key is the caller's configuration
  LKey := LoadPrivateKey(APrivateKey);
  try
    LCtx := EVP_PKEY_CTX_new(LKey, nil);
    if LCtx = nil then
      raise EJOSECryptoException.Create(SJOSETaurusTLSOAEPDecryptFailed);
    try
      SetLength(LOutput, EVP_PKEY_size(LKey));
      LOutLen := Length(LOutput);

      LOk := (Length(ACiphertext) > 0) and (EVP_PKEY_decrypt_init(LCtx) > 0) and
        TaurusConfigureOAEP(LCtx, ADigest) and
        (TaurusPKEYDecrypt(LCtx, @LOutput[0], LOutLen, @ACiphertext[0], Length(ACiphertext)) > 0);

      // One message for every failure (bad padding, wrong length, wrong key)
      if not LOk then
        raise EJOSECryptoException.Create(SJOSETaurusTLSOAEPDecryptFailed);

      SetLength(LOutput, LOutLen);
      Result := LOutput;
    finally
      EVP_PKEY_CTX_free(LCtx);
    end;
  finally
    EVP_PKEY_free(LKey);
  end;
end;

{$ENDIF}

{ TJOSETaurusTLSProviders }

class procedure TJOSETaurusTLSProviders.Register;
{$IFDEF RSA_SIGNING}
var
  LCert: IJOSECertificateProvider;
{$ENDIF}
begin
  TJOSEProviders.Base64 := TDefaultBase64Provider.Create;
  TJOSEProviders.HMAC := TDefaultHmacProvider.Create;
{$IFDEF RSA_SIGNING}
  LCert := TTaurusTLSCertificateProvider.Create;
  TJOSEProviders.Certificate := LCert;
  TJOSEProviders.RSA := TTaurusTLSRSAProvider.Create(LCert);
  TJOSEProviders.ECDSA := TTaurusTLSECDSAProvider.Create(LCert);
  TJOSEProviders.RSAKeyMaterial := TTaurusTLSRSAKeyMaterialProvider.Create;
  TJOSEProviders.ECKeyMaterial := TTaurusTLSECKeyMaterialProvider.Create;
  TJOSEProviders.AESGCM := TTaurusTLSAESGCMProvider.Create;
  TJOSEProviders.AESCBC := TTaurusTLSAESCBCProvider.Create;
  TJOSEProviders.RSAEncryption := TTaurusTLSRSAEncryptionProvider.Create(LCert);
{$ELSE}
  // No OpenSSL on this target: cleared rather than left alone, so that
  // registering over another stack cannot keep that stack's providers
  TJOSEProviders.AESGCM := nil;
  TJOSEProviders.AESCBC := nil;
{$ENDIF}
end;

class procedure TJOSETaurusTLSProviders.Unregister;
begin
  TJOSEProviders.Base64 := nil;
  TJOSEProviders.HMAC := nil;
{$IFDEF RSA_SIGNING}
  TJOSEProviders.Certificate := nil;
  TJOSEProviders.RSA := nil;
  TJOSEProviders.ECDSA := nil;
  TJOSEProviders.RSAKeyMaterial := nil;
  TJOSEProviders.ECKeyMaterial := nil;
{$ENDIF}
  TJOSEProviders.AESGCM := nil;
  TJOSEProviders.AESCBC := nil;
{$IFDEF RSA_SIGNING}
  TJOSEProviders.RSAEncryption := nil;
{$ENDIF}
end;

end.
