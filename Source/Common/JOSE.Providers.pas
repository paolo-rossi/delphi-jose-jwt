{******************************************************************************}
{                                                                              }
{  Delphi JOSE-JWT Library                                                     }
{  Copyright (c) 2015 Paolo Rossi                                              }
{  https://github.com/paolo-rossi/delphi-jose-jwt                              }
{                                                                              }
{  Licensed under the MIT license                                              }
{                                                                              }
{******************************************************************************}

unit JOSE.Providers;

{$I ..\JOSE.inc}

interface

uses
  System.SysUtils,
  JOSE.Providers.Interfaces;

type
  /// <summary>Raised when a global provider slot is nil (e.g. after <c>UnregisterProvider</c>).</summary>
  EJOSEProvidersNotRegistered = class(Exception);

  /// <summary>
  ///   Global crypto/encoding providers. Default stack is registered from <c>initialization</c>;
  ///   call <c>TJOSEProviders.RegisterProvider</c> again if you use <c>UnregisterProvider</c>.
  /// </summary>
  /// <remarks>
  ///   Threading model: registering a stack is a startup operation. The slots
  ///   are read on every signing and verification without locking - which is
  ///   what keeps those paths cheap - so swapping a provider while other
  ///   threads are working is not supported and can hand a worker a half
  ///   swapped stack (say a CryptoLib certificate provider next to the default
  ///   RSA one). Registration itself is serialized, so two threads racing to
  ///   install different stacks cannot interleave their slots, but the winner
  ///   is whichever finishes last. Register once, before starting workers.
  /// </remarks>
  TJOSEProviders = class
  private
    class var FLock: TObject;
    class var FBase64: IJOSEBase64Provider;
    class var FHMAC: IJOSEHmacProvider;
    class var FAESGCM: IJOSEAESGCMProvider;
    class var FAESCBC: IJOSEAESCBCProvider;
{$IFDEF RSA_SIGNING}
    class var FCertificate: IJOSECertificateProvider;
    class var FRSA: IJOSESignerRSA;
    class var FECDSA: IJOSESignerECDSA;
    class var FRSAKeyMaterial: IJOSERSAKeyMaterialProvider;
    class var FECKeyMaterial: IJOSEECKeyMaterialProvider;
    class var FRSAEncryption: IJOSERSAEncryptionProvider;
{$ENDIF}
    class procedure RequireBase64; static;
    class procedure RequireHMAC; static;
    class procedure RequireAESGCM; static;
    class procedure RequireAESCBC; static;
{$IFDEF RSA_SIGNING}
    class procedure RequireSigningStack; static;
    class procedure RequireRSAKeyMaterial; static;
    class procedure RequireECKeyMaterial; static;
    class procedure RequireRSAEncryption; static;
{$ENDIF}
    class function GetBase64: IJOSEBase64Provider; static;
    class function GetHMAC: IJOSEHmacProvider; static;
    class procedure SetBase64(const AValue: IJOSEBase64Provider); static;
    class procedure SetHMAC(const AValue: IJOSEHmacProvider); static;
    class function GetAESGCM: IJOSEAESGCMProvider; static;
    class procedure SetAESGCM(const AValue: IJOSEAESGCMProvider); static;
    class function GetAESCBC: IJOSEAESCBCProvider; static;
    class procedure SetAESCBC(const AValue: IJOSEAESCBCProvider); static;
{$IFDEF RSA_SIGNING}
    class function GetCertificate: IJOSECertificateProvider; static;
    class function GetRSA: IJOSESignerRSA; static;
    class function GetECDSA: IJOSESignerECDSA; static;
    class procedure SetCertificate(const AValue: IJOSECertificateProvider); static;
    class procedure SetRSA(const AValue: IJOSESignerRSA); static;
    class procedure SetECDSA(const AValue: IJOSESignerECDSA); static;
    class function GetRSAKeyMaterial: IJOSERSAKeyMaterialProvider; static;
    class function GetECKeyMaterial: IJOSEECKeyMaterialProvider; static;
    class procedure SetRSAKeyMaterial(const AValue: IJOSERSAKeyMaterialProvider); static;
    class procedure SetECKeyMaterial(const AValue: IJOSEECKeyMaterialProvider); static;
    class function GetRSAEncryption: IJOSERSAEncryptionProvider; static;
    class procedure SetRSAEncryption(const AValue: IJOSERSAEncryptionProvider); static;
{$ENDIF}
  public
    /// <summary>Delegates to <c>TJOSEDefaultProviders.Register</c>.</summary>
    class procedure RegisterProvider; static;
    /// <summary>Delegates to <c>TJOSEDefaultProviders.Unregister</c>.</summary>
    class procedure UnregisterProvider; static;
    class property Base64: IJOSEBase64Provider read GetBase64 write SetBase64;
    class property HMAC: IJOSEHmacProvider read GetHMAC write SetHMAC;
    /// <summary>Optional capability: AES-GCM, for JWE content encryption. A stack without it
    ///   still signs and verifies; only JWE needs it.</summary>
    class property AESGCM: IJOSEAESGCMProvider read GetAESGCM write SetAESGCM;
    /// <summary>True when the registered stack provides AES-GCM. Never raises</summary>
    class function HasAESGCM: Boolean; static;
    /// <summary>Optional capability: AES-CBC, for the JWE A*CBC-HS* content encryption. See
    ///   <c>AESGCM</c>.</summary>
    class property AESCBC: IJOSEAESCBCProvider read GetAESCBC write SetAESCBC;
    /// <summary>True when the registered stack provides AES-CBC. Never raises</summary>
    class function HasAESCBC: Boolean; static;
{$IFDEF RSA_SIGNING}
    class property Certificate: IJOSECertificateProvider read GetCertificate write SetCertificate;
    class property RSA: IJOSESignerRSA read GetRSA write SetRSA;
    class property ECDSA: IJOSESignerECDSA read GetECDSA write SetECDSA;
    /// <summary>Optional capability: raw RSA key import/export (JWK PEM support). Not required by
    ///   ordinary RSA signing/verification or by JWE key management (RSA-OAEP asks the
    ///   <c>RSAEncryption</c> provider for the key size), so registering a provider stack without it
    ///   (e.g. a CryptoLib-only stack) does not affect <c>RSA</c>/<c>ECDSA</c>/<c>Certificate</c>
    ///   or JWE.</summary>
    class property RSAKeyMaterial: IJOSERSAKeyMaterialProvider read GetRSAKeyMaterial write SetRSAKeyMaterial;
    /// <summary>True when the registered stack provides RSA key import/export. Never raises</summary>
    class function HasRSAKeyMaterial: Boolean; static;
    /// <summary>Optional capability: raw EC key import/export (JWK PEM support). See <c>RSAKeyMaterial</c>.</summary>
    class property ECKeyMaterial: IJOSEECKeyMaterialProvider read GetECKeyMaterial write SetECKeyMaterial;
    /// <summary>
    ///   True when the registered stack provides EC key import/export. Never raises
    /// </summary>
    class function HasECKeyMaterial: Boolean; static;
    /// <summary>Optional capability: RSAES-OAEP, for JWE key management. See <c>AESGCM</c>.</summary>
    class property RSAEncryption: IJOSERSAEncryptionProvider read GetRSAEncryption write SetRSAEncryption;
    /// <summary>True when the registered stack provides RSAES-OAEP. Never raises</summary>
    class function HasRSAEncryption: Boolean; static;
{$ENDIF}
  end;

implementation

uses
  JOSE.Providers.Default;

resourcestring
  SJOSEProvidersNotRegistered = 'JOSE global providers are not registered. ' +
    'Call TJOSEProviders.RegisterProvider, TJOSECryptoLibProviders.Register or TJOSETaurusTLSProviders.Register.';
  SJOSEProviderCapabilityMissing = 'The registered JOSE provider stack does not support this operation ' +
    '(JWE encryption or decryption). Register a stack that implements it.';

{ TJOSEProviders }

class procedure TJOSEProviders.RequireBase64;
begin
  if FBase64 = nil then
    raise EJOSEProvidersNotRegistered.Create(SJOSEProvidersNotRegistered);
end;

class procedure TJOSEProviders.RequireHMAC;
begin
  if FHMAC = nil then
    raise EJOSEProvidersNotRegistered.Create(SJOSEProvidersNotRegistered);
end;

class procedure TJOSEProviders.RequireAESGCM;
begin
  if FAESGCM = nil then
    raise EJOSEProvidersNotRegistered.Create(SJOSEProviderCapabilityMissing);
end;

class function TJOSEProviders.GetAESGCM: IJOSEAESGCMProvider;
begin
  RequireAESGCM;
  Result := FAESGCM;
end;

class procedure TJOSEProviders.SetAESGCM(const AValue: IJOSEAESGCMProvider);
begin
  FAESGCM := AValue;
end;

class function TJOSEProviders.HasAESGCM: Boolean;
begin
  Result := FAESGCM <> nil;
end;

class procedure TJOSEProviders.RequireAESCBC;
begin
  if FAESCBC = nil then
    raise EJOSEProvidersNotRegistered.Create(SJOSEProviderCapabilityMissing);
end;

class function TJOSEProviders.GetAESCBC: IJOSEAESCBCProvider;
begin
  RequireAESCBC;
  Result := FAESCBC;
end;

class procedure TJOSEProviders.SetAESCBC(const AValue: IJOSEAESCBCProvider);
begin
  FAESCBC := AValue;
end;

class function TJOSEProviders.HasAESCBC: Boolean;
begin
  Result := FAESCBC <> nil;
end;

class function TJOSEProviders.GetBase64: IJOSEBase64Provider;
begin
  RequireBase64;
  Result := FBase64;
end;

class function TJOSEProviders.GetHMAC: IJOSEHmacProvider;
begin
  RequireHMAC;
  Result := FHMAC;
end;

class procedure TJOSEProviders.SetBase64(const AValue: IJOSEBase64Provider);
begin
  FBase64 := AValue;
end;

class procedure TJOSEProviders.SetHMAC(const AValue: IJOSEHmacProvider);
begin
  FHMAC := AValue;
end;

class procedure TJOSEProviders.RegisterProvider;
begin
  // Serialized so that two stacks being installed at once cannot end up
  // interleaved slot by slot. It does not make swapping safe for readers
  TMonitor.Enter(FLock);
  try
    TJOSEDefaultProviders.Register;
  finally
    TMonitor.Exit(FLock);
  end;
end;

class procedure TJOSEProviders.UnregisterProvider;
begin
  TMonitor.Enter(FLock);
  try
    TJOSEDefaultProviders.Unregister;
  finally
    TMonitor.Exit(FLock);
  end;
end;

{$IFDEF RSA_SIGNING}

class procedure TJOSEProviders.RequireSigningStack;
begin
  if FCertificate = nil then
    raise EJOSEProvidersNotRegistered.Create(SJOSEProvidersNotRegistered);
  if FRSA = nil then
    raise EJOSEProvidersNotRegistered.Create(SJOSEProvidersNotRegistered);
  if FECDSA = nil then
    raise EJOSEProvidersNotRegistered.Create(SJOSEProvidersNotRegistered);
end;

class function TJOSEProviders.GetCertificate: IJOSECertificateProvider;
begin
  RequireSigningStack;
  Result := FCertificate;
end;

class function TJOSEProviders.GetRSA: IJOSESignerRSA;
begin
  RequireSigningStack;
  Result := FRSA;
end;

class function TJOSEProviders.GetECDSA: IJOSESignerECDSA;
begin
  RequireSigningStack;
  Result := FECDSA;
end;

class procedure TJOSEProviders.SetCertificate(const AValue: IJOSECertificateProvider);
begin
  FCertificate := AValue;

  // Both signers capture the certificate provider at construction (they use it
  // to accept a certificate where a public key is expected), so both go stale
  // when it changes. Only RSA used to be invalidated, which left ECDSA quietly
  // using the previous one. Every stack registers Certificate before RSA and
  // ECDSA, so a normal registration re-fills these two lines later
  FRSA := nil;
  FECDSA := nil;
end;

class procedure TJOSEProviders.SetRSA(const AValue: IJOSESignerRSA);
begin
  FRSA := AValue;
end;

class procedure TJOSEProviders.SetECDSA(const AValue: IJOSESignerECDSA);
begin
  FECDSA := AValue;
end;

class procedure TJOSEProviders.RequireRSAKeyMaterial;
begin
  if FRSAKeyMaterial = nil then
    raise EJOSEProvidersNotRegistered.Create(SJOSEProvidersNotRegistered);
end;

class procedure TJOSEProviders.RequireECKeyMaterial;
begin
  if FECKeyMaterial = nil then
    raise EJOSEProvidersNotRegistered.Create(SJOSEProvidersNotRegistered);
end;

class function TJOSEProviders.GetRSAKeyMaterial: IJOSERSAKeyMaterialProvider;
begin
  RequireRSAKeyMaterial;
  Result := FRSAKeyMaterial;
end;

class function TJOSEProviders.GetECKeyMaterial: IJOSEECKeyMaterialProvider;
begin
  RequireECKeyMaterial;
  Result := FECKeyMaterial;
end;

class procedure TJOSEProviders.SetRSAKeyMaterial(const AValue: IJOSERSAKeyMaterialProvider);
begin
  FRSAKeyMaterial := AValue;
end;

class procedure TJOSEProviders.SetECKeyMaterial(const AValue: IJOSEECKeyMaterialProvider);
begin
  FECKeyMaterial := AValue;
end;

class procedure TJOSEProviders.RequireRSAEncryption;
begin
  if FRSAEncryption = nil then
    raise EJOSEProvidersNotRegistered.Create(SJOSEProviderCapabilityMissing);
end;

class function TJOSEProviders.GetRSAEncryption: IJOSERSAEncryptionProvider;
begin
  RequireRSAEncryption;
  Result := FRSAEncryption;
end;

class procedure TJOSEProviders.SetRSAEncryption(const AValue: IJOSERSAEncryptionProvider);
begin
  FRSAEncryption := AValue;
end;

class function TJOSEProviders.HasRSAEncryption: Boolean;
begin
  Result := FRSAEncryption <> nil;
end;

class function TJOSEProviders.HasRSAKeyMaterial: Boolean;
begin
  Result := FRSAKeyMaterial <> nil;
end;

class function TJOSEProviders.HasECKeyMaterial: Boolean;
begin
  Result := FECKeyMaterial <> nil;
end;

{$ENDIF}

initialization
  TJOSEProviders.FLock := TObject.Create;
  TJOSEProviders.RegisterProvider;

finalization
  TJOSEProviders.FLock.Free;
  TJOSEProviders.FLock := nil;

end.
