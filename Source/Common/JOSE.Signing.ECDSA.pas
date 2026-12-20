{******************************************************************************}
{                                                                              }
{  Delphi JOSE-JWT Library                                                     }
{  Copyright (c) 2015 Paolo Rossi                                              }
{  https://github.com/paolo-rossi/delphi-jose-jwt                              }
{                                                                              }
{  Licensed under the MIT license                                              }
{                                                                              }
{******************************************************************************}

unit JOSE.Signing.ECDSA;

{$I ..\JOSE.inc}

interface

{$IFDEF RSA_SIGNING}

uses
  System.SysUtils,
  JOSE.Crypto.Algorithms,
  JOSE.Signing.Base;

type
  TECDSAAlgorithm = JOSE.Crypto.Algorithms.TECDSAAlgorithm;
  TECDSAAlgorithmHelper = JOSE.Crypto.Algorithms.TECDSAAlgorithmHelper;

  TECDSA = class(TSigningBase)
  public
    class function Sign(const AInput, APrivateKey: TBytes; AAlg: TECDSAAlgorithm): TBytes;
    class function Verify(const AInput, ASignature, APublicKey: TBytes; AAlg: TECDSAAlgorithm): Boolean;
    /// <summary>
    ///   Verifies against the public key carried by ACertificate. The
    ///   certificate is only a key container: its chain, validity dates,
    ///   revocation status and key usage are not checked
    /// </summary>
    class function VerifyWithCertificate(const AInput, ASignature, ACertificate: TBytes; AAlg: TECDSAAlgorithm): Boolean;

    class function VerifyPublicKey(const AKey: TBytes): Boolean;
    class function VerifyPrivateKey(const AKey: TBytes): Boolean;

    /// <summary>
    ///   Reads the components of AKey (a PEM public or private key, or an X.509 certificate carrying
    ///   the public one) into AMaterial. Returns False, leaving AMaterial empty, when the registered
    ///   stack has no EC key-material capability (TJOSEProviders.ECKeyMaterial is optional). Raises
    ///   whatever the provider raises for an unreadable key or a curve JOSE does not support
    /// </summary>
    class function ReadKeyMaterial(const AKey: TBytes; out AMaterial: TJOSEECKeyMaterial): Boolean;
  end;

{$ENDIF}

implementation

{$IFDEF RSA_SIGNING}

uses
  JOSE.Providers;

{ TECDSA }

class function TECDSA.ReadKeyMaterial(const AKey: TBytes; out AMaterial: TJOSEECKeyMaterial): Boolean;
const
  PEM_CERTIFICATE_MARKER = '-----BEGIN CERTIFICATE-----';
var
  LKey: TBytes;
begin
  AMaterial := Default(TJOSEECKeyMaterial);
  if not TJOSEProviders.HasECKeyMaterial then
    Exit(False);

  if Pos(PEM_CERTIFICATE_MARKER, TEncoding.ANSI.GetString(AKey)) > 0 then
    LKey := TJOSEProviders.Certificate.PublicKeyFromCertificate(AKey)
  else
    LKey := AKey;

  AMaterial := TJOSEProviders.ECKeyMaterial.ImportPEM(LKey);
  Result := True;
end;

class function TECDSA.Sign(const AInput, APrivateKey: TBytes; AAlg: TECDSAAlgorithm): TBytes;
begin
  Result := TJOSEProviders.ECDSA.Sign(AInput, APrivateKey, AAlg);
end;

class function TECDSA.Verify(const AInput, ASignature, APublicKey: TBytes; AAlg: TECDSAAlgorithm): Boolean;
begin
  Result := TJOSEProviders.ECDSA.Verify(AInput, ASignature, APublicKey, AAlg);
end;

class function TECDSA.VerifyPrivateKey(const AKey: TBytes): Boolean;
begin
  Result := TJOSEProviders.ECDSA.VerifyPrivateKey(AKey);
end;

class function TECDSA.VerifyPublicKey(const AKey: TBytes): Boolean;
begin
  Result := TJOSEProviders.ECDSA.VerifyPublicKey(AKey);
end;

class function TECDSA.VerifyWithCertificate(const AInput, ASignature, ACertificate: TBytes; AAlg: TECDSAAlgorithm): Boolean;
begin
  Result := TJOSEProviders.ECDSA.VerifyWithCertificate(AInput, ASignature, ACertificate, AAlg);
end;

{$ENDIF}

end.
