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
///   JSON Web Key (JWK) RFC implementation
/// </summary>
/// <seealso href="https://tools.ietf.org/html/rfc7517">
///   JWK RFC Document
/// </seealso>
unit JOSE.Core.JWK;

{$I ..\JOSE.inc}

interface

{$SCOPEDENUMS ON}

uses
  System.SysUtils,
  System.Rtti,
  System.JSON,
  {$IF CompilerVersion >= 30}
  System.Hash,
  {$IFEND}
  System.Generics.Collections,
  JOSE.Types.Bytes,
  JOSE.Types.JSON,
  JOSE.Core.Base,
  JOSE.Core.JWA,
  JOSE.Encoding.Base64
  {$IFDEF RSA_SIGNING}
  , JOSE.Crypto.Algorithms, JOSE.Providers, JOSE.Providers.Interfaces
  {$ENDIF};

type
  TKeyType = (Symmetric, Asymmetric);

  /// <summary>
  ///   Base class for the Key in a JWS process
  /// </summary>
  TJWK = class(TJOSEBase)
  private
    FKey: TJOSEBytes;
  public
    constructor Create(AKey: TJOSEBytes); overload;
    property Key: TJOSEBytes read FKey write FKey;
  end;

  /// <summary>
  ///   KeyPair utility class (to move in a key management framework)
  /// </summary>
  TKeyPair = class
  private
    FPrivateKey: TJWK;
    FPublicKey: TJWK;
    FKeyType: TKeyType;
  public
    constructor Create; overload;
    constructor Create(const APublicKey, APrivateKey: TJOSEBytes); overload;
    destructor Destroy; override;

    function Clone: TKeyPair;

    procedure SetSymmetricKey(const ASecret: TJOSEBytes);
    procedure SetAsymmetricKeys(const APublicKey, APrivateKey: TJOSEBytes);

    property KeyType: TKeyType read FKeyType write FKeyType;
    property PrivateKey: TJWK read FPrivateKey write FPrivateKey;
    property PublicKey: TJWK read FPublicKey write FPublicKey;
  end;

  /// <summary>
  ///   Raised for a malformed or unusable JWK or JWKS.
  /// </summary>
  /// <remarks>
  ///   A key member that is not valid base64url (k, n, e, d, x, y, ...) raises this too, with
  ///   the decoder's own exception as <c>InnerException</c>: <c>EJOSEBase64Exception</c> under
  ///   strict decoding, or the provider's exception otherwise. Up to 4.0.2 the getters raised
  ///   <c>EJOSEBase64Exception</c> directly.
  /// </remarks>
  EJOSEJWKException = class(EJOSEException);

  /// <seealso href="https://tools.ietf.org/html/rfc7517#section-4.1">kty</seealso>
  TJOSEKeyType = (Oct, RSA, EC);
  TJOSEKeyTypeHelper = record helper for TJOSEKeyType
  private
    function GetAsString: string;
    procedure SetAsString(const AValue: string);
  public
    property AsString: string read GetAsString write SetAsString;
  end;

  /// <seealso href="https://tools.ietf.org/html/rfc7517#section-4.2">use</seealso>
  TJOSEKeyUse = (Unspecified, Signature, Encryption);
  TJOSEKeyUseHelper = record helper for TJOSEKeyUse
  private
    function GetAsString: string;
    procedure SetAsString(const AValue: string);
  public
    property AsString: string read GetAsString write SetAsString;
  end;

  /// <seealso href="https://tools.ietf.org/html/rfc7517#section-4.3">key_ops</seealso>
  TJOSEKeyOperation = (Sign, Verify, Encrypt, Decrypt, WrapKey, UnwrapKey, DeriveKey, DeriveBits);
  TJOSEKeyOperations = set of TJOSEKeyOperation;

  /// <seealso href="https://tools.ietf.org/html/rfc7518#section-6.2.1.1">crv</seealso>
  TJOSEEllipticCurve = (P256, P384, P521, secp256k1);
  TJOSEEllipticCurveHelper = record helper for TJOSEEllipticCurve
  private
    function GetAsString: string;
    procedure SetAsString(const AValue: string);
  public
    property AsString: string read GetAsString write SetAsString;
    {$IFDEF RSA_SIGNING}
    /// <summary>Maps to the Common-layer curve identifier used at the provider boundary.</summary>
    function ToECCurve: TECCurve;
    class function FromECCurve(ACurve: TECCurve): TJOSEEllipticCurve; static;
    {$ENDIF}
  end;

  /// <summary>
  ///   Full RFC 7517 JSON Web Key implementation: oct (symmetric), RSA and EC key types,
  ///   with (on RSA_SIGNING platforms) PEM import/export and a bridge to the legacy
  ///   <c>TKeyPair</c> consumed internally by <c>TJWS</c>/<c>TJOSE</c>/<c>TJOSEProducer</c>.
  /// </summary>
  TJSONWebKey = class(TJOSEBase)
  private
    procedure CheckRSAExponent;
    procedure CheckAlg(const AAlg, AEnc: string);
    procedure CheckKeyTypeFor(const AAlg: string);
    function GetStringMember(const AName: string): string;
    procedure SetStringMember(const AName, AValue: string);
    function GetBytesMember(const AName: string): TJOSEBytes;
    procedure SetBytesMember(const AName: string; const AValue: TJOSEBytes);
    function GetStringArrayMember(const AName: string): TArray<string>;
    procedure SetStringArrayMember(const AName: string; const AValue: TArray<string>);

    function GetKty: TJOSEKeyType;
    procedure SetKty(const AValue: TJOSEKeyType);
    function GetUse: TJOSEKeyUse;
    procedure SetUse(const AValue: TJOSEKeyUse);
    function GetKeyOps: TJOSEKeyOperations;
    procedure SetKeyOps(const AValue: TJOSEKeyOperations);
    function GetAlg: TJOSEAlgorithmId;
    procedure SetAlg(const AValue: TJOSEAlgorithmId);
    function GetKid: string;
    procedure SetKid(const AValue: string);
    function GetX5u: string;
    procedure SetX5u(const AValue: string);
    function GetX5c: TArray<string>;
    procedure SetX5c(const AValue: TArray<string>);
    function GetX5t: string;
    procedure SetX5t(const AValue: string);
    function GetX5tS256: string;
    procedure SetX5tS256(const AValue: string);

    function GetK: TJOSEBytes;
    procedure SetK(const AValue: TJOSEBytes);

    function GetN: TJOSEBytes;
    procedure SetN(const AValue: TJOSEBytes);
    function GetE: TJOSEBytes;
    procedure SetE(const AValue: TJOSEBytes);
    function GetD: TJOSEBytes;
    procedure SetD(const AValue: TJOSEBytes);
    function GetP: TJOSEBytes;
    procedure SetP(const AValue: TJOSEBytes);
    function GetQ: TJOSEBytes;
    procedure SetQ(const AValue: TJOSEBytes);
    function GetDP: TJOSEBytes;
    procedure SetDP(const AValue: TJOSEBytes);
    function GetDQ: TJOSEBytes;
    procedure SetDQ(const AValue: TJOSEBytes);
    function GetQI: TJOSEBytes;
    procedure SetQI(const AValue: TJOSEBytes);

    function GetCrv: TJOSEEllipticCurve;
    procedure SetCrv(const AValue: TJOSEEllipticCurve);
    function GetX: TJOSEBytes;
    procedure SetX(const AValue: TJOSEBytes);
    function GetY: TJOSEBytes;
    procedure SetY(const AValue: TJOSEBytes);

    function BuildCanonicalJSON: string;
    procedure CheckMember(const AValue: TJOSEBytes; const AName: string);
    procedure CopyPublicMetadataTo(ATarget: TJSONWebKey);
  public
    constructor CreateOct(const ASecret: TJOSEBytes);
    constructor CreateRSAPublic(const AModulus, AExponent: TJOSEBytes);
    constructor CreateRSAPrivate(const AModulus, AExponent, APrivateExponent, AP, AQ, ADP, ADQ, AQI: TJOSEBytes);
    constructor CreateECPublic(ACurve: TJOSEEllipticCurve; const AX, AY: TJOSEBytes);
    constructor CreateECPrivate(ACurve: TJOSEEllipticCurve; const AX, AY, AD: TJOSEBytes);

    class function FromJSON(const AJSON: string): TJSONWebKey;
    function ToJSON: string;

    /// <summary>True if the type-appropriate private component(s) are present.</summary>
    function IsPrivate: Boolean;

    /// <summary>
    ///   Checks that the members RFC 7517/7518 require for this key's [kty] are present, raising
    ///   <c>EJOSEJWKException</c> naming the first one that is not.
    /// </summary>
    /// <remarks>
    ///   Deliberately not called from <c>FromJSON</c>: JWKS documents in the wild carry keys this
    ///   library has no use for, and refusing to parse a whole set over one of them would be
    ///   worse than letting the caller decide. <c>ToPEM</c> does call it, since it needs a
    ///   complete key anyway and the provider's own complaint arrives with far less context.
    /// </remarks>
    procedure Validate;
    /// <summary><c>Validate</c> as a test rather than an exception.</summary>
    function IsValid: Boolean;

    /// <summary>
    ///   Raises <c>EJOSEJWKException</c> unless this key's own metadata lets it be used for one
    ///   of AOperations with the algorithm AAlg (RFC 7517 par. 4.2-4.4):
    ///   <para>[use], when present, must name the purpose of AOperations (<c>sig</c> for
    ///   sign/verify, <c>enc</c> for the others); any other value, an unregistered one included,
    ///   is refused.</para>
    ///   <para>[key_ops], when present, must list at least one of AOperations.</para>
    ///   <para>[alg], when present, must be AAlg exactly. An [alg] this library does not
    ///   implement still names some other algorithm, so it constrains like any other. An empty
    ///   AAlg (the caller could not tell the algorithm) skips this one check. With AAlg "dir"
    ///   the key is the content encryption key itself, and may be labelled with the "enc"
    ///   algorithm instead, as RFC 7520 par. 5.6 does: pass it as AEnc.</para>
    ///   <para>[kty] must be the one AAlg works with: <c>oct</c> for HS* and dir, <c>RSA</c> for RS*, PS* and
    ///   RSA-OAEP*, <c>EC</c> for ES*, whose [crv] must also be the algorithm's curve (RFC 7518 par. 3.4, RFC 8812).
    ///   An AAlg this library does not implement skips this check: nothing would be done with the key anyway.</para>
    /// </summary>
    /// <remarks>
    ///   AOperations is a set because one purpose can have two names: a JWE decryption key may
    ///   say <c>decrypt</c> or <c>unwrapKey</c>. All of AOperations must belong to one purpose.
    ///   The <c>TJOSE</c> methods that take a <c>TJSONWebKey</c> call it; code that turns a JWK
    ///   into raw key material itself should too.
    /// </remarks>
    procedure CheckPermits(AOperations: TJOSEKeyOperations; const AAlg: string; const AEnc: string = '');

    /// <summary>
    ///   A new key holding only this one's public half - the members that are safe to publish in
    ///   a JWKS. Raises for <c>oct</c>, which has no public half.
    /// </summary>
    /// <remarks>
    ///   Members are copied by allowlist, never by removing the private ones from a clone: an
    ///   unrecognised member is dropped rather than published, so a future addition to the type
    ///   cannot leak by omission. The cost is that unknown extension members do not survive.
    ///   <c>kid</c>, <c>use</c>, <c>alg</c>, <c>key_ops</c> and the <c>x5*</c> members do; note
    ///   that <c>key_ops</c> is carried verbatim, so a value such as <c>sign</c> follows the key
    ///   onto its public twin and may want adjusting.
    /// </remarks>
    function ToPublicJWK: TJSONWebKey;
    /// <seealso href="https://tools.ietf.org/html/rfc7638">RFC 7638 JWK Thumbprint</seealso>
    function Thumbprint: TJOSEBytes;

    /// <summary>
    ///   Sets [kid] to this key's RFC 7638 thumbprint: an identifier derived from the key itself,
    ///   so two parties arrive at the same one without having to agree on it first.
    /// </summary>
    /// <remarks>
    ///   The thumbprint covers the public members only, so a key and its <c>ToPublicJWK</c> twin
    ///   get the same [kid] - which is what makes it useful for matching a token against a
    ///   published JWKS - and rotating to a new key necessarily changes it.
    ///   <para>Think twice before using this on an <c>oct</c> key: its thumbprint is a hash of
    ///   the secret itself, and a [kid] travels in cleartext in every JWS header. Against a
    ///   guessable secret that is an offline oracle.</para>
    ///   Raises when the key is missing a member the thumbprint needs, leaving [kid] untouched.
    /// </remarks>
    procedure SetKidFromThumbprint;

    {$IFDEF RSA_SIGNING}
    /// <summary>Loads an RSA or EC key (public or private, PKCS1/PKCS8/SPKI/traditional-EC) from PEM.</summary>
    class function FromPEM(const APEM: TJOSEBytes): TJSONWebKey;
    /// <summary>Rebuilds a PEM (RSA or EC) from this key's components.</summary>
    /// <remarks>
    ///   The encoding depends on the registered provider. The OpenSSL-backed stacks write an RSA
    ///   public key as PKCS#1 (<c>RSA PUBLIC KEY</c>) and an EC private key as PKCS#8
    ///   (<c>PRIVATE KEY</c>); CryptoLib writes them as SPKI (<c>PUBLIC KEY</c>) and SEC1
    ///   (<c>EC PRIVATE KEY</c>) respectively. Only the container differs, and <c>FromPEM</c>
    ///   reads every one of these forms on every stack - but do not depend on a particular
    ///   header when handing the result to something outside this library.
    /// </remarks>
    function ToPEM(AIncludePrivate: Boolean = True): TJOSEBytes;
    {$ENDIF}

    /// <summary>Bridges to the legacy raw-bytes key model consumed by TJWS/TJOSE/TJOSEProducer.</summary>
    /// <remarks>For a public-only RSA/EC key the returned pair has an empty <c>PrivateKey</c>: it
    ///   can verify, but signing with it raises. Without RSA_SIGNING only <c>oct</c> keys are
    ///   supported.</remarks>
    function ToKeyPair: TKeyPair;
    class function FromKeyPair(AKeyPair: TKeyPair; AKty: TJOSEKeyType): TJSONWebKey;

    property Kty: TJOSEKeyType read GetKty write SetKty;
    property Use: TJOSEKeyUse read GetUse write SetUse;
    property KeyOps: TJOSEKeyOperations read GetKeyOps write SetKeyOps;
    property Alg: TJOSEAlgorithmId read GetAlg write SetAlg;
    property Kid: string read GetKid write SetKid;
    /// <summary>
    ///   The X.509 members (RFC 7517 par. 4.6-4.9) are carried and serialized
    ///   verbatim, nothing more: the library never fetches x5u, never parses or
    ///   validates the x5c chain, and never checks that x5t matches it. Key
    ///   material always comes from the JWK's own members
    /// </summary>
    property X5u: string read GetX5u write SetX5u;
    property X5c: TArray<string> read GetX5c write SetX5c;
    property X5t: string read GetX5t write SetX5t;
    property X5tS256: string read GetX5tS256 write SetX5tS256;

    /// <summary>Symmetric key value (oct).</summary>
    property K: TJOSEBytes read GetK write SetK;

    /// <summary>RSA modulus / public exponent.</summary>
    property N: TJOSEBytes read GetN write SetN;
    property E: TJOSEBytes read GetE write SetE;
    /// <summary>RSA private exponent, or EC private key (the JWK "d" member is shared by both).</summary>
    property D: TJOSEBytes read GetD write SetD;
    property P: TJOSEBytes read GetP write SetP;
    property Q: TJOSEBytes read GetQ write SetQ;
    property DP: TJOSEBytes read GetDP write SetDP;
    property DQ: TJOSEBytes read GetDQ write SetDQ;
    property QI: TJOSEBytes read GetQI write SetQI;

    /// <summary>EC curve / public point.</summary>
    property Crv: TJOSEEllipticCurve read GetCrv write SetCrv;
    property X: TJOSEBytes read GetX write SetX;
    property Y: TJOSEBytes read GetY write SetY;
  end;

  /// <seealso href="https://tools.ietf.org/html/rfc7517#section-5">JWK Set</seealso>
  TJSONWebKeySet = class(TJOSEBase)
  private
    FKeys: TObjectList<TJSONWebKey>;
    FSkippedKeys: TArray<string>;
    /// <summary>
    ///   Rebuilds the underlying JSON document from <c>Keys</c>.
    /// </summary>
    /// <remarks>
    ///   Called from every read path rather than from the mutators: <c>Keys</c>
    ///   is a mutable list of mutable keys, so a caller can edit a key, or
    ///   remove one, long after it was added. Nothing about the document can
    ///   safely be cached across that.
    /// </remarks>
    procedure SyncJSON;
    function GetSyncedJSON: TJSONObject;
    function GetSyncedEncoded: TJOSEBytes;
    function GetSyncedURLEncoded: TJOSEBytes;
  public
    constructor Create;
    destructor Destroy; override;

    /// <summary>Appends AKey, taking ownership of it.</summary>
    procedure AddKey(AKey: TJSONWebKey);

    /// <summary>
    ///   Removes AKey from the set and **frees** it, returning False if it was not there. Passing
    ///   nil is a no-op.
    /// </summary>
    /// <remarks>
    ///   The set owns its keys, so the reference is dangling once this returns - do not use AKey
    ///   afterwards. To move a key to another set, use <c>Keys.Extract</c> instead, which gives
    ///   up ownership without destroying it.
    /// </remarks>
    function Remove(AKey: TJSONWebKey): Boolean;

    /// <summary>Removes and frees every key in the set, and empties <c>SkippedKeys</c>.</summary>
    /// <remarks>
    ///   Hides <c>TJOSEBase.Clear</c>, which empties only the JSON document and would leave a key
    ///   set holding keys it had just claimed to have discarded.
    /// </remarks>
    procedure Clear;

    /// <summary>
    ///   The key with this [kid], or nil. An empty AKid never matches,
    ///   including against keys that carry no [kid] of their own.
    /// </summary>
    function FindByKid(const AKid: string): TJSONWebKey;

    /// <summary>
    ///   The key with this [kid] that is usable with AAlg, or nil.
    /// </summary>
    /// <remarks>
    ///   [alg] is optional in a JWK and most published sets omit it, so a key that does not
    ///   declare one is treated as unconstrained and matches any AAlg - a strict comparison would
    ///   return nil for very nearly every real-world JWKS. Passing <c>Unknown</c> as AAlg means
    ///   the caller is not constraining either, making this equivalent to <c>FindByKid</c>. Only
    ///   a key and a request that both name an algorithm, and disagree, fail to match. The key's
    ///   [alg] is compared as written: one this library does not implement (<c>RSA1_5</c>,
    ///   <c>A256KW</c>, a misspelling) names some other algorithm, and does not match.
    ///   <para>This is key *selection*, not authorisation: it will hand back a key whose own
    ///   [alg] is absent for whatever algorithm the token asked for, so keep enforcing an
    ///   algorithm allowlist on the consumer side.</para>
    /// </remarks>
    function FindByKidAndAlg(const AKid: string; AAlg: TJOSEAlgorithmId): TJSONWebKey;

    /// <summary>
    ///   Parses a JWKS document. Keys whose [kty] this library does not support (OKP, for
    ///   instance) are left out of <c>Keys</c> and listed in <c>SkippedKeys</c>.
    /// </summary>
    class function FromJSON(const AJSON: string): TJSONWebKeySet;
    function ToJSON: string;

    /// <summary>
    ///   A new set holding the public half of every RSA and EC key in this one - the JWKS you can
    ///   publish. <c>oct</c> keys are skipped, not rejected.
    /// </summary>
    /// <remarks>
    ///   Skipping rather than raising is what makes this usable on a mixed set: a symmetric
    ///   secret has no public half and must never be published, but its presence is no reason to
    ///   refuse to publish the asymmetric keys alongside it. See <c>TJSONWebKey.ToPublicJWK</c>
    ///   for what each key carries across.
    /// </remarks>
    function ToPublicJWKSet: TJSONWebKeySet;

    /// <summary>The keys in the set, owned by it. Freely mutable - the JSON output follows.</summary>
    property Keys: TObjectList<TJSONWebKey> read FKeys;

    /// <summary>
    ///   The JSON text of each key <c>FromJSON</c> left out because its [kty] is not supported,
    ///   in document order. Empty for a set that was not read with <c>FromJSON</c>.
    /// </summary>
    /// <remarks>
    ///   RFC 7517 5 says to ignore such keys, but silently: a set that came back empty because
    ///   every key was of an unsupported type would read exactly like an empty JWKS. Check this
    ///   to tell the two apart, or to log what was dropped.
    ///   <para>Skipped keys are not written back by <c>ToJSON</c> or <c>ToPublicJWKSet</c>, so
    ///   republishing a set read this way loses them. That is deliberate for
    ///   <c>ToPublicJWKSet</c>: without knowing a key type there is no telling which of its
    ///   members are private.</para>
    /// </remarks>
    property SkippedKeys: TArray<string> read FSkippedKeys;

    // Read-only, synchronising overrides of the TJOSEBase members. The inherited setters are
    // deliberately not carried over: assigning a document straight to a key set would leave it
    // disagreeing with Keys, which is the source of truth here.
    property JSON: TJSONObject read GetSyncedJSON;
    property Encoded: TJOSEBytes read GetSyncedEncoded;
    property URLEncoded: TJOSEBytes read GetSyncedURLEncoded;
  end;

implementation

{$IF CompilerVersion < 30}
uses
  System.Classes,
  IdHash,
  IdHashSHA,
  IdSSLOpenSSL;
{$IFEND}

resourcestring
  SJOSEJWKUnknownKeyType = '[JWK] Unknown key type [kty]: %s';
  SJOSEJWKUnknownCurve = '[JWK] Unknown elliptic curve [crv]: %s';
  SJOSEJWKUnsupportedCurve = '[JWK] Unsupported EC curve';
  SJOSEJWKMissingKty = '[JWK] Missing required JWK member [kty]';
  SJOSEJWKMissingMember = '[JWK] Missing required member [%s] for a key of type [%s]';
  SJOSEJWKBadRSAExponent = '[JWK] The RSA public exponent [e] must be odd and at least 3';
  SJOSEJWKUseForbids = '[JWK] The key is for [use] "%s", it cannot be used to %s';
  SJOSEJWKKeyOpsForbid = '[JWK] The key''s [key_ops] do not allow it to %s';
  SJOSEJWKAlgForbids = '[JWK] The key is for [alg] "%s", it cannot be used with "%s"';
  SJOSEJWKKtyForbids = '[JWK] The key is of [kty] "%s", it cannot be used with "%s"';
  SJOSEJWKCrvForbids = '[JWK] The key is on [crv] "%s", it cannot be used with "%s"';
  SJOSEJWKIncompleteRSACRT ='[JWK] An RSA private key must carry either all of [p, q, dp, dq, qi] or none of them';
  SJOSEJWKNoPublicHalf = '[JWK] Only RSA and EC keys have a public half - an [oct] key is entirely secret';
  SJOSEJWKMissingCrv = '[JWK] Missing required JWK member [crv]';
  SJOSEJWKInvalidJSON = '[JWK] Invalid JSON';
  SJOSEJWKDuplicateMember = '[JWK] The member "%s" appears more than once';
  SJOSEJWKThumbprintUnsupportedKeyType = '[JWK] Unable to compute the thumbprint for this key type';
  SJOSEJWKErrorLoadingOpenSSL = '[JWK] Error loading OpenSSL libraries';
  SJOSEJWKThumbprintMissingMember = '[JWK] Unable to compute the thumbprint: missing required member [%s]';
  SJOSEJWKToPEMUnsupportedKeyType = '[JWK] ToPEM is only supported for RSA and EC keys';
  SJOSEJWKFromPEMUnrecognized = '[JWK] The PEM data was read neither as an RSA key (%s) nor as an EC key (%s)';
  SJOSEJWKToKeyPairUnsupportedKeyType = '[JWK] Unsupported key type for ToKeyPair';
  SJOSEJWKFromKeyPairUnsupportedKeyType = '[JWK] Unsupported key type for FromKeyPair';
  SJOSEJWKSInvalidJSON = '[JWK] Invalid JWKS JSON';
  SJOSEJWKSInvalidKeyElement = '[JWK] The [keys] array contains a value that is not a JWK object';
  SJOSEJWKSMissingKeys = '[JWK] Missing or malformed required JWKS member [keys]';
  SJOSEJWKSNilKey = '[JWK] Cannot add a nil key to the key set';
  SJOSEJWKMalformedMember = '[JWK] Member [%s] is not valid base64url';

{ TJWK }

constructor TJWK.Create(AKey: TJOSEBytes);
begin
  inherited Create;
  FKey := AKey;
end;

{ TKeyPair }

constructor TKeyPair.Create;
begin
  FPrivateKey := TJWK.Create();
  FPublicKey := TJWK.Create();
end;

function TKeyPair.Clone: TKeyPair;
begin
  Result := TKeyPair.Create(FPublicKey.Key, FPrivateKey.Key);
end;

constructor TKeyPair.Create(const APublicKey, APrivateKey: TJOSEBytes);
begin
  if APublicKey = APrivateKey then
    FKeyType := TKeyType.Symmetric
  else
    FKeyType := TKeyType.Asymmetric;

  FPublicKey := TJWK.Create(APublicKey);
  FPrivateKey := TJWK.Create(APrivateKey);
end;

destructor TKeyPair.Destroy;
begin
  FPublicKey.Free;
  FPrivateKey.Free;
  inherited;
end;

procedure TKeyPair.SetAsymmetricKeys(const APublicKey, APrivateKey: TJOSEBytes);
begin
  FKeyType := TKeyType.Asymmetric;
  FPublicKey.Key := APublicKey;
  FPrivateKey.Key := APrivateKey;
end;

procedure TKeyPair.SetSymmetricKey(const ASecret: TJOSEBytes);
begin
  FKeyType := TKeyType.Symmetric;
  FPublicKey.Key := ASecret;
  FPrivateKey.Key := ASecret;
end;

{ TJOSEKeyTypeHelper }

function TJOSEKeyTypeHelper.GetAsString: string;
begin
  case Self of
    TJOSEKeyType.Oct: Result := 'oct';
    TJOSEKeyType.RSA: Result := 'RSA';
    TJOSEKeyType.EC:  Result := 'EC';
  else
    Result := '';
  end;
end;

procedure TJOSEKeyTypeHelper.SetAsString(const AValue: string);
begin
  if AValue = 'oct' then
    Self := TJOSEKeyType.Oct
  else if AValue = 'RSA' then
    Self := TJOSEKeyType.RSA
  else if AValue = 'EC' then
    Self := TJOSEKeyType.EC
  else
    raise EJOSEJWKException.CreateFmt(SJOSEJWKUnknownKeyType, [AValue]);
end;

{ TJOSEKeyUseHelper }

function TJOSEKeyUseHelper.GetAsString: string;
begin
  case Self of
    TJOSEKeyUse.Signature:  Result := 'sig';
    TJOSEKeyUse.Encryption: Result := 'enc';
  else
    Result := '';
  end;
end;

procedure TJOSEKeyUseHelper.SetAsString(const AValue: string);
begin
  if AValue = 'sig' then
    Self := TJOSEKeyUse.Signature
  else if AValue = 'enc' then
    Self := TJOSEKeyUse.Encryption
  else
    Self := TJOSEKeyUse.Unspecified;
end;

{ TJOSEEllipticCurveHelper }

function TJOSEEllipticCurveHelper.GetAsString: string;
begin
  case Self of
    TJOSEEllipticCurve.P256:      Result := 'P-256';
    TJOSEEllipticCurve.P384:      Result := 'P-384';
    TJOSEEllipticCurve.P521:      Result := 'P-521';
    TJOSEEllipticCurve.secp256k1: Result := 'secp256k1';
  else
    Result := '';
  end;
end;

procedure TJOSEEllipticCurveHelper.SetAsString(const AValue: string);
begin
  if AValue = 'P-256' then
    Self := TJOSEEllipticCurve.P256
  else if AValue = 'P-384' then
    Self := TJOSEEllipticCurve.P384
  else if AValue = 'P-521' then
    Self := TJOSEEllipticCurve.P521
  else if AValue = 'secp256k1' then
    Self := TJOSEEllipticCurve.secp256k1
  else
    raise EJOSEJWKException.CreateFmt(SJOSEJWKUnknownCurve, [AValue]);
end;

{$IFDEF RSA_SIGNING}
function TJOSEEllipticCurveHelper.ToECCurve: TECCurve;
begin
  case Self of
    TJOSEEllipticCurve.P256:      Result := TECCurve.P256;
    TJOSEEllipticCurve.P384:      Result := TECCurve.P384;
    TJOSEEllipticCurve.P521:      Result := TECCurve.P521;
    TJOSEEllipticCurve.secp256k1: Result := TECCurve.secp256k1;
  else
    raise EJOSEJWKException.Create(SJOSEJWKUnsupportedCurve);
  end;
end;

class function TJOSEEllipticCurveHelper.FromECCurve(ACurve: TECCurve): TJOSEEllipticCurve;
begin
  case ACurve of
    TECCurve.P256:      Result := TJOSEEllipticCurve.P256;
    TECCurve.P384:      Result := TJOSEEllipticCurve.P384;
    TECCurve.P521:      Result := TJOSEEllipticCurve.P521;
    TECCurve.secp256k1: Result := TJOSEEllipticCurve.secp256k1;
  else
    raise EJOSEJWKException.Create(SJOSEJWKUnsupportedCurve);
  end;
end;
{$ENDIF}

const
  KeyOpNames: array[TJOSEKeyOperation] of string = (
    'sign', 'verify', 'encrypt', 'decrypt', 'wrapKey', 'unwrapKey', 'deriveKey', 'deriveBits'
  );

/// <summary>
///   Parses AJSON and returns it as a JSON object, raising AError if it is not one, and EJOSEJWKException if an
///   object in it has a member name more than once.
/// </summary>
/// <remarks>
///   ParseJSONValue returns whatever the document happens to be, so a well-formed non-object
///   ("[]", "123", a bare string) has to be freed here: a hard cast to TJSONObject would raise
///   EInvalidCast - the wrong exception class for a malformed JWK - and leak the parsed value.
///   Malformed JSON comes back as nil, which fails the same type test.
/// </remarks>
function ParseJSONObject(const AJSON, AError: string): TJSONObject;
var
  LParsed: TJSONValue;
  LName: string;
begin
  LParsed := TJSONObject.ParseJSONValue(AJSON);
  if not (LParsed is TJSONObject) then
  begin
    LParsed.Free;
    raise EJOSEJWKException.Create(AError);
  end;

  // RFC 7517 par. 4: member names must be unique, and the RTL would read the first where others read the last
  if TJSONUtils.FindDuplicateMember(LParsed, LName) then
  begin
    LParsed.Free;
    raise EJOSEJWKException.CreateFmt(SJOSEJWKDuplicateMember, [LName]);
  end;
  Result := TJSONObject(LParsed);
end;

/// <summary>
///   Base64url-encodes a member that RFC 7638 3.2 requires in the thumbprint's canonical JSON,
///   naming it in the error when it is absent.
/// </summary>
/// <remarks>
///   An absent component would otherwise encode as "" and still produce a perfectly stable
///   thumbprint - one that collides with every other incomplete key of the same type.
/// </remarks>
function RequiredThumbprintMember(const AValue: TJOSEBytes; const AName: string): string;
begin
  if AValue.IsEmpty then
    raise EJOSEJWKException.CreateFmt(SJOSEJWKThumbprintMissingMember, [AName]);
  Result := TBase64.URLEncode(AValue).AsString;
end;

{ TJSONWebKey }

function TJSONWebKey.GetStringMember(const AName: string): string;
begin
  // A JWKS is usually fetched from a remote endpoint, so a member of the wrong
  // JSON type has to read as text rather than raise EInvalidCast
  Result := TJSONUtils.GetJSONValueAsString(AName, FJSON);
end;

procedure TJSONWebKey.SetStringMember(const AName, AValue: string);
begin
  if AValue = '' then
    TJSONUtils.RemoveJSONNode(AName, FJSON)
  else
    AddPairOfType<string>(AName, AValue);
end;

function TJSONWebKey.GetBytesMember(const AName: string): TJOSEBytes;
var
  LStr: string;
begin
  LStr := GetStringMember(AName);
  if LStr = '' then
    Exit(TJOSEBytes.Empty);

  // The usual case - strict decoding, well-formed value - cannot produce a decode
  // error, so it takes no exception frame. (An exception from the provider here is
  // not about the member, and is left alone.)
  if TBase64.StrictURLDecoding and TBase64.IsValidURLEncoded(LStr) then
    Exit(TBase64.URLDecode(LStr));

  // Otherwise decoding fails with EJOSEBase64Exception when strict decoding is on,
  // or may fail with whatever the provider stack raises when it is off
  // (EEncodingError, a CryptoLib exception, ...). Neither is part of the JWK
  // exception family, so a key fetched from a remote JWKS would throw something
  // IsValid does not catch. The original is kept as the InnerException: up to
  // 4.0.2 these getters raised EJOSEBase64Exception, and a caller that tested for
  // it can still find it there. Raising it only to wrap it is the price of that,
  // paid on malformed input alone
  try
    Result := TBase64.URLDecode(LStr);
  except
    on EOutOfMemory do
      raise;
    on Exception do
      Exception.RaiseOuterException(
        EJOSEJWKException.CreateFmt(SJOSEJWKMalformedMember, [AName]));
  end;
end;

procedure TJSONWebKey.SetBytesMember(const AName: string; const AValue: TJOSEBytes);
begin
  if AValue.IsEmpty then
    TJSONUtils.RemoveJSONNode(AName, FJSON)
  else
    SetStringMember(AName, TBase64.URLEncode(AValue).AsString);
end;

function TJSONWebKey.GetStringArrayMember(const AName: string): TArray<string>;
var
  LValue: TJSONValue;
  LArray: TJSONArray;
  I: Integer;
begin
  Result := nil;
  LValue := FJSON.GetValue(AName);
  if Assigned(LValue) and (LValue is TJSONArray) then
  begin
    LArray := LValue as TJSONArray;
    SetLength(Result, LArray.Count);
    for I := 0 to LArray.Count - 1 do
      Result[I] := LArray.Items[I].Value;
  end;
end;

procedure TJSONWebKey.SetStringArrayMember(const AName: string; const AValue: TArray<string>);
var
  LArray: TJSONArray;
  LItem: string;
begin
  TJSONUtils.RemoveJSONNode(AName, FJSON);
  if Length(AValue) = 0 then
    Exit;

  LArray := TJSONArray.Create;
  for LItem in AValue do
    LArray.Add(LItem);
  TJSONUtils.SetJSONValue(AName, LArray, FJSON);
end;

function TJSONWebKey.GetKty: TJOSEKeyType;
var
  LStr: string;
begin
  LStr := GetStringMember('kty');
  if LStr = '' then
    raise EJOSEJWKException.Create(SJOSEJWKMissingKty);
  Result.AsString := LStr;
end;

procedure TJSONWebKey.SetKty(const AValue: TJOSEKeyType);
begin
  SetStringMember('kty', AValue.AsString);
end;

function TJSONWebKey.GetUse: TJOSEKeyUse;
begin
  Result.AsString := GetStringMember('use');
end;

procedure TJSONWebKey.SetUse(const AValue: TJOSEKeyUse);
begin
  if AValue = TJOSEKeyUse.Unspecified then
    TJSONUtils.RemoveJSONNode('use', FJSON)
  else
    SetStringMember('use', AValue.AsString);
end;

function TJSONWebKey.GetKeyOps: TJOSEKeyOperations;
var
  LNames: TArray<string>;
  LName: string;
  LOp: TJOSEKeyOperation;
begin
  Result := [];
  LNames := GetStringArrayMember('key_ops');
  for LName in LNames do
    for LOp := Low(TJOSEKeyOperation) to High(TJOSEKeyOperation) do
      if KeyOpNames[LOp] = LName then
        Include(Result, LOp);
end;

procedure TJSONWebKey.SetKeyOps(const AValue: TJOSEKeyOperations);
var
  LNames: TArray<string>;
  LOp: TJOSEKeyOperation;
  LCount: Integer;
begin
  LCount := 0;
  SetLength(LNames, 0);
  for LOp := Low(TJOSEKeyOperation) to High(TJOSEKeyOperation) do
    if LOp in AValue then
    begin
      SetLength(LNames, LCount + 1);
      LNames[LCount] := KeyOpNames[LOp];
      Inc(LCount);
    end;
  SetStringArrayMember('key_ops', LNames);
end;

function TJSONWebKey.GetAlg: TJOSEAlgorithmId;
begin
  Result.AsString := GetStringMember('alg');
end;

procedure TJSONWebKey.SetAlg(const AValue: TJOSEAlgorithmId);
begin
  if AValue = TJOSEAlgorithmId.Unknown then
    TJSONUtils.RemoveJSONNode('alg', FJSON)
  else
    SetStringMember('alg', AValue.AsString);
end;

function TJSONWebKey.GetKid: string;
begin
  Result := GetStringMember('kid');
end;

procedure TJSONWebKey.SetKid(const AValue: string);
begin
  SetStringMember('kid', AValue);
end;

function TJSONWebKey.GetX5u: string;
begin
  Result := GetStringMember('x5u');
end;

procedure TJSONWebKey.SetX5u(const AValue: string);
begin
  SetStringMember('x5u', AValue);
end;

function TJSONWebKey.GetX5c: TArray<string>;
begin
  Result := GetStringArrayMember('x5c');
end;

procedure TJSONWebKey.SetX5c(const AValue: TArray<string>);
begin
  SetStringArrayMember('x5c', AValue);
end;

function TJSONWebKey.GetX5t: string;
begin
  Result := GetStringMember('x5t');
end;

procedure TJSONWebKey.SetX5t(const AValue: string);
begin
  SetStringMember('x5t', AValue);
end;

function TJSONWebKey.GetX5tS256: string;
begin
  Result := GetStringMember('x5t#S256');
end;

procedure TJSONWebKey.SetX5tS256(const AValue: string);
begin
  SetStringMember('x5t#S256', AValue);
end;

function TJSONWebKey.GetK: TJOSEBytes;
begin
  Result := GetBytesMember('k');
end;

procedure TJSONWebKey.SetK(const AValue: TJOSEBytes);
begin
  SetBytesMember('k', AValue);
end;

function TJSONWebKey.GetN: TJOSEBytes;
begin
  Result := GetBytesMember('n');
end;

procedure TJSONWebKey.SetN(const AValue: TJOSEBytes);
begin
  SetBytesMember('n', AValue);
end;

function TJSONWebKey.GetE: TJOSEBytes;
begin
  Result := GetBytesMember('e');
end;

procedure TJSONWebKey.SetE(const AValue: TJOSEBytes);
begin
  SetBytesMember('e', AValue);
end;

function TJSONWebKey.GetD: TJOSEBytes;
begin
  Result := GetBytesMember('d');
end;

procedure TJSONWebKey.SetD(const AValue: TJOSEBytes);
begin
  SetBytesMember('d', AValue);
end;

function TJSONWebKey.GetP: TJOSEBytes;
begin
  Result := GetBytesMember('p');
end;

procedure TJSONWebKey.SetP(const AValue: TJOSEBytes);
begin
  SetBytesMember('p', AValue);
end;

function TJSONWebKey.GetQ: TJOSEBytes;
begin
  Result := GetBytesMember('q');
end;

procedure TJSONWebKey.SetQ(const AValue: TJOSEBytes);
begin
  SetBytesMember('q', AValue);
end;

function TJSONWebKey.GetDP: TJOSEBytes;
begin
  Result := GetBytesMember('dp');
end;

procedure TJSONWebKey.SetDP(const AValue: TJOSEBytes);
begin
  SetBytesMember('dp', AValue);
end;

function TJSONWebKey.GetDQ: TJOSEBytes;
begin
  Result := GetBytesMember('dq');
end;

procedure TJSONWebKey.SetDQ(const AValue: TJOSEBytes);
begin
  SetBytesMember('dq', AValue);
end;

function TJSONWebKey.GetQI: TJOSEBytes;
begin
  Result := GetBytesMember('qi');
end;

procedure TJSONWebKey.SetQI(const AValue: TJOSEBytes);
begin
  SetBytesMember('qi', AValue);
end;

function TJSONWebKey.GetCrv: TJOSEEllipticCurve;
var
  LStr: string;
begin
  LStr := GetStringMember('crv');
  if LStr = '' then
    raise EJOSEJWKException.Create(SJOSEJWKMissingCrv);
  Result.AsString := LStr;
end;

procedure TJSONWebKey.SetCrv(const AValue: TJOSEEllipticCurve);
begin
  SetStringMember('crv', AValue.AsString);
end;

function TJSONWebKey.GetX: TJOSEBytes;
begin
  Result := GetBytesMember('x');
end;

procedure TJSONWebKey.SetX(const AValue: TJOSEBytes);
begin
  SetBytesMember('x', AValue);
end;

function TJSONWebKey.GetY: TJOSEBytes;
begin
  Result := GetBytesMember('y');
end;

procedure TJSONWebKey.SetY(const AValue: TJOSEBytes);
begin
  SetBytesMember('y', AValue);
end;

constructor TJSONWebKey.CreateOct(const ASecret: TJOSEBytes);
begin
  inherited Create;
  Kty := TJOSEKeyType.Oct;
  K := ASecret;
end;

constructor TJSONWebKey.CreateRSAPublic(const AModulus, AExponent: TJOSEBytes);
begin
  inherited Create;
  Kty := TJOSEKeyType.RSA;
  N := AModulus;
  E := AExponent;
end;

constructor TJSONWebKey.CreateRSAPrivate(const AModulus, AExponent, APrivateExponent, AP, AQ, ADP, ADQ,
  AQI: TJOSEBytes);
begin
  CreateRSAPublic(AModulus, AExponent);
  D := APrivateExponent;
  P := AP;
  Q := AQ;
  DP := ADP;
  DQ := ADQ;
  QI := AQI;
end;

constructor TJSONWebKey.CreateECPublic(ACurve: TJOSEEllipticCurve; const AX, AY: TJOSEBytes);
begin
  inherited Create;
  Kty := TJOSEKeyType.EC;
  Crv := ACurve;
  X := AX;
  Y := AY;
end;

constructor TJSONWebKey.CreateECPrivate(ACurve: TJOSEEllipticCurve; const AX, AY, AD: TJOSEBytes);
begin
  CreateECPublic(ACurve, AX, AY);
  D := AD;
end;

class function TJSONWebKey.FromJSON(const AJSON: string): TJSONWebKey;
begin
  Result := TJSONWebKey.Create;
  try
    Result.SetNewJSON(ParseJSONObject(AJSON, SJOSEJWKInvalidJSON));
    Result.Kty; // Validates that [kty] is present and recognized
  except
    Result.Free;
    raise;
  end;
end;

function TJSONWebKey.ToJSON: string;
begin
  Result := JOSE.Core.Base.ToJSON(FJSON);
end;

function TJSONWebKey.IsPrivate: Boolean;
begin
  case Kty of
    TJOSEKeyType.Oct: Result := not K.IsEmpty;
    TJOSEKeyType.RSA: Result := not D.IsEmpty;
    TJOSEKeyType.EC:  Result := not D.IsEmpty;
  else
    Result := False;
  end;
end;

procedure TJSONWebKey.CheckMember(const AValue: TJOSEBytes; const AName: string);
begin
  if AValue.IsEmpty then
    raise EJOSEJWKException.CreateFmt(SJOSEJWKMissingMember, [AName, Kty.AsString]);
end;

procedure TJSONWebKey.Validate;
var
  LPresentCRT: Integer;
begin
  // Reading Kty validates that [kty] itself is present and recognized.
  case Kty of
    TJOSEKeyType.Oct:
      CheckMember(K, 'k');

    TJOSEKeyType.RSA:
    begin
      CheckMember(N, 'n');
      CheckMember(E, 'e');
      CheckRSAExponent;

      if IsPrivate then
      begin
        // RFC 7518 6.3.2: the CRT parameters are optional as a group, but a producer that
        // includes any of them has to include all of them.
        LPresentCRT := 0;
        if not P.IsEmpty then
          Inc(LPresentCRT);
        if not Q.IsEmpty then
          Inc(LPresentCRT);
        if not DP.IsEmpty then
          Inc(LPresentCRT);
        if not DQ.IsEmpty then
          Inc(LPresentCRT);
        if not QI.IsEmpty then
          Inc(LPresentCRT);

        if not (LPresentCRT in [0, 5]) then
          raise EJOSEJWKException.Create(SJOSEJWKIncompleteRSACRT);
      end;
    end;

    TJOSEKeyType.EC:
    begin
      // Reading Crv raises SJOSEJWKMissingCrv when [crv] is absent, and rejects a curve this
      // library does not know, so the check below can never actually be the one that fires.
      CheckMember(Crv.AsString, 'crv');
      CheckMember(X, 'x');
      CheckMember(Y, 'y');
    end;
  end;
end;

procedure TJSONWebKey.CheckRSAExponent;
{$IFDEF RSA_SIGNING}
var
  LMaterial: TJOSERSAKeyMaterial;
begin
  // With e = 1 a forged signature verifies, whatever the key's size, so such
  // a key is not a key at all. Only what the exponent says on its own is
  // checked here; e < n is checked with the rest of the key when it is used
  // (RS*/PS* and RSA-OAEP key validation)
  LMaterial.PublicExponent := E.AsBytes;
  if not LMaterial.PublicExponentIsOddAndAboveOne then
    raise EJOSEJWKException.Create(SJOSEJWKBadRSAExponent);
end;
{$ELSE}
begin
end;
{$ENDIF}

procedure TJSONWebKey.CheckPermits(AOperations: TJOSEKeyOperations; const AAlg, AEnc: string);
const
  SIGNATURE_OPERATIONS: TJOSEKeyOperations = [TJOSEKeyOperation.Sign, TJOSEKeyOperation.Verify];
var
  LPurpose, LUse, LOperation, LName: string;
  LOp: TJOSEKeyOperation;
  LAllowed: Boolean;
begin
  if AOperations <= SIGNATURE_OPERATIONS then
    LPurpose := 'sig'
  else
    LPurpose := 'enc';

  // Names the operation(s) in the messages: "verify", "decrypt or unwrapKey"
  LOperation := '';
  for LOp in AOperations do
  begin
    if LOperation <> '' then
      LOperation := LOperation + ' or ';
    LOperation := LOperation + KeyOpNames[LOp];
  end;

  // RFC 7517 par. 4.2. Read as written: an unregistered value is not "unspecified"
  LUse := GetStringMember('use');
  if (LUse <> '') and (LUse <> LPurpose) then
    raise EJOSEJWKException.CreateFmt(SJOSEJWKUseForbids, [LUse, LOperation]);

  // RFC 7517 par. 4.3. A present but empty array allows nothing
  if Assigned(FJSON.GetValue('key_ops')) then
  begin
    LAllowed := False;
    for LName in GetStringArrayMember('key_ops') do
      for LOp in AOperations do
        if LName = KeyOpNames[LOp] then
          LAllowed := True;
    if not LAllowed then
      raise EJOSEJWKException.CreateFmt(SJOSEJWKKeyOpsForbid, [LOperation]);
  end;

  CheckAlg(AAlg, AEnc);
  CheckKeyTypeFor(AAlg);
end;

procedure TJSONWebKey.CheckKeyTypeFor(const AAlg: string);
var
  LAlg: TJOSEAlgorithmId;
  LKty: TJOSEKeyType;
  LCurve: TJOSEEllipticCurve;
begin
  // Ties the key to the algorithm's family whether or not it carries [alg]: without it, an RSA key labelled nothing
  // was kept from HS256 only by the PEM refusal, and an oct key from RS256 only by its bytes failing to parse as PEM
  LAlg.AsString := AAlg;
  case LAlg of
    TJOSEAlgorithmId.HS256..TJOSEAlgorithmId.HS512, TJOSEAlgorithmId.Dir:
      LKty := TJOSEKeyType.Oct;
    TJOSEAlgorithmId.RS256..TJOSEAlgorithmId.RS512, TJOSEAlgorithmId.PS256..TJOSEAlgorithmId.PS512,
    TJOSEAlgorithmId.RSA_OAEP, TJOSEAlgorithmId.RSA_OAEP_256:
      LKty := TJOSEKeyType.RSA;
    TJOSEAlgorithmId.ES256..TJOSEAlgorithmId.ES512:
      LKty := TJOSEKeyType.EC;
  else
    Exit;
  end;

  if Kty <> LKty then
    raise EJOSEJWKException.CreateFmt(SJOSEJWKKtyForbids, [Kty.AsString, AAlg]);

  if LKty = TJOSEKeyType.EC then
  begin
    case LAlg of
      TJOSEAlgorithmId.ES256K: LCurve := TJOSEEllipticCurve.secp256k1;
      TJOSEAlgorithmId.ES384:  LCurve := TJOSEEllipticCurve.P384;
      TJOSEAlgorithmId.ES512:  LCurve := TJOSEEllipticCurve.P521;
    else
      LCurve := TJOSEEllipticCurve.P256;
    end;
    if Crv <> LCurve then
      raise EJOSEJWKException.CreateFmt(SJOSEJWKCrvForbids, [Crv.AsString, AAlg]);
  end;
end;

procedure TJSONWebKey.CheckAlg(const AAlg, AEnc: string);
var
  LKeyAlg: string;
begin
  // RFC 7517 par. 4.4, compared as written (see FindByKidAndAlg)
  LKeyAlg := GetStringMember('alg');
  if (AAlg = '') or (LKeyAlg = '') or (LKeyAlg = AAlg) then
    Exit;

  // A "dir" key is the content encryption key, labelled by its "enc"
  if (AAlg = 'dir') and (AEnc <> '') and (LKeyAlg = AEnc) then
    Exit;

  raise EJOSEJWKException.CreateFmt(SJOSEJWKAlgForbids, [LKeyAlg, AAlg]);
end;

function TJSONWebKey.IsValid: Boolean;
begin
  try
    Validate;
    Result := True;
  except
    on EJOSEJWKException do
      Result := False;
  end;
end;

procedure TJSONWebKey.CopyPublicMetadataTo(ATarget: TJSONWebKey);
begin
  // Every setter here removes its member when handed an empty value, so metadata this key does
  // not carry is simply not written to the target.
  ATarget.Kid := Kid;
  ATarget.Use := Use;
  ATarget.Alg := Alg;
  ATarget.KeyOps := KeyOps;
  ATarget.X5u := X5u;
  ATarget.X5c := X5c;
  ATarget.X5t := X5t;
  ATarget.X5tS256 := X5tS256;
end;

function TJSONWebKey.ToPublicJWK: TJSONWebKey;
begin
  // Refuses to build a public twin out of an incomplete key, rather than publishing a broken one.
  Validate;

  case Kty of
    TJOSEKeyType.RSA:
      Result := TJSONWebKey.CreateRSAPublic(N, E);
    TJOSEKeyType.EC:
      Result := TJSONWebKey.CreateECPublic(Crv, X, Y);
  else
    // [k] is the key itself, so an oct key is secret all the way down: there is nothing here to
    // hand out, and silently returning a copy would be the worst possible answer.
    raise EJOSEJWKException.Create(SJOSEJWKNoPublicHalf);
  end;

  try
    CopyPublicMetadataTo(Result);
  except
    Result.Free;
    raise;
  end;
end;

function TJSONWebKey.BuildCanonicalJSON: string;
begin
  case Kty of
    TJOSEKeyType.Oct:
      Result := Format('{"k":"%s","kty":"oct"}', [RequiredThumbprintMember(K, 'k')]);
    TJOSEKeyType.RSA:
      Result := Format('{"e":"%s","kty":"RSA","n":"%s"}',
        [RequiredThumbprintMember(E, 'e'), RequiredThumbprintMember(N, 'n')]);
    TJOSEKeyType.EC:
      // Crv itself raises SJOSEJWKMissingCrv when [crv] is absent.
      Result := Format('{"crv":"%s","kty":"EC","x":"%s","y":"%s"}',
        [Crv.AsString, RequiredThumbprintMember(X, 'x'), RequiredThumbprintMember(Y, 'y')]);
  else
    raise EJOSEJWKException.Create(SJOSEJWKThumbprintUnsupportedKeyType);
  end;
end;

{$IF CompilerVersion >= 30}
function TJSONWebKey.Thumbprint: TJOSEBytes;
var
  LHasher: THashSHA2;
begin
  LHasher := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  LHasher.Update(TEncoding.UTF8.GetBytes(BuildCanonicalJSON));
  Result := TBase64.URLEncode(LHasher.HashAsBytes);
end;
{$ELSE}
function TJSONWebKey.Thumbprint: TJOSEBytes;
var
  LHasher: TIdHashSHA256;
  LStream: TBytesStream;
begin
  // System.Hash only gained THashSHA2 in Delphi 10 Seattle: older versions hash
  // through Indy, which needs the OpenSSL libraries (as the HMAC provider does)
  if not IdSSLOpenSSL.LoadOpenSSLLibrary then
    raise EJOSEJWKException.Create(SJOSEJWKErrorLoadingOpenSSL);

  LStream := TBytesStream.Create(TEncoding.UTF8.GetBytes(BuildCanonicalJSON));
  try
    LHasher := TIdHashSHA256.Create;
    try
      Result := TBase64.URLEncode(TBytes(LHasher.HashStream(LStream)));
    finally
      LHasher.Free;
    end;
  finally
    LStream.Free;
  end;
end;
{$IFEND}

procedure TJSONWebKey.SetKidFromThumbprint;
begin
  // Thumbprint raises when a required member is missing, so a key too incomplete to identify
  // keeps whatever [kid] it already had rather than gaining a misleading one.
  Kid := Thumbprint.AsString;
end;

{$IFDEF RSA_SIGNING}

class function TJSONWebKey.FromPEM(const APEM: TJOSEBytes): TJSONWebKey;
var
  LData: TBytes;
  LRSAKeys: IJOSERSAKeyMaterialProvider;
  LECKeys: IJOSEECKeyMaterialProvider;
  LRSAMaterial: TJOSERSAKeyMaterial;
  LECMaterial: TJOSEECKeyMaterial;
  LIsRSA: Boolean;
  LRSAError: string;
begin
  LData := APEM.AsBytes;

  // Resolved outside the handler below on purpose. The property getter raises when the slot is
  // empty, and a missing provider registration is a configuration error - it must not be read as
  // "this PEM is not RSA" and quietly retried as EC.
  LRSAKeys := TJOSEProviders.RSAKeyMaterial;

  LIsRSA := True;
  try
    LRSAMaterial := LRSAKeys.ImportPEM(LData);
  except
    on E: Exception do
    begin
      // Any read failure here means "not an RSA key, or not in a format this provider reads".
      // The message is kept so it can still be reported if the EC attempt fails as well.
      LIsRSA := False;
      LRSAError := E.Message;
    end;
  end;

  if LIsRSA then
  begin
    Result := TJSONWebKey.Create;
    try
      Result.Kty := TJOSEKeyType.RSA;
      Result.N := LRSAMaterial.Modulus;
      Result.E := LRSAMaterial.PublicExponent;
      if LRSAMaterial.IsPrivate then
      begin
        Result.D := LRSAMaterial.PrivateExponent;
        Result.P := LRSAMaterial.P;
        Result.Q := LRSAMaterial.Q;
        Result.DP := LRSAMaterial.DP;
        Result.DQ := LRSAMaterial.DQ;
        Result.QI := LRSAMaterial.QI;
      end;
    except
      Result.Free;
      raise;
    end;
    Exit;
  end;

  // Also outside the handler: without an EC reader there is no way to tell whether this is an EC
  // key, so the registration error is the accurate thing to report.
  LECKeys := TJOSEProviders.ECKeyMaterial;

  try
    LECMaterial := LECKeys.ImportPEM(LData);
  except
    on E: Exception do
      // Neither reader recognised the data. Both messages go into the error: whichever attempt
      // happened to run second is not necessarily the one that explains the input.
      raise EJOSEJWKException.CreateFmt(SJOSEJWKFromPEMUnrecognized, [LRSAError, E.Message]);
  end;

  Result := TJSONWebKey.Create;
  try
    Result.Kty := TJOSEKeyType.EC;
    Result.Crv := TJOSEEllipticCurve.FromECCurve(LECMaterial.Curve);
    Result.X := LECMaterial.X;
    Result.Y := LECMaterial.Y;
    if LECMaterial.IsPrivate then
      Result.D := LECMaterial.D;
  except
    Result.Free;
    raise;
  end;
end;

function TJSONWebKey.ToPEM(AIncludePrivate: Boolean): TJOSEBytes;
var
  LRSAMaterial: TJOSERSAKeyMaterial;
  LECMaterial: TJOSEECKeyMaterial;
  LWritePrivate: Boolean;
begin
  // Up front, so a key missing a component is named here rather than reported by the provider as
  // a bare "missing key component" from somewhere inside its PEM writer.
  Validate;

  LWritePrivate := AIncludePrivate and IsPrivate;

  case Kty of
    TJOSEKeyType.RSA:
    begin
      LRSAMaterial.Modulus := N.AsBytes;
      LRSAMaterial.PublicExponent := E.AsBytes;
      if LWritePrivate then
      begin
        LRSAMaterial.PrivateExponent := D.AsBytes;
        LRSAMaterial.P := P.AsBytes;
        LRSAMaterial.Q := Q.AsBytes;
        LRSAMaterial.DP := DP.AsBytes;
        LRSAMaterial.DQ := DQ.AsBytes;
        LRSAMaterial.QI := QI.AsBytes;
      end;
      Result := TJOSEProviders.RSAKeyMaterial.ExportPEM(LRSAMaterial, LWritePrivate);
    end;

    TJOSEKeyType.EC:
    begin
      LECMaterial.Curve := Crv.ToECCurve;
      LECMaterial.X := X.AsBytes;
      LECMaterial.Y := Y.AsBytes;
      if LWritePrivate then
        LECMaterial.D := D.AsBytes;
      Result := TJOSEProviders.ECKeyMaterial.ExportPEM(LECMaterial, LWritePrivate);
    end;
  else
    raise EJOSEJWKException.Create(SJOSEJWKToPEMUnsupportedKeyType);
  end;
end;

{$ENDIF}

function TJSONWebKey.ToKeyPair: TKeyPair;
begin
  case Kty of
    TJOSEKeyType.Oct:
      Result := TKeyPair.Create(K, K);
    {$IFDEF RSA_SIGNING}
    TJOSEKeyType.RSA, TJOSEKeyType.EC:
    begin
      Result := TKeyPair.Create;
      try
        // SetAsymmetricKeys rather than the two-argument constructor: that one infers the key type
        // by comparing the halves, so a public-only key - which would otherwise have to carry the
        // same PEM twice - comes back labelled Symmetric.
        if IsPrivate then
          Result.SetAsymmetricKeys(ToPEM(False), ToPEM(True))
        else
          // Left empty on purpose. Repeating the public PEM here would claim a private key this
          // JWK does not have; empty makes PrivateKey.Key.IsEmpty a reliable "cannot sign" test
          // and makes TJWS raise its plain "Key is null" instead of a PEM-parsing error.
          Result.SetAsymmetricKeys(ToPEM(False), TJOSEBytes.Empty);
      except
        Result.Free;
        raise;
      end;
    end;
    {$ENDIF}
  else
    raise EJOSEJWKException.Create(SJOSEJWKToKeyPairUnsupportedKeyType);
  end;
end;

class function TJSONWebKey.FromKeyPair(AKeyPair: TKeyPair; AKty: TJOSEKeyType): TJSONWebKey;
begin
  case AKty of
    TJOSEKeyType.Oct:
      Result := TJSONWebKey.CreateOct(AKeyPair.PrivateKey.Key);
    {$IFDEF RSA_SIGNING}
    TJOSEKeyType.RSA, TJOSEKeyType.EC:
      Result := TJSONWebKey.FromPEM(AKeyPair.PrivateKey.Key);
    {$ENDIF}
  else
    raise EJOSEJWKException.Create(SJOSEJWKFromKeyPairUnsupportedKeyType);
  end;
end;

{ TJSONWebKeySet }

constructor TJSONWebKeySet.Create;
begin
  inherited Create;
  FKeys := TObjectList<TJSONWebKey>.Create(True);
end;

destructor TJSONWebKeySet.Destroy;
begin
  FKeys.Free;
  inherited;
end;

procedure TJSONWebKeySet.AddKey(AKey: TJSONWebKey);
begin
  // Rejected here rather than at the next read, where a nil entry would fault inside SyncJSON
  // with nothing left to point at the call that put it there.
  if not Assigned(AKey) then
    raise EJOSEJWKException.Create(SJOSEJWKSNilKey);
  FKeys.Add(AKey);
end;

function TJSONWebKeySet.Remove(AKey: TJSONWebKey): Boolean;
begin
  // FKeys owns its items, so this destroys AKey rather than just unlinking it.
  Result := Assigned(AKey) and (FKeys.Remove(AKey) >= 0);
end;

procedure TJSONWebKeySet.Clear;
begin
  FKeys.Clear;      // owns its items, so they are freed here
  FSkippedKeys := nil;
  inherited Clear;  // and the document that described them goes too
end;

function TJSONWebKeySet.FindByKid(const AKid: string): TJSONWebKey;
var
  LKey: TJSONWebKey;
begin
  Result := nil;

  // A key carrying no [kid] reports '', so an empty search term would match the first
  // unidentified key in the set - handing an arbitrary key to a caller that asked for a named
  // one. The usual source of an empty term is a JWS header with no [kid] at all, which is
  // precisely when picking a key by identity must fail rather than guess. Callers that want the
  // lone key of a single-key set should read Keys directly.
  if AKid = '' then
    Exit;

  for LKey in FKeys do
    if LKey.Kid = AKid then
      Exit(LKey);
end;

function TJSONWebKeySet.FindByKidAndAlg(const AKid: string; AAlg: TJOSEAlgorithmId): TJSONWebKey;
var
  LKey: TJSONWebKey;
begin
  Result := nil;

  // Same reasoning as FindByKid: an empty term would match the first key with no [kid] of its own.
  if AKid = '' then
    Exit;

  for LKey in FKeys do
    if LKey.Kid = AKid then
      // An absent [alg], or an Unknown request, means "unconstrained". The key's [alg] is read
      // as written: mapping it through TJOSEAlgorithmId would turn an algorithm this library
      // does not implement into Unknown, and so into a key usable with anything.
      if (AAlg = TJOSEAlgorithmId.Unknown) or (LKey.GetStringMember('alg') = '') or
         (LKey.GetStringMember('alg') = AAlg.AsString) then
        Exit(LKey);
end;

procedure TJSONWebKeySet.SyncJSON;
var
  LArray: TJSONArray;
  LKey: TJSONWebKey;
begin
  // Explicitly the base version: the Clear declared on this class discards the keys themselves,
  // which is emphatically not what rebuilding the document from them should do.
  inherited Clear;
  LArray := TJSONArray.Create;
  for LKey in FKeys do
    LArray.AddElement(LKey.Clone);
  TJSONUtils.SetJSONValue('keys', LArray, FJSON);
end;

function TJSONWebKeySet.GetSyncedJSON: TJSONObject;
begin
  SyncJSON;
  Result := FJSON;
end;

function TJSONWebKeySet.GetSyncedEncoded: TJOSEBytes;
begin
  Result := TBase64.Encode(ToJSON);
end;

function TJSONWebKeySet.GetSyncedURLEncoded: TJOSEBytes;
begin
  Result := TBase64.URLEncode(ToJSON);
end;

class function TJSONWebKeySet.FromJSON(const AJSON: string): TJSONWebKeySet;
var
  LParsed: TJSONObject;
  LKeysValue: TJSONValue;
  LKeysArray: TJSONArray;
  LItem: TJSONValue;
  LKtyValue: TJSONValue;
  I: Integer;
  LKey: TJSONWebKey;
  LKnownType: Boolean;
begin
  Result := TJSONWebKeySet.Create;
  try
    LParsed := ParseJSONObject(AJSON, SJOSEJWKSInvalidJSON);
    try
      // RFC 7517 5 makes [keys] required, so an absent or non-array member is a malformed
      // document, not a set that happens to be empty - the two read very differently when what
      // you are looking at is an errored JWKS endpoint response. An empty array is legal and
      // does yield an empty set. (nil is TJSONArray is False, covering the absent case too.)
      LKeysValue := LParsed.GetValue('keys');
      if not (LKeysValue is TJSONArray) then
        raise EJOSEJWKException.Create(SJOSEJWKSMissingKeys);

      LKeysArray := TJSONArray(LKeysValue);
      for I := 0 to LKeysArray.Count - 1 do
      begin
        // Checked before cloning: a hard cast on a non-object element would raise EInvalidCast
        // and leak the clone.
        LItem := LKeysArray.Items[I];
        if not (LItem is TJSONObject) then
          raise EJOSEJWKException.Create(SJOSEJWKSInvalidKeyElement);

        // [kty] is REQUIRED (RFC 7517 4.1), so a key without a non-empty string [kty] is
        // malformed, not of an unknown type. Only the latter is skipped below. TJSONNumber
        // descends from TJSONString, hence the second test.
        LKtyValue := TJSONObject(LItem).GetValue('kty');
        if not (LKtyValue is TJSONString) or (LKtyValue is TJSONNumber) or
          (TJSONString(LKtyValue).Value = '') then
          raise EJOSEJWKException.Create(SJOSEJWKMissingKty);

        // The key only belongs to the set once it is added, so anything that fails while it is
        // being filled in has to free it here.
        LKey := TJSONWebKey.Create;
        try
          LKey.SetNewJSON(LItem.Clone as TJSONObject);

          // RFC 7517 5: implementations SHOULD ignore keys whose [kty] they do not understand.
          // Issuers add such keys (OKP, when they start offering EdDSA) next to the RSA and EC
          // ones, and failing the whole document would stop those from verifying as well.
          // [kty] is case-sensitive, so a value like "Rsa" is unknown too and is skipped.
          LKnownType := True;
          try
            LKey.Kty; // [kty] is present (checked above), so this only fails if it is unrecognized
          except
            on EJOSEJWKException do
              LKnownType := False;
          end;
        except
          LKey.Free;
          raise;
        end;

        if LKnownType then
          Result.FKeys.Add(LKey)
        else
        begin
          LKey.Free;
          SetLength(Result.FSkippedKeys, Length(Result.FSkippedKeys) + 1);
          Result.FSkippedKeys[High(Result.FSkippedKeys)] := JOSE.Core.Base.ToJSON(LItem);
        end;
      end;
    finally
      LParsed.Free;
    end;
  except
    Result.Free;
    raise;
  end;
end;

function TJSONWebKeySet.ToJSON: string;
begin
  SyncJSON;
  Result := JOSE.Core.Base.ToJSON(FJSON);
end;

function TJSONWebKeySet.ToPublicJWKSet: TJSONWebKeySet;
var
  LKey: TJSONWebKey;
begin
  Result := TJSONWebKeySet.Create;
  try
    for LKey in FKeys do
      if LKey.Kty <> TJOSEKeyType.Oct then
        Result.AddKey(LKey.ToPublicJWK);
  except
    Result.Free;
    raise;
  end;
end;

end.
