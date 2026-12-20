{******************************************************************************}
{                                                                              }
{  Delphi JOSE-JWT Library                                                     }
{  Copyright (c) 2015 Paolo Rossi                                              }
{  https://github.com/paolo-rossi/delphi-jose-jwt                              }
{                                                                              }
{  Licensed under the MIT license                                              }
{                                                                              }
{******************************************************************************}
unit JOSE.Tests.Utils;

interface

uses
  System.SysUtils, System.Classes, System.Rtti, System.JSON;

type

  TTestUtils = class
  public
    class function ExpectedFromFile(const AFileName: string): string;

    /// <summary>
    ///   Runs AProc and returns the class of the exception it raised, or nil. A fault (access violation, range
    ///   error) is raised again: the point of the helpers using it is that bad input is refused, not crashed on.
    /// </summary>
    class function RaisedClass(const AProc: TProc): ExceptClass;
  end;

implementation

uses
  System.IOUtils;

class function TTestUtils.RaisedClass(const AProc: TProc): ExceptClass;
begin
  Result := nil;
  try
    AProc();
  except
    on E: EAccessViolation do
      raise;
    on E: ERangeError do
      raise;
    on E: Exception do
      Result := ExceptClass(E.ClassType);
  end;
end;

class function TTestUtils.ExpectedFromFile(const AFileName: string): string;
var
  LReader: TStreamReader;
begin
  LReader := TStreamReader.Create(AFileName, TEncoding.UTF8);
  try
    Result := LReader.ReadToEnd;
  finally
    LReader.Free;
  end;
end;

end.
