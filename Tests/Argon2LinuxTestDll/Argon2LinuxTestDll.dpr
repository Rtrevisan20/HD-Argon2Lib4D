program Argon2LinuxTestDll;

{******************************************************************************}
{  HD-Argon2Lib4D - Comparacao com a libargon2.so oficial em C (Linux64).      }
{                                                                              }
{  Carrega a libargon2.so que estiver junto do executavel e roda as duas       }
{  implementacoes no mesmo processo:                                           }
{    1. Ambiente e qual .so foi carregada.                                     }
{    2. Correcao da .so: 120 vetores-ouro.                                     }
{    3. Compatibilidade: uma aceita os hashes da outra.                        }
{    4. Logins em sequencia, ALTERNANDO C e Pascal.                            }
{    5. Logins simultaneos, em rodadas alternadas.                             }
{    6. Login preso em 1 nucleo: trabalho total de CPU de cada lib.            }
{    7. Fachada THDArgon2: VerifyPassword sem memoria e HashRaw com salt,      }
{       conferidos contra o C.                                                 }
{                                                                              }
{  Exit code: 0 = tudo passou, 1 = houve falha, 2 = argumento ou .so invalidos }
{******************************************************************************}

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  System.Classes,
  System.Math,
  System.Diagnostics,
  System.Generics.Collections,
  Posix.Base,
  Posix.Dlfcn,
  HDArgon2Lib4D.Types,
  HDArgon2Lib4D.Simd,
  HDArgon2Lib4D.Api,
  HDArgon2Lib4D;

type
  TGolden = record
    AType: TArgon2Type;
    Version: UInt32;
    MCost: UInt32;
    TCost: UInt32;
    Parallelism: UInt32;
    TagLen: Integer;
    Tag: string;
  end;

{ Mesmos vetores do teste de estresse (gerados pela referencia C) }
{$I ..\Argon2StressTest\Argon2StressGolden.inc}

type
  { Assinaturas de include/argon2.h; o tipo do Argon2 e um enum C (int) }
  THashFunc = function(t_cost, m_cost, parallelism: UInt32; pwd: Pointer;
    pwdlen: NativeUInt; salt: Pointer; saltlen: NativeUInt; hash: Pointer;
    hashlen: NativeUInt; encoded: PAnsiChar; encodedlen: NativeUInt;
    atype: Integer; version: UInt32): Integer; cdecl;
  TVerifyFunc = function(encoded: PAnsiChar; pwd: Pointer;
    pwdlen: NativeUInt): Integer; cdecl;

  TEngine = (enC, enPascal);

  TStats = record
    Mean, Dev, Median, Min, P95, Cpu, PerSecond, Response, Worst: Double;
  end;

const
  ENGINE_NAME: array [TEngine] of string = ('C (libargon2.so)', 'Pascal (HD-Argon2Lib4D)');
  SENHA: UTF8String = 'Senha-de-teste-123';
  SALT: UTF8String = 'salt-de-teste-16';

var
  GMemory: Integer = 126976;     { KiB (124 MiB) }
  GIterations: Integer = 4;
  GParallelism: Integer = 4;
  GLogins: Integer = 50;
  GSimultaneous: Integer = 4;
  GLib: string = '';
  GPass: Integer = 0;
  GFail: Integer = 0;

  CHash: THashFunc;
  CVerify: TVerifyFunc;
  GStats: array [TEngine] of TStats;

procedure Check(const aOk: Boolean; const aName: string);
begin
  if aOk then
  begin
    Inc(GPass);
    Writeln('  PASS  ', aName);
  end
  else
  begin
    Inc(GFail);
    Writeln('  FAIL  ', aName);
  end;
  Flush(Output);
end;

procedure Title(const aText: string);
begin
  Writeln;
  Writeln('== ', aText, ' ==');
  Flush(Output);
end;

function Num(const aValue: Double): string;
begin
  Result := FormatFloat('0.0', aValue, TFormatSettings.Invariant);
end;

{ --- afinidade de CPU (glibc) --------------------------------------------------- }
type
  TCpuMask = array [0 .. 15] of UInt64;  { cpu_set_t: 1024 CPUs }

function sched_getaffinity(pid: Integer; size: NativeUInt;
  mask: Pointer): Integer; cdecl; external libc name _PU + 'sched_getaffinity';
function sched_setaffinity(pid: Integer; size: NativeUInt;
  mask: Pointer): Integer; cdecl; external libc name _PU + 'sched_setaffinity';

{ Le ate o fim: arquivos de /proc informam tamanho zero }
function ReadText(const aFile: string): string;
var
  fs: TFileStream;
  all: TBytesStream;
  buf: array [0 .. 4095] of Byte;
  n: Integer;
begin
  fs := TFileStream.Create(aFile, fmOpenRead or fmShareDenyNone);
  try
    all := TBytesStream.Create;
    try
      repeat
        n := fs.Read(buf, SizeOf(buf));
        if n > 0 then
          all.WriteBuffer(buf, n);
      until n <= 0;
      Result := TEncoding.UTF8.GetString(all.Bytes, 0, Integer(all.Size));
    finally
      all.Free;
    end;
  finally
    fs.Free;
  end;
end;

{ --- libargon2.so ------------------------------------------------------------- }
function LoadC(out aError: string): Boolean;
var
  dir, name: string;
  names: TArray<string>;
  lib: HMODULE;
begin
  Result := False;
  dir := ExtractFilePath(ExpandFileName(ParamStr(0)));
  if GLib <> '' then
    names := [GLib]
  else
    { so ao lado do executavel: evita medir a .so do sistema sem querer }
    names := [dir + 'libargon2.so', dir + 'libargon2.so.1'];

  lib := 0;
  aError := '';
  for name in names do
  begin
    lib := LoadLibrary(PChar(name));
    if lib <> 0 then
      Break;
    aError := aError + '  ' + name + ': ' + string(UTF8String(dlerror)) + sLineBreak;
  end;
  if lib = 0 then
    Exit;

  @CHash := GetProcAddress(lib, 'argon2_hash');
  @CVerify := GetProcAddress(lib, 'argon2id_verify');
  Result := Assigned(CHash) and Assigned(CVerify);
  if not Result then
    aError := '  ' + name + ': faltam as funcoes argon2_hash/argon2id_verify';
end;

{ Caminho real da .so carregada, segundo o kernel }
function LoadedLibPath: string;
var
  line: string;
begin
  Result := '?';
  for line in ReadText('/proc/self/maps').Split([#10]) do
    if line.Contains('argon2') and line.Contains('.so') then
      Exit(line.Substring(line.IndexOf('/')));
end;

{ --- as duas implementacoes, com a mesma interface ------------------------------ }
function MakeHash(const aEngine: TEngine; const aM, aT, aP: UInt32): AnsiString;
var
  buf: array [0 .. 255] of AnsiChar;
  rc: Integer;
begin
  FillChar(buf, SizeOf(buf), 0);
  if aEngine = enC then
    rc := CHash(aT, aM, aP, PAnsiChar(SENHA), Length(SENHA), PAnsiChar(SALT),
      Length(SALT), nil, 32, @buf[0], SizeOf(buf), Ord(Argon2_id),
      ARGON2_VERSION_13)
  else
    rc := argon2_hash(aT, aM, aP, PAnsiChar(SENHA), Length(SENHA),
      PAnsiChar(SALT), Length(SALT), nil, 32, @buf[0], SizeOf(buf), Argon2_id,
      ARGON2_VERSION_13);
  if rc <> ARGON2_OK then
    raise Exception.CreateFmt('%s: erro %d ao gerar o hash (%s)',
      [ENGINE_NAME[aEngine], rc, string(AnsiString(argon2_error_message(rc)))]);
  Result := AnsiString(PAnsiChar(@buf[0]));
end;

function Verify(const aEngine: TEngine; const aHash: AnsiString;
  const aPwd: UTF8String): Integer;
begin
  if aEngine = enC then
    Result := CVerify(PAnsiChar(aHash), PAnsiChar(aPwd), Length(aPwd))
  else
    Result := argon2id_verify(PAnsiChar(aHash), PAnsiChar(aPwd), Length(aPwd));
end;

{ --- 1 ------------------------------------------------------------------------ }
procedure SectionEnvironment;
var
  line, path: string;
begin
  Title('1. Ambiente');
  for line in ReadText('/proc/cpuinfo').Split([#10]) do
    if line.StartsWith('model name') then
    begin
      Writeln('  CPU         : ', line.Substring(line.IndexOf(':') + 1).Trim);
      Break;
    end;
  Writeln('  CPUs logicas: ', TThread.ProcessorCount);
  if not SimdAvailable then
    path := 'escalar'
  else if SimdAvx2 then
    path := 'AVX2'
  else if SimdAvx then
    path := 'AVX'
  else
    path := 'SSE2';
  Writeln('  Pascal usa  : ', path);
  Writeln('  C usa       : ', LoadedLibPath);
end;

{ --- 2 ------------------------------------------------------------------------ }
procedure SectionGolden;
var
  i, k, rc, bad: Integer;
  pwd, salt: array [0 .. 15] of Byte;
  tag: array [0 .. 63] of Byte;
  hex: string;
begin
  Title('2. Correcao da libargon2.so');
  FillChar(pwd, SizeOf(pwd), 1);
  FillChar(salt, SizeOf(salt), 2);
  bad := 0;
  for i := 0 to GOLDEN_COUNT - 1 do
  begin
    rc := CHash(GOLDEN[i].TCost, GOLDEN[i].MCost, GOLDEN[i].Parallelism,
      @pwd[0], 16, @salt[0], 16, @tag[0], GOLDEN[i].TagLen, nil, 0,
      Ord(GOLDEN[i].AType), GOLDEN[i].Version);
    hex := '';
    for k := 0 to GOLDEN[i].TagLen - 1 do
      hex := hex + IntToHex(tag[k], 2);
    if (rc <> ARGON2_OK) or not SameText(hex, GOLDEN[i].Tag) then
      Inc(bad);
  end;
  Check(bad = 0, Format('%d/%d vetores-ouro', [GOLDEN_COUNT - bad, GOLDEN_COUNT]));
end;

{ --- 3 ------------------------------------------------------------------------ }
procedure SectionInterop;
var
  hc, hp: AnsiString;
begin
  Title('3. Compatibilidade entre as duas');
  hc := MakeHash(enC, GMemory, GIterations, GParallelism);
  hp := MakeHash(enPascal, GMemory, GIterations, GParallelism);
  Check(hc = hp, 'mesma senha e salt geram o mesmo hash');
  Check(Verify(enPascal, hc, SENHA) = ARGON2_OK, 'Pascal aceita o hash do C');
  Check(Verify(enC, hp, SENHA) = ARGON2_OK, 'C aceita o hash do Pascal');
  Check((Verify(enC, hp, 'errada') = ARGON2_VERIFY_MISMATCH) and
    (Verify(enPascal, hc, 'errada') = ARGON2_VERIFY_MISMATCH),
    'as duas recusam a senha errada');
end;

{ --- 4 ------------------------------------------------------------------------ }
procedure SectionSequential;
var
  e: TEngine;
  h: AnsiString;
  times: array [TEngine] of TArray<Double>;
  i, k, errors: Integer;
  sw: TStopwatch;
begin
  Title(Format('4. %d logins em sequencia de cada, alternados (m=%d KiB, t=%d, p=%d)',
    [GLogins, GMemory, GIterations, GParallelism]));
  h := MakeHash(enC, GMemory, GIterations, GParallelism);
  errors := 0;
  for e := Low(TEngine) to High(TEngine) do
  begin
    Verify(e, h, SENHA);  { aquecimento, fora da medicao }
    SetLength(times[e], GLogins);
  end;

  for i := 0 to GLogins - 1 do
    for k := 0 to 1 do
    begin
      { inverte quem comeca a cada volta }
      e := TEngine((i + k) mod 2);
      sw := TStopwatch.StartNew;
      if Verify(e, h, SENHA) <> ARGON2_OK then
        Inc(errors);
      times[e][i] := sw.Elapsed.TotalMilliseconds;
    end;
  Check(errors = 0, Format('%d logins no C + %d no Pascal, %d erro(s)',
    [GLogins, GLogins, errors]));

  for e := Low(TEngine) to High(TEngine) do
  begin
    GStats[e].Mean := Mean(times[e]);
    GStats[e].Dev := PopnStdDev(times[e]);
    TArray.Sort<Double>(times[e]);
    GStats[e].Median := times[e][GLogins div 2];
    GStats[e].Min := times[e][0];
    GStats[e].P95 := times[e][Min(GLogins - 1, Ceil(GLogins * 0.95) - 1)];
  end;
end;

{ --- 5 ------------------------------------------------------------------------ }
type
  TLoginWorker = class(TThread)
  protected
    procedure Execute; override;
  public
    Engine: TEngine;
    Hash: AnsiString;
    Count: Integer;
    Errors: Integer;
    Times: TArray<Double>;
  end;

procedure TLoginWorker.Execute;
var
  i: Integer;
  sw: TStopwatch;
begin
  SetLength(Times, Count);
  for i := 0 to Count - 1 do
  begin
    sw := TStopwatch.StartNew;
    if Verify(Engine, Hash, SENHA) <> ARGON2_OK then
      Inc(Errors);
    Times[i] := sw.Elapsed.TotalMilliseconds;
  end;
end;

procedure SectionSimultaneous;
const
  ROUNDS = 4;
var
  e: TEngine;
  h: AnsiString;
  times: array [TEngine] of TArray<Double>;
  elapsed: array [TEngine] of Double;
  list: TObjectList<TLoginWorker>;
  w: TLoginWorker;
  turn, k, i, count, errors: Integer;
  sw: TStopwatch;
begin
  Title(Format('5. %d logins simultaneos (~%d MiB de RAM), %d rodadas alternadas',
    [GSimultaneous, Int64(GSimultaneous) * GMemory div 1024, ROUNDS]));
  h := MakeHash(enC, GMemory, GIterations, GParallelism);
  count := Max(1, Round(GLogins / GSimultaneous / ROUNDS));
  errors := 0;
  for e := Low(TEngine) to High(TEngine) do
    elapsed[e] := 0;

  for turn := 0 to ROUNDS - 1 do
    for k := 0 to 1 do
    begin
      e := TEngine((turn + k) mod 2);
      list := TObjectList<TLoginWorker>.Create(True);
      try
        for i := 1 to GSimultaneous do
        begin
          w := TLoginWorker.Create(True);
          w.Engine := e;
          w.Hash := h;
          w.Count := count;
          list.Add(w);
        end;
        sw := TStopwatch.StartNew;
        for w in list do
          w.Start;
        for w in list do
        begin
          w.WaitFor;
          Inc(errors, w.Errors);
          times[e] := times[e] + w.Times;
        end;
        elapsed[e] := elapsed[e] + sw.Elapsed.TotalMilliseconds;
      finally
        list.Free;
      end;
    end;
  Check(errors = 0, Format('%d logins no C + %d no Pascal, %d erro(s)',
    [Length(times[enC]), Length(times[enPascal]), errors]));

  for e := Low(TEngine) to High(TEngine) do
  begin
    TArray.Sort<Double>(times[e]);
    GStats[e].PerSecond := Length(times[e]) * 1000 / elapsed[e];
    GStats[e].Response := times[e][Length(times[e]) div 2];
    GStats[e].Worst := times[e][High(times[e])];
  end;
end;

{ --- 6 ------------------------------------------------------------------------ }
{ Prende o login em um nucleo: o relogio passa a ser o trabalho total de CPU.
  A contagem do kernel (getrusage etc.) nao serve para comparar: ela perde parte
  do tempo das threads muito curtas que o C cria e destroi a cada etapa. }
procedure SectionOneCore;
const
  REPS = 5;
var
  saved, one: TCpuMask;
  e: TEngine;
  h: AnsiString;
  times: array [TEngine] of TArray<Double>;
  i, k, errors: Integer;
  sw: TStopwatch;
begin
  Title(Format('6. %d logins de cada em 1 nucleo so (trabalho total de CPU)', [REPS]));
  FillChar(saved, SizeOf(saved), 0);
  FillChar(one, SizeOf(one), 0);
  if sched_getaffinity(0, SizeOf(saved), @saved) < 0 then
    RaiseLastOSError;
  { ultimo nucleo permitido: o primeiro costuma atender as interrupcoes }
  for i := 1023 downto 0 do
    if (saved[i div 64] shr (i mod 64)) and 1 = 1 then
    begin
      one[i div 64] := UInt64(1) shl (i mod 64);
      Break;
    end;

  h := MakeHash(enC, GMemory, GIterations, GParallelism);
  errors := 0;
  { as threads criadas pelas libs herdam a afinidade desta }
  if sched_setaffinity(0, SizeOf(one), @one) <> 0 then
    RaiseLastOSError;
  try
    for i := 0 to REPS - 1 do
      for k := 0 to 1 do
      begin
        e := TEngine((i + k) mod 2);
        sw := TStopwatch.StartNew;
        if Verify(e, h, SENHA) <> ARGON2_OK then
          Inc(errors);
        times[e] := times[e] + [sw.Elapsed.TotalMilliseconds];
      end;
  finally
    sched_setaffinity(0, SizeOf(saved), @saved);
  end;
  Check(errors = 0, Format('%d logins no C + %d no Pascal, %d erro(s)',
    [REPS, REPS, errors]));
  for e := Low(TEngine) to High(TEngine) do
  begin
    TArray.Sort<Double>(times[e]);
    GStats[e].Cpu := times[e][REPS div 2];
  end;
end;

{ --- 7 ------------------------------------------------------------------------ }
type
  TRLimit = record
    Soft, Hard: UInt64;
  end;

function getrlimit(resource: Integer; var lim: TRLimit): Integer; cdecl;
  external libc name _PU + 'getrlimit';
function setrlimit(resource: Integer; var lim: TRLimit): Integer; cdecl;
  external libc name _PU + 'setrlimit';

{ Memoria virtual atual do processo, em bytes }
function VirtualBytes: UInt64;
var
  line: string;
begin
  for line in ReadText('/proc/self/status').Split([#10]) do
    if line.StartsWith('VmSize:') then
      Exit(StrToUInt64(line.Substring(7).Replace('kB', '').Trim) * 1024);
  raise Exception.Create('VmSize nao encontrado em /proc/self/status');
end;

{ Resposta da fachada: 1 = aceita, 0 = recusada, negativo = codigo do EHDArgon2 }
function FacadeVerify(const aHash, aPwd: string): Integer;
begin
  try
    Result := Ord(THDArgon2.VerifyPassword(aHash, aPwd));
  except
    on E: EHDArgon2 do
      Result := E.Code;
  end;
end;

procedure SectionFacade;
const
  RLIMIT_AS = 9;
  HASH_KIB = 126976;                   { 124 MiB, seja qual for o --m }
  FOLGA = UInt64(32) * 1024 * 1024;    { nao cabe o hash, cabe o resto }
var
  h: AnsiString;
  pwd: string;
  old, low: TRLimit;
  rcC, rcRight, rcWrong: Integer;
  raw, salt, fromC: TBytes;

  function RawInC(const aPwd: UTF8String): Boolean;
  begin
    SetLength(fromC, Length(raw));
    Result := (CHash(GIterations, GMemory, GParallelism, PAnsiChar(aPwd),
      Length(aPwd), @salt[0], Length(salt), @fromC[0], Length(fromC), nil, 0,
      Ord(Argon2_id), ARGON2_VERSION_13) = ARGON2_OK) and
      CompareMem(@raw[0], @fromC[0], Length(raw));
  end;

begin
  Title('7. Fachada THDArgon2: VerifyPassword e HashRaw');
  pwd := string(SENHA);
  h := MakeHash(enC, HASH_KIB, 1, GParallelism);

  Check((FacadeVerify(string(h), pwd) = 1) and
    (FacadeVerify(string(h), 'errada') = 0),
    'VerifyPassword: aceita a senha certa e recusa a errada (hash do C)');
  Check((FacadeVerify('', pwd) = 0) and
    (FacadeVerify('$argon2id$lixo', pwd) = 0),
    'VerifyPassword: texto que nao e hash devolve False');

  { Limita a memoria do processo: os 124 MiB do hash nao cabem mais }
  if getrlimit(RLIMIT_AS, old) <> 0 then
    RaiseLastOSError;
  low := old;
  low.Soft := VirtualBytes + FOLGA;
  if setrlimit(RLIMIT_AS, low) <> 0 then
    RaiseLastOSError;
  try
    rcC := Verify(enC, h, SENHA);
    rcRight := FacadeVerify(string(h), pwd);
    rcWrong := FacadeVerify(string(h), 'errada');
  finally
    setrlimit(RLIMIT_AS, old);
  end;
  Check(rcC = ARGON2_MEMORY_ALLOCATION_ERROR,
    Format('C sem memoria: erro %d', [rcC]));
  Check((rcRight = rcC) and (rcWrong = rcC),
    Format('VerifyPassword sem memoria: EHDArgon2 com o mesmo erro (%d), ' +
    'nao "senha errada"', [rcRight]));
  Check(FacadeVerify(string(h), pwd) = 1,
    'VerifyPassword volta a aceitar a senha quando ha memoria');

  THDArgon2.Mode := Argon2_id;
  THDArgon2.Memory := GMemory;
  THDArgon2.Iterations := GIterations;
  THDArgon2.Parallelism := GParallelism;
  raw := THDArgon2.HashRaw(pwd, salt);
  Check(RawInC(SENHA) and not RawInC('errada'),
    'HashRaw: com o salt devolvido, o C chega ao mesmo hash');
  fromC := THDArgon2.HashRawWithSalt(pwd, salt);
  Check((Length(fromC) = Length(raw)) and
    CompareMem(@raw[0], @fromC[0], Length(raw)),
    'HashRawWithSalt: recalcula o mesmo hash');
end;

{ --- resumo ------------------------------------------------------------------- }
procedure Row(const aName: string; const aC, aPascal: Double);
begin
  Writeln('  ', aName.PadRight(26), Num(aC).PadLeft(10), Num(aPascal).PadLeft(10),
    (FormatFloat('+0;-0;0', (aPascal / aC - 1) * 100) + '%').PadLeft(12));
end;

procedure Summary;
var
  c, p: TStats;
begin
  c := GStats[enC];
  p := GStats[enPascal];
  Title('COMPARACAO');
  Writeln('  ', ''.PadRight(26), 'C (.so)'.PadLeft(10), 'Pascal'.PadLeft(10),
    'diferenca'.PadLeft(12));
  Row('Login: media (ms)', c.Mean, p.Mean);
  Row('Login: desvio (ms)', c.Dev, p.Dev);
  Row('Login: mediana (ms)', c.Median, p.Median);
  Row('Login: minimo (ms)', c.Min, p.Min);
  Row('Login: p95 (ms)', c.P95, p.P95);
  Row('Simultaneos: logins/s', c.PerSecond, p.PerSecond);
  Row('Simultaneos: mediana (ms)', c.Response, p.Response);
  Row('Simultaneos: pior (ms)', c.Worst, p.Worst);
  Row('Em 1 nucleo (ms)', c.Cpu, p.Cpu);
  Writeln;
  Writeln('  Em ms, negativo = Pascal mais rapido. Em logins/s, positivo = Pascal melhor.');
end;

{ --- argumentos --------------------------------------------------------------- }
procedure Usage;
begin
  Writeln('Uso: ./Argon2LinuxTestDll [opcoes]');
  Writeln('  A libargon2.so deve estar na mesma pasta do executavel.');
  Writeln('  --lib=ARQ    usa outra .so (caminho completo)');
  Writeln('  --logins=N   logins medidos de cada lib      (padrao 50)');
  Writeln('  --simult=N   logins ao mesmo tempo           (padrao 4)');
  Writeln('  --m=KiB      memoria por hash                (padrao 126976 = 124 MiB)');
  Writeln('  --t=N        iteracoes                       (padrao 4)');
  Writeln('  --p=N        paralelismo                     (padrao 4)');
  Writeln('  --help       mostra esta ajuda');
end;

function ParseArgs: Boolean;
var
  i, value: Integer;
  parts: TArray<string>;
begin
  for i := 1 to ParamCount do
  begin
    parts := ParamStr(i).Split(['='], 2);
    if (Length(parts) <> 2) or (parts[1] = '') then
      Exit(False);
    if parts[0] = '--lib' then
    begin
      GLib := ExpandFileName(parts[1]);
      Continue;
    end;
    if not TryStrToInt(parts[1], value) or (value < 1) then
      Exit(False);
    if parts[0] = '--logins' then
      GLogins := value
    else if parts[0] = '--simult' then
      GSimultaneous := value
    else if parts[0] = '--m' then
      GMemory := value
    else if parts[0] = '--t' then
      GIterations := value
    else if parts[0] = '--p' then
      GParallelism := value
    else
      Exit(False);
  end;
  Result := True;
end;

var
  error: string;
begin
  if FindCmdLineSwitch('-help') or FindCmdLineSwitch('help') then
  begin
    Usage;
    Exit;
  end;
  if not ParseArgs then
  begin
    Writeln('Argumento invalido.');
    Usage;
    ExitCode := 2;
    Exit;
  end;
  if not LoadC(error) then
  begin
    Writeln('Nao consegui carregar a libargon2.so:');
    Writeln(error);
    Writeln('Copie a libargon2.so para a pasta do executavel ou use --lib=ARQ.');
    ExitCode := 2;
    Exit;
  end;

  try
    Writeln('HD-Argon2Lib4D x libargon2.so (C)');
    SectionEnvironment;
    SectionGolden;
    SectionInterop;
    SectionSequential;
    SectionSimultaneous;
    SectionOneCore;
    SectionFacade;
    Summary;
  except
    on E: Exception do
      Check(False, 'excecao: ' + E.ClassName + ': ' + E.Message);
  end;

  Writeln;
  Writeln(Format('RESULTADO: %d PASS, %d FAIL', [GPass, GFail]));
  if GFail > 0 then
    ExitCode := 1;
end.
