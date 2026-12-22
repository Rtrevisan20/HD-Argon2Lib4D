program Argon2LinuxTest;

{******************************************************************************}
{  HD-Argon2Lib4D - Teste para servidor Linux (Delphi, plataforma Linux64).    }
{                                                                              }
{    1. Ambiente: distro, CPU, memoria e caminho (AVX2/AVX/SSE2/escalar).      }
{    2. Correcao: 120 vetores-ouro da referencia C em cada caminho disponivel. }
{    3. Fachada THDArgon2 + hash gerado pelo argon2 oficial em C.              }
{    4. Falha do sistema ao criar threads: nao trava e o hash nao muda.        }
{    5. Concorrencia: varias threads verificando senhas ao mesmo tempo.        }
{    6. Logins em sequencia: media, desvio, mediana, p95 e CPU por login.      }
{    7. Logins simultaneos: vazao e tempo de resposta.                         }
{    8. Tempo de cada caminho (AVX2/AVX/SSE2) que esta CPU suporta.            }
{                                                                              }
{  Exit code: 0 = tudo passou, 1 = houve falha, 2 = argumento invalido.        }
{******************************************************************************}

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  System.Classes,
  System.Math,
  System.Diagnostics,
  System.Generics.Collections,
  HDArgon2Lib4D.Types,
  HDArgon2Lib4D.Simd,
  HDArgon2Lib4D.Core,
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

const
  SENHA = 'Senha-de-teste-123-ção';
  TIMEOUT_MS = 20000;

var
  GMemory: Integer = 126976;     { KiB (124 MiB) }
  GIterations: Integer = 4;
  GParallelism: Integer = 4;
  GLogins: Integer = 50;
  GSimultaneous: Integer = 4;
  GPass: Integer = 0;
  GFail: Integer = 0;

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

function Ms(const aValue: Double): string;
begin
  Result := FormatFloat('0.0', aValue, TFormatSettings.Invariant);
end;

{ Le ate o fim: arquivos de /proc e /sys informam tamanho errado (0 ou 4096),
  entao TFile.ReadAllText nao serve para eles. }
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

{ Primeira linha do arquivo que comeca com aKey, sem a chave ('' se nao houver) }
function FileValue(const aFile, aKey, aSep: string): string;
var
  line: string;
begin
  Result := '';
  try
    for line in ReadText(aFile).Split([#10]) do
      if line.StartsWith(aKey) then
        Exit(line.Substring(line.IndexOf(aSep) + 1).Trim([' ', #9, #13, '"']));
  except
    on E: Exception do
      Result := '';
  end;
end;

{ CPU (usuario + kernel) gasta pelo processo, em ms. -1 se indisponivel.
  Campos 14 e 15 de /proc/self/stat, em ticks de 10 ms. }
function ProcessCpuMs: Double;
var
  s: string;
  f: TArray<string>;
begin
  try
    s := ReadText('/proc/self/stat');
    { o nome do processo (campo 2) pode ter espacos: corta depois do ')' }
    f := s.Substring(s.LastIndexOf(')') + 2).Split([' ']);
    Result := (StrToInt64(f[11]) + StrToInt64(f[12])) * 10.0;
  except
    on E: Exception do
      Result := -1;
  end;
end;

function ActivePath: string;
begin
  if not SimdAvailable then
    Result := 'escalar (lento)'
  else if SimdAvx2 then
    Result := 'AVX2'
  else if SimdAvx then
    Result := 'AVX'
  else
    Result := 'SSE2';
end;

procedure SetLoginConfig;
begin
  THDArgon2.Mode := Argon2_id;
  THDArgon2.Memory := GMemory;
  THDArgon2.Iterations := GIterations;
  THDArgon2.Parallelism := GParallelism;
end;

{ --- 1 ------------------------------------------------------------------------ }
procedure SectionEnvironment;
var
  thp: string;
begin
  Title('1. Ambiente');
  Writeln('  Sistema     : ', FileValue('/etc/os-release', 'PRETTY_NAME', '='));
  Writeln('  CPU         : ', FileValue('/proc/cpuinfo', 'model name', ':'));
  Writeln('  CPUs logicas: ', TThread.ProcessorCount);
  Writeln('  Memoria     : ', FileValue('/proc/meminfo', 'MemAvailable', ':'),
    ' disponivel');
  try
    thp := ReadText('/sys/kernel/mm/transparent_hugepage/enabled').Trim;
  except
    on E: Exception do
      thp := 'indisponivel';
  end;
  Writeln('  Huge pages  : ', thp);
  Writeln('  Caminho     : ', ActivePath);
  if thp.Contains('[never]') then
    Writeln('  Aviso: huge pages desligadas; o hash fica um pouco mais lento.');
  if not SimdAvx2 then
    Writeln('  Aviso: sem AVX2 nesta CPU (ou VM); o hash fica mais lento.');
end;

{ --- 2 ------------------------------------------------------------------------ }
procedure GoldenPath(const aName: string);
var
  i, k, rc, bad: Integer;
  pwd, salt: array [0 .. 15] of Byte;
  tag: array [0 .. 63] of Byte;
  hex: string;
begin
  FillChar(pwd, SizeOf(pwd), 1);
  FillChar(salt, SizeOf(salt), 2);
  bad := 0;
  for i := 0 to GOLDEN_COUNT - 1 do
  begin
    rc := argon2_hash(GOLDEN[i].TCost, GOLDEN[i].MCost, GOLDEN[i].Parallelism,
      @pwd[0], 16, @salt[0], 16, @tag[0], GOLDEN[i].TagLen, nil, 0,
      GOLDEN[i].AType, GOLDEN[i].Version);
    hex := '';
    for k := 0 to GOLDEN[i].TagLen - 1 do
      hex := hex + IntToHex(tag[k], 2);
    if (rc <> ARGON2_OK) or not SameText(hex, GOLDEN[i].Tag) then
      Inc(bad);
  end;
  Check(bad = 0, Format('%s: %d/%d vetores-ouro',
    [aName, GOLDEN_COUNT - bad, GOLDEN_COUNT]));
end;

procedure SectionGolden;
var
  avail, avx2, avx: Boolean;
begin
  Title('2. Correcao contra a referencia C');
  avail := SimdAvailable;
  avx2 := SimdAvx2;
  avx := SimdAvx;
  try
    if avail and avx2 then
      GoldenPath('AVX2');
    SimdAvx2 := False;
    if avail and avx then
      GoldenPath('AVX');
    if avail then
    begin
      SimdAvx := False;
      GoldenPath('SSE2');
    end;
    SimdAvailable := False;
    GoldenPath('Escalar');
  finally
    SimdAvailable := avail;
    SimdAvx2 := avx2;
    SimdAvx := avx;
  end;
end;

{ --- 3 ------------------------------------------------------------------------ }
procedure SectionFacade;
const
  { Gerados pelo phc-winner-argon2 oficial (C) para a senha "password" }
  C_HASH_I = '$argon2i$v=19$m=65536,t=2,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG';
  C_HASH_ID = '$argon2id$v=19$m=19456,t=3,p=4$c29tZXNhbHQxMjM0NTY3OA' +
    '$+qDVdFJR2NIq1sFETWncGH5Ln6ZSh2yLguZqzHhQEVo';
  { Pede 4 TiB: a alocacao falha em qualquer servidor comum }
  HUGE_HASH = '$argon2id$v=19$m=4294967295,t=1,p=1$c29tZXNhbHQxMjM0NTY3OA' +
    '$+qDVdFJR2NIq1sFETWncGH5Ln6ZSh2yLguZqzHhQEVo';
var
  h1, h2: string;
  raw, again, salt: TBytes;
  rc: Integer;
begin
  Title('3. Fachada THDArgon2');
  h1 := THDArgon2.HashPassword(SENHA);
  h2 := THDArgon2.HashPassword(SENHA);
  Check(THDArgon2.VerifyPassword(h1, SENHA), 'senha certa e aceita');
  Check(not THDArgon2.VerifyPassword(h1, SENHA + 'x'), 'senha errada e recusada');
  Check(h1 <> h2, 'salt aleatorio: a mesma senha gera hashes diferentes');
  Check(not THDArgon2.NeedsRehash(h1), 'NeedsRehash = False com a config atual');
  Check(THDArgon2.VerifyPassword(C_HASH_I, 'password') and
    THDArgon2.VerifyPassword(C_HASH_ID, 'password'),
    'aceita hashes gerados pelo argon2 oficial em C (i e id)');

  raw := THDArgon2.HashRaw(SENHA, salt);
  again := THDArgon2.HashRawWithSalt(SENHA, salt);
  Check((Length(raw) = Length(again)) and
    CompareMem(@raw[0], @again[0], Length(raw)),
    'HashRaw devolve o salt e o hash pode ser conferido');

  { overcommit = 1 aceitaria a reserva de 4 TiB e o teste nao valeria }
  if ReadText('/proc/sys/vm/overcommit_memory').Trim = '1' then
    Exit;
  rc := ARGON2_OK;
  try
    THDArgon2.VerifyPassword(HUGE_HASH, 'password');
  except
    on E: EHDArgon2 do
      rc := E.Code;
  end;
  Check(rc = ARGON2_MEMORY_ALLOCATION_ERROR,
    'falta de memoria levanta EHDArgon2, nao vira senha errada');
end;

{ --- 4 ------------------------------------------------------------------------ }
type
  THashRunner = class(TThread)
  protected
    procedure Execute; override;
  public
    Tag: array [0 .. 31] of Byte;
    Rc: Integer;
    Done: Boolean;
  end;

procedure THashRunner.Execute;
var
  data: array [0 .. 15] of Byte;
begin
  FillChar(data, SizeOf(data), 5);
  try
    Rc := argon2id_hash_raw(2, 1024, 4, @data[0], 16, @data[0], 16, @Tag[0], 32);
  except
    on E: Exception do
      Rc := -1000;
  end;
  Done := True;
end;

procedure SectionThreadFailure;
var
  expected: array [0 .. 31] of Byte;
  runner: THashRunner;
  failAt, bad: Integer;
  sw: TStopwatch;
begin
  Title('4. Falha do sistema ao criar threads (p=4)');
  FillChar(expected, SizeOf(expected), 0);
  bad := 0;
  try
    { -1 = sem falha (referencia); 0..2 = so 0..2 das 3 threads extras criadas }
    for failAt := -1 to 2 do
    begin
      Argon2TestFailWorkerAt := failAt;
      runner := THashRunner.Create(True);
      runner.Start;
      sw := TStopwatch.StartNew;
      while (not runner.Done) and (sw.ElapsedMilliseconds < TIMEOUT_MS) do
        Sleep(1);
      if not runner.Done then
      begin
        { runner fica vivo de proposito: libera-lo travaria aqui tambem }
        Check(False, Format('TRAVOU com %d thread(s)', [failAt]));
        Exit;
      end;
      if failAt = -1 then
        Move(runner.Tag, expected, SizeOf(expected));
      if (runner.Rc <> ARGON2_OK) or
        not CompareMem(@runner.Tag[0], @expected[0], 32) then
        Inc(bad);
      runner.Free;
    end;
  finally
    Argon2TestFailWorkerAt := -1;
  end;
  Check(bad = 0, '0 a 2 de 3 threads extras criadas: nao trava e o hash e o mesmo');
end;

{ --- 5 e 7 -------------------------------------------------------------------- }
type
  { Simula um atendente do servidor: verifica a senha certa Count vezes e, se
    CheckWrong, tambem a errada. }
  TLoginWorker = class(TThread)
  protected
    procedure Execute; override;
  public
    Hash: string;
    Count: Integer;
    CheckWrong: Boolean;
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
    try
      sw := TStopwatch.StartNew;
      if not THDArgon2.VerifyPassword(Hash, SENHA) then
        Inc(Errors);
      Times[i] := sw.Elapsed.TotalMilliseconds;
      if CheckWrong and THDArgon2.VerifyPassword(Hash, 'errada') then
        Inc(Errors);
    except
      on E: Exception do
        Inc(Errors);
    end;
  end;
end;

{ Roda aThreads atendentes juntos; devolve os tempos e o numero de erros }
function RunWorkers(const aThreads, aCount: Integer; const aHash: string;
  const aCheckWrong: Boolean; out aTimes: TArray<Double>): Integer;
var
  list: TObjectList<TLoginWorker>;
  w: TLoginWorker;
  i: Integer;
begin
  Result := 0;
  aTimes := nil;
  list := TObjectList<TLoginWorker>.Create(True);
  try
    for i := 1 to aThreads do
    begin
      w := TLoginWorker.Create(True);
      w.Hash := aHash;
      w.Count := aCount;
      w.CheckWrong := aCheckWrong;
      list.Add(w);
    end;
    for w in list do
      w.Start;
    for w in list do
    begin
      w.WaitFor;
      Inc(Result, w.Errors);
      aTimes := aTimes + w.Times;
    end;
  finally
    list.Free;
  end;
end;

procedure SectionConcurrency;
var
  h: string;
  times: TArray<Double>;
  n, errors: Integer;
begin
  Title('5. Concorrencia');
  n := Max(4, TThread.ProcessorCount);
  THDArgon2.Memory := 8192;
  THDArgon2.Iterations := 2;
  THDArgon2.Parallelism := 2;
  try
    h := THDArgon2.HashPassword(SENHA);
  finally
    SetLoginConfig;
  end;
  errors := RunWorkers(n, 20, h, True, times);
  Check(errors = 0, Format('%d threads x 40 verificacoes, %d erro(s)', [n, errors]));
end;

{ --- 6 ------------------------------------------------------------------------ }
procedure SectionSequential;
var
  h: string;
  times: TArray<Double>;
  i, errors: Integer;
  sw: TStopwatch;
  mean, sd, cpu0, cpu, total: Double;
begin
  Title(Format('6. %d logins em sequencia (m=%d KiB, t=%d, p=%d)',
    [GLogins, GMemory, GIterations, GParallelism]));
  h := THDArgon2.HashPassword(SENHA);
  THDArgon2.VerifyPassword(h, SENHA);  { aquecimento, fora da medicao }

  SetLength(times, GLogins);
  errors := 0;
  cpu0 := ProcessCpuMs;
  for i := 0 to GLogins - 1 do
  begin
    sw := TStopwatch.StartNew;
    if not THDArgon2.VerifyPassword(h, SENHA) then
      Inc(errors);
    times[i] := sw.Elapsed.TotalMilliseconds;
  end;
  cpu := ProcessCpuMs;
  Check(errors = 0, Format('%d logins, %d erro(s)', [GLogins, errors]));

  total := Sum(times);
  mean := total / GLogins;
  sd := PopnStdDev(times);
  TArray.Sort<Double>(times);
  Writeln('  Media       : ', Ms(mean), ' ms (desvio ', Ms(sd), ')');
  Writeln('  Mediana     : ', Ms(times[GLogins div 2]), ' ms');
  Writeln('  Min / p95   : ', Ms(times[0]), ' / ',
    Ms(times[Min(GLogins - 1, Ceil(GLogins * 0.95) - 1)]), ' ms');
  if (cpu0 >= 0) and (cpu >= 0) then
    Writeln('  CPU/login   : ', Ms((cpu - cpu0) / GLogins), ' ms (',
      Ms((cpu - cpu0) / total), ' nucleos em media)');
end;

{ --- 7 ------------------------------------------------------------------------ }
procedure SectionSimultaneous;
var
  h: string;
  times: TArray<Double>;
  perWorker, errors: Integer;
  sw: TStopwatch;
  elapsed: Double;
begin
  Title(Format('7. %d logins simultaneos (~%d MiB de RAM)',
    [GSimultaneous, Int64(GSimultaneous) * GMemory div 1024]));
  h := THDArgon2.HashPassword(SENHA);
  perWorker := Max(1, GLogins div GSimultaneous);
  sw := TStopwatch.StartNew;
  errors := RunWorkers(GSimultaneous, perWorker, h, False, times);
  elapsed := sw.Elapsed.TotalMilliseconds;
  Check(errors = 0, Format('%d logins, %d erro(s)', [Length(times), errors]));
  TArray.Sort<Double>(times);
  Writeln('  Vazao       : ', Ms(Length(times) * 1000 / elapsed), ' logins/s');
  Writeln('  Resposta    : mediana ', Ms(times[Length(times) div 2]),
    ' ms, pior ', Ms(times[High(times)]), ' ms');
end;

{ --- 8 ------------------------------------------------------------------------ }
procedure SectionPaths;
const
  REPS = 7;
  NAMES: array [0 .. 2] of string = ('AVX2', 'AVX', 'SSE2');
var
  has: array [0 .. 2] of Boolean;
  times: array [0 .. 2] of TArray<Double>;
  h: string;
  rep, path: Integer;
  sw: TStopwatch;
begin
  if not SimdAvailable then
    Exit;
  Title(Format('8. Tempo por caminho (mediana de %d logins)', [REPS]));
  has[0] := SimdAvx2;
  has[1] := SimdAvx;
  has[2] := True;
  h := THDArgon2.HashPassword(SENHA);
  try
    for path := 0 to 2 do
      SetLength(times[path], REPS);
    { intercalado: aquecimento e carga do servidor afetam todos por igual }
    for rep := 0 to REPS - 1 do
      for path := 0 to 2 do
        if has[path] then
        begin
          SimdAvx2 := path = 0;
          SimdAvx := path = 1;
          sw := TStopwatch.StartNew;
          THDArgon2.VerifyPassword(h, SENHA);
          times[path][rep] := sw.Elapsed.TotalMilliseconds;
        end;
  finally
    SimdAvx2 := has[0];
    SimdAvx := has[1];
  end;
  for path := 0 to 2 do
    if has[path] then
    begin
      TArray.Sort<Double>(times[path]);
      Writeln('  ', NAMES[path].PadRight(12), ': ', Ms(times[path][REPS div 2]), ' ms');
    end;
end;

{ --- argumentos --------------------------------------------------------------- }
procedure Usage;
begin
  Writeln('Uso: ./Argon2LinuxTest [opcoes]');
  Writeln('  --logins=N   logins medidos                  (padrao 50)');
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
    parts := ParamStr(i).Split(['=']);
    if (Length(parts) <> 2) or not TryStrToInt(parts[1], value) or (value < 1) then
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

  try
    Writeln('HD-Argon2Lib4D - teste para servidor Linux');
    SetLoginConfig;
    SectionEnvironment;
    SectionGolden;
    SectionFacade;
    SectionThreadFailure;
    SectionConcurrency;
    SectionSequential;
    SectionSimultaneous;
    SectionPaths;
  except
    on E: Exception do
      Check(False, 'excecao: ' + E.ClassName + ': ' + E.Message);
  end;

  Writeln;
  Writeln(Format('RESULTADO: %d PASS, %d FAIL', [GPass, GFail]));
  if GFail > 0 then
    ExitCode := 1;
end.
