{******************************************************************************}
{  HDArgon2Lib4D - Porte nativo do Argon2 (P-H-C/phc-winner-argon2) para Pascal  }
{                                                                               }
{  Unit   : HDArgon2Lib4D.Blamka                                                }
{  Fase   : 2                                                                   }
{  Papel  : funcao fBlaMka, round G sem mensagem (BLAKE2_ROUND_NOMSG) e a       }
{           compressao fill_block, alem de next_addresses (Argon2i).            }
{                                                                               }
{  Baseado em: src/blake2/blamka-round-ref.h e src/ref.c                        }
{  Licenca original: CC0 1.0 / Apache 2.0 (atribuicao mantida).                 }
{******************************************************************************}

{$IFDEF FPC}{$MODE DELPHI}{$ENDIF}  // FPC/Lazarus: sintaxe Delphi (ignorado no Delphi)

unit HDArgon2Lib4D.Blamka;

{$Q-}{$R-}
{$IFDEF MSWINDOWS}{$O+}{$ENDIF}  // otimizacao FORCADA mesmo em build Debug do app (ver AGENTS.md)

interface

uses
  HDArgon2Lib4D.Types;

{ Bloco de saida = C(prev_block, ref_block), com XOR opcional sobre next_block.
  next_block deve estar inicializado. Aliasing entre ref_block e next_block e
  permitido (o ref e copiado no inicio). (ref.c: fill_block) }
procedure fill_block(const prev_block, ref_block, next_block: PBlock;
  const with_xor: Integer);

{ Gera o bloco de enderecos usado pelo Argon2i (ref.c: next_addresses). }
procedure next_addresses(address_block, input_block, zero_block: PBlock);

implementation

{$IF Defined(MSWINDOWS) or Defined(LINUX64) or Defined(LINUX)}
uses
  { Fase 8: caminho SIMD (SSE2) - Delphi-Windows (BASM) e Linux64 (objeto
    ELF externo, valido p/ Delphi-Linux64 e FPC). Demais alvos: escalar. }
  HDArgon2Lib4D.Simd;
{$IFEND}

function fBlaMka(const x, y: UInt64): UInt64; inline;
const
  m: UInt64 = $FFFFFFFF;
var
  xy: UInt64;
begin
  xy := (x and m) * (y and m);
  Result := x + y + (xy shl 1);
end;

{ Round sobre as colunas com base constante (blamka-round-ref.h, espacos (0..15), (16..31), ... (112..127)). G expandido a mao: variaveis locais + rotacoes com constante immediate (sem chamada e sem inline de var params). }
{ inline APENAS em Windows x86-64: o Delphi-Win64 gera ganho (156/47 ms), o
  Win32 regride (spill) e o backend LLVM do Delphi-Linux64 regreide ~30%
  (668 vs 502 ms em 124 MiB p=4 — medido na WSL); guard CPUX64 AND MSWINDOWS. }
{$IFDEF CPUX64}{$IFDEF MSWINDOWS}
procedure RoundCol(var B: TBlock; const base: Integer); inline;
{$ELSE}
procedure RoundCol(var B: TBlock; const base: Integer);
{$ENDIF}{$ELSE}
procedure RoundCol(var B: TBlock; const base: Integer);
{$ENDIF}
var
  ra, rb, rc, rd, t1, t2: UInt64;
begin
  ra := B.v[base]; rb := B.v[base + 4]; rc := B.v[base + 8]; rd := B.v[base + 12];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base] := ra; B.v[base + 4] := rb; B.v[base + 8] := rc; B.v[base + 12] := rd;

  ra := B.v[base + 1]; rb := B.v[base + 5]; rc := B.v[base + 9]; rd := B.v[base + 13];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 1] := ra; B.v[base + 5] := rb; B.v[base + 9] := rc; B.v[base + 13] := rd;

  ra := B.v[base + 2]; rb := B.v[base + 6]; rc := B.v[base + 10]; rd := B.v[base + 14];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 2] := ra; B.v[base + 6] := rb; B.v[base + 10] := rc; B.v[base + 14] := rd;

  ra := B.v[base + 3]; rb := B.v[base + 7]; rc := B.v[base + 11]; rd := B.v[base + 15];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 3] := ra; B.v[base + 7] := rb; B.v[base + 11] := rc; B.v[base + 15] := rd;

  ra := B.v[base]; rb := B.v[base + 5]; rc := B.v[base + 10]; rd := B.v[base + 15];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base] := ra; B.v[base + 5] := rb; B.v[base + 10] := rc; B.v[base + 15] := rd;

  ra := B.v[base + 1]; rb := B.v[base + 6]; rc := B.v[base + 11]; rd := B.v[base + 12];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 1] := ra; B.v[base + 6] := rb; B.v[base + 11] := rc; B.v[base + 12] := rd;

  ra := B.v[base + 2]; rb := B.v[base + 7]; rc := B.v[base + 8]; rd := B.v[base + 13];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 2] := ra; B.v[base + 7] := rb; B.v[base + 8] := rc; B.v[base + 13] := rd;

  ra := B.v[base + 3]; rb := B.v[base + 4]; rc := B.v[base + 9]; rd := B.v[base + 14];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 3] := ra; B.v[base + 4] := rb; B.v[base + 9] := rc; B.v[base + 14] := rd;

end;

{ Round sobre as linhas com base constante (base = 2*i, i = 0..7). G expandido a mao, igual ao RoundCol. }
{$IFDEF CPUX64}{$IFDEF MSWINDOWS}
procedure RoundRow(var B: TBlock; const base: Integer); inline;
{$ELSE}
procedure RoundRow(var B: TBlock; const base: Integer);
{$ENDIF}{$ELSE}
procedure RoundRow(var B: TBlock; const base: Integer);
{$ENDIF}
var
  ra, rb, rc, rd, t1, t2: UInt64;
begin
  ra := B.v[base]; rb := B.v[base + 32]; rc := B.v[base + 64]; rd := B.v[base + 96];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base] := ra; B.v[base + 32] := rb; B.v[base + 64] := rc; B.v[base + 96] := rd;

  ra := B.v[base + 1]; rb := B.v[base + 33]; rc := B.v[base + 65]; rd := B.v[base + 97];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 1] := ra; B.v[base + 33] := rb; B.v[base + 65] := rc; B.v[base + 97] := rd;

  ra := B.v[base + 16]; rb := B.v[base + 48]; rc := B.v[base + 80]; rd := B.v[base + 112];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 16] := ra; B.v[base + 48] := rb; B.v[base + 80] := rc; B.v[base + 112] := rd;

  ra := B.v[base + 17]; rb := B.v[base + 49]; rc := B.v[base + 81]; rd := B.v[base + 113];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 17] := ra; B.v[base + 49] := rb; B.v[base + 81] := rc; B.v[base + 113] := rd;

  ra := B.v[base]; rb := B.v[base + 33]; rc := B.v[base + 80]; rd := B.v[base + 113];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base] := ra; B.v[base + 33] := rb; B.v[base + 80] := rc; B.v[base + 113] := rd;

  ra := B.v[base + 1]; rb := B.v[base + 48]; rc := B.v[base + 81]; rd := B.v[base + 96];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 1] := ra; B.v[base + 48] := rb; B.v[base + 81] := rc; B.v[base + 96] := rd;

  ra := B.v[base + 16]; rb := B.v[base + 49]; rc := B.v[base + 64]; rd := B.v[base + 97];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 16] := ra; B.v[base + 49] := rb; B.v[base + 64] := rc; B.v[base + 97] := rd;

  ra := B.v[base + 17]; rb := B.v[base + 32]; rc := B.v[base + 65]; rd := B.v[base + 112];
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 32) or (t1 shl 32);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 24) or (t2 shl 40);
  ra := fBlaMka(ra, rb);
  t1 := rd xor ra; rd := (t1 shr 16) or (t1 shl 48);
  rc := fBlaMka(rc, rd);
  t2 := rb xor rc; rb := (t2 shr 63) or (t2 shl 1);
  B.v[base + 17] := ra; B.v[base + 32] := rb; B.v[base + 65] := rc; B.v[base + 112] := rd;

end;

procedure fill_block(const prev_block, ref_block, next_block: PBlock;
  const with_xor: Integer);
var
  blockR, block_tmp: TBlock;

begin
{$IF Defined(MSWINDOWS) or Defined(LINUX64) or Defined(LINUX)}
  { Fase 8: caminho SIMD (SSE2) - byte-a-byte identico ao caminho escalar
    (validado contra orculo C fill_block); aliasing next/ref/next/prev e
    seguro tambem no SIMD (prev/ref lidos antes de qualquer write em next). }
  if SimdAvailable then
  begin
    SimdFillBlock(prev_block, ref_block, next_block, with_xor);
    Exit;
  end;
{$IFEND}
  if with_xor <> 0 then
  begin
    BlockCopy(@blockR, ref_block);
    BlockXor(@blockR, prev_block);
    BlockCopy(@block_tmp, @blockR);
    { blockR = ref + prev; block_tmp = ref + prev + next }
    BlockXor(@block_tmp, next_block);

    RoundCol(blockR, 0);
    RoundCol(blockR, 16);
    RoundCol(blockR, 32);
    RoundCol(blockR, 48);
    RoundCol(blockR, 64);
    RoundCol(blockR, 80);
    RoundCol(blockR, 96);
    RoundCol(blockR, 112);

    RoundRow(blockR, 0);
    RoundRow(blockR, 2);
    RoundRow(blockR, 4);
    RoundRow(blockR, 6);
    RoundRow(blockR, 8);
    RoundRow(blockR, 10);
    RoundRow(blockR, 12);
    RoundRow(blockR, 14);

    BlockCopy(next_block, @block_tmp);
    BlockXor(next_block, @blockR);
  end
  else
  begin
    { with_xor = 0: blockR = ref + prev fica intacto (preciso no XOR
      final); os rounds rodam direto em next_block, que antes levava uma
      copia e depois outra volta (block_tmp dobrado = 2 KB de trafego
      sobrando por bloco). Aliasing next/ref/next/prev e seguro: blockR
      ja esta pronto antes do primeiro write em next. }
    BlockCopy(@blockR, ref_block);
    BlockXor(@blockR, prev_block);
    BlockCopy(next_block, @blockR);

    RoundCol(next_block^, 0);
    RoundCol(next_block^, 16);
    RoundCol(next_block^, 32);
    RoundCol(next_block^, 48);
    RoundCol(next_block^, 64);
    RoundCol(next_block^, 80);
    RoundCol(next_block^, 96);
    RoundCol(next_block^, 112);

    RoundRow(next_block^, 0);
    RoundRow(next_block^, 2);
    RoundRow(next_block^, 4);
    RoundRow(next_block^, 6);
    RoundRow(next_block^, 8);
    RoundRow(next_block^, 10);
    RoundRow(next_block^, 12);
    RoundRow(next_block^, 14);

    BlockXor(next_block, @blockR);
  end;
end;

procedure next_addresses(address_block, input_block, zero_block: PBlock);
begin
  input_block^.v[6] := input_block^.v[6] + 1;
  fill_block(zero_block, input_block, address_block, 0);
  fill_block(zero_block, address_block, address_block, 0);
end;

end.
