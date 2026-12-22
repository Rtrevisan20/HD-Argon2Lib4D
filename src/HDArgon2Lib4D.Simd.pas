{******************************************************************************}
{  HDArgon2Lib4D - Porte nativo do Argon2 (P-H-C/phc-winner-argon2) para Pascal  }
{                                                                               }
{  Unit   : HDArgon2Lib4D.Simd                                                  }
{  Fase   : 8                                                                   }
{  Papel  : caminho SIMD (SSE2 puro, sem SSSE3) para o fill_block, espelho      }
{           op-por-op do src/opt.c + src/blake2/blamka-round-opt.h (ramo SSE2). }
{                                                                               }
{  Alcance  : Delphi-Windows (Win32/Win64) via asm embutido (BASM) + Linux64     }
{             x64 via objeto ELF externo (HDArgon2SimdLinux.o, GAS/ABI SysV,     }
{             linkado estaticamente p/ Delphi-Linux64 e FPC-Linux).              }
{             - FPC-Windows e demais alvos: caminho escalar (no-op aqui).        }
{                                                                               }
{  Estrutura: o estado sao 64 __m128i (pares de qwords consecutivos). O asm le  }
{  prev/ref da memoria a cada chamada (opt.c faz memcpy do prev no inicio do    }
{  fill_segment; como o prev so e modificado pelo bloco corrente no FINAL,      }
{  reler da memoria e matematicamente equivalente) e escreve o resultado em     }
{  next_block ao fim - byte-a-byte igual ao C (oraculo C: out-ref == out-opt).  }
{                                                                               }
{  Licenca original: CC0 1.0 / Apache 2.0 (atribuicao mantida).                 }
{******************************************************************************}

{$IFDEF FPC}{$MODE DELPHI}{$ENDIF}
unit HDArgon2Lib4D.Simd;

{$Q-}{$R-}
{$IFDEF MSWINDOWS}{$O+}{$ENDIF}

{ AVX2: um unico fonte (HDArgon2SimdAvx2.S) montado para Win64 e Linux64. }
{$IF Defined(CPUX64) and (Defined(MSWINDOWS) or Defined(LINUX64) or Defined(LINUX))}
  {$DEFINE HDARGON2_AVX2}
{$IFEND}

interface

{ True quando o CPU suporta SSE2 e o caminho SIMD pode ser usado. No x64 e
  sempre True (SSE2 e obrigatorio no ABI); no Win32 e conferido via CPUID. }
var
  SimdAvailable: Boolean = False;
  { True quando CPU e SO suportam AVX2 (preferido ao SSE2). }
  SimdAvx2: Boolean = False;
  { True quando suportam ao menos AVX (nucleo de 128 bits; CPUs sem AVX2). }
  SimdAvx: Boolean = False;

{ Compressao SIMD do fill_block (opt.c): prev_block = ref_block (com XOR
  opcional sobre next_block), e o resultado e escrito em next_block.
  Semantically identical to the scalar fill_block of HDArgon2Lib4D.Blamka. }
procedure SimdFillBlock(Prev, Ref, Next: Pointer; WithXor: Integer);

implementation

{$IF Defined(LINUX64) or Defined(LINUX)}
{ p/ LinuxCpuHaveSse2 (FileOpen/FileRead/FileClose). No Delphi-Linux os
  inlines expandem wrappers Posix - importar as units silencia o H2443
  (mesmo padrao da fachada HDArgon2Lib4D.pas). }
{$IFDEF FPC}
uses
  SysUtils;
{$ELSE}
uses
  System.SysUtils, Posix.Unistd, Posix.Fcntl;
{$ENDIF}
{$IFEND}

{$IF Defined(MSWINDOWS) and not Defined(FPC)}
{$IFDEF CPUX64}
{ x64: SIMD_ROUND = BLAKE2_ROUND do blamka-round-opt.h (SSE2 puro).
  Processa 8 slots (A0,A1,B0,B1,C0,C1,D0,D1) no espaco aBase com passo
  aStride bytes (linhas: 16; colunas: 128). }
procedure SimdRoundPair(aBase: Pointer; aStride: NativeUInt);
asm
  sub rsp, 128
  movdqu [rsp + 0],  xmm8
  movdqu [rsp + 16], xmm9
  movdqu [rsp + 32], xmm10
  movdqu [rsp + 48], xmm11
  movdqu [rsp + 64], xmm12
  movdqu [rsp + 80], xmm13
  movdqu [rsp + 96], xmm6     { xmm6-xmm15 sao nao-volateis no Win64 }
  movdqu [rsp + 112], xmm7
  lea r8,  [rdx + rdx]
  lea r9,  [r8 + rdx]
  lea r10, [r8 + r8]
  lea r11, [r10 + rdx]
  lea rax, [r10 + r8]       { 6s }
  movdqu xmm0, [rcx]
  movdqu xmm1, [rcx + rdx]
  movdqu xmm2, [rcx + r8]
  movdqu xmm3, [rcx + r9]
  movdqu xmm4, [rcx + r10]
  movdqu xmm5, [rcx + r11]
  movdqu xmm6, [rcx + rax]
  add rax, rdx              { 7s }
  movdqu xmm7, [rcx + rax]
  { G1 }
  movdqa xmm8, xmm0
  pmuludq xmm8, xmm2
  paddq xmm8, xmm8
  paddq xmm0, xmm2
  paddq xmm0, xmm8
  movdqa xmm8, xmm1
  pmuludq xmm8, xmm3
  paddq xmm8, xmm8
  paddq xmm1, xmm3
  paddq xmm1, xmm8
  pxor xmm6, xmm0
  pshufd xmm6, xmm6, $B1
  pxor xmm7, xmm1
  pshufd xmm7, xmm7, $B1
  movdqa xmm8, xmm4
  pmuludq xmm8, xmm6
  paddq xmm8, xmm8
  paddq xmm4, xmm6
  paddq xmm4, xmm8
  movdqa xmm8, xmm5
  pmuludq xmm8, xmm7
  paddq xmm8, xmm8
  paddq xmm5, xmm7
  paddq xmm5, xmm8
  pxor xmm2, xmm4
  movdqa xmm9, xmm2
  psrlq xmm9, 24
  psllq xmm2, 40
  por xmm2, xmm9
  pxor xmm3, xmm5
  movdqa xmm9, xmm3
  psrlq xmm9, 24
  psllq xmm3, 40
  por xmm3, xmm9
  { G2 }
  movdqa xmm8, xmm0
  pmuludq xmm8, xmm2
  paddq xmm8, xmm8
  paddq xmm0, xmm2
  paddq xmm0, xmm8
  movdqa xmm8, xmm1
  pmuludq xmm8, xmm3
  paddq xmm8, xmm8
  paddq xmm1, xmm3
  paddq xmm1, xmm8
  pxor xmm6, xmm0
  movdqa xmm9, xmm6
  psrlq xmm9, 16
  psllq xmm6, 48
  por xmm6, xmm9
  pxor xmm7, xmm1
  movdqa xmm9, xmm7
  psrlq xmm9, 16
  psllq xmm7, 48
  por xmm7, xmm9
  movdqa xmm8, xmm4
  pmuludq xmm8, xmm6
  paddq xmm8, xmm8
  paddq xmm4, xmm6
  paddq xmm4, xmm8
  movdqa xmm8, xmm5
  pmuludq xmm8, xmm7
  paddq xmm8, xmm8
  paddq xmm5, xmm7
  paddq xmm5, xmm8
  pxor xmm2, xmm4
  movdqa xmm9, xmm2
  psrlq xmm9, 63
  psllq xmm2, 1
  por xmm2, xmm9
  pxor xmm3, xmm5
  movdqa xmm9, xmm3
  psrlq xmm9, 63
  psllq xmm3, 1
  por xmm3, xmm9
  { DIAGONALIZE (SSE2) }
  movdqa xmm10, xmm6
  movdqa xmm11, xmm2
  movdqa xmm12, xmm4
  movdqa xmm4, xmm5
  movdqa xmm5, xmm12
  movdqa xmm13, xmm10
  punpcklqdq xmm13, xmm13
  movdqa xmm12, xmm7
  punpckhqdq xmm12, xmm13
  movdqa xmm6, xmm12
  movdqa xmm12, xmm7
  punpcklqdq xmm12, xmm12
  punpckhqdq xmm10, xmm12
  movdqa xmm7, xmm10
  movdqa xmm12, xmm3
  punpcklqdq xmm12, xmm12
  punpckhqdq xmm2, xmm12
  movdqa xmm12, xmm11
  punpcklqdq xmm12, xmm12
  punpckhqdq xmm3, xmm12
  { G1 }
  movdqa xmm8, xmm0
  pmuludq xmm8, xmm2
  paddq xmm8, xmm8
  paddq xmm0, xmm2
  paddq xmm0, xmm8
  movdqa xmm8, xmm1
  pmuludq xmm8, xmm3
  paddq xmm8, xmm8
  paddq xmm1, xmm3
  paddq xmm1, xmm8
  pxor xmm6, xmm0
  pshufd xmm6, xmm6, $B1
  pxor xmm7, xmm1
  pshufd xmm7, xmm7, $B1
  movdqa xmm8, xmm4
  pmuludq xmm8, xmm6
  paddq xmm8, xmm8
  paddq xmm4, xmm6
  paddq xmm4, xmm8
  movdqa xmm8, xmm5
  pmuludq xmm8, xmm7
  paddq xmm8, xmm8
  paddq xmm5, xmm7
  paddq xmm5, xmm8
  pxor xmm2, xmm4
  movdqa xmm9, xmm2
  psrlq xmm9, 24
  psllq xmm2, 40
  por xmm2, xmm9
  pxor xmm3, xmm5
  movdqa xmm9, xmm3
  psrlq xmm9, 24
  psllq xmm3, 40
  por xmm3, xmm9
  { G2 }
  movdqa xmm8, xmm0
  pmuludq xmm8, xmm2
  paddq xmm8, xmm8
  paddq xmm0, xmm2
  paddq xmm0, xmm8
  movdqa xmm8, xmm1
  pmuludq xmm8, xmm3
  paddq xmm8, xmm8
  paddq xmm1, xmm3
  paddq xmm1, xmm8
  pxor xmm6, xmm0
  movdqa xmm9, xmm6
  psrlq xmm9, 16
  psllq xmm6, 48
  por xmm6, xmm9
  pxor xmm7, xmm1
  movdqa xmm9, xmm7
  psrlq xmm9, 16
  psllq xmm7, 48
  por xmm7, xmm9
  movdqa xmm8, xmm4
  pmuludq xmm8, xmm6
  paddq xmm8, xmm8
  paddq xmm4, xmm6
  paddq xmm4, xmm8
  movdqa xmm8, xmm5
  pmuludq xmm8, xmm7
  paddq xmm8, xmm8
  paddq xmm5, xmm7
  paddq xmm5, xmm8
  pxor xmm2, xmm4
  movdqa xmm9, xmm2
  psrlq xmm9, 63
  psllq xmm2, 1
  por xmm2, xmm9
  pxor xmm3, xmm5
  movdqa xmm9, xmm3
  psrlq xmm9, 63
  psllq xmm3, 1
  por xmm3, xmm9
  { UNDIAGONALIZE (SSE2) }
  movdqa xmm12, xmm4
  movdqa xmm4, xmm5
  movdqa xmm5, xmm12
  movdqa xmm10, xmm2
  movdqa xmm11, xmm6
  movdqa xmm13, xmm3
  movdqa xmm12, xmm2
  punpcklqdq xmm12, xmm12
  punpckhqdq xmm13, xmm12
  movdqa xmm2, xmm13
  movdqa xmm12, xmm3
  punpcklqdq xmm12, xmm12
  punpckhqdq xmm10, xmm12
  movdqa xmm3, xmm10
  movdqa xmm12, xmm7
  punpcklqdq xmm12, xmm12
  punpckhqdq xmm6, xmm12
  movdqa xmm12, xmm11
  punpcklqdq xmm12, xmm12
  punpckhqdq xmm7, xmm12
  { stores }
  movdqu [rcx], xmm0
  movdqu [rcx + rdx], xmm1
  movdqu [rcx + r8], xmm2
  movdqu [rcx + r9], xmm3
  movdqu [rcx + r10], xmm4
  movdqu [rcx + r11], xmm5
  movdqu [rcx + rax], xmm7
  sub rax, rdx
  movdqu [rcx + rax], xmm6
  { restore }
  movdqu xmm8,  [rsp + 0]
  movdqu xmm9,  [rsp + 16]
  movdqu xmm10, [rsp + 32]
  movdqu xmm11, [rsp + 48]
  movdqu xmm12, [rsp + 64]
  movdqu xmm13, [rsp + 80]
  movdqu xmm6,  [rsp + 96]
  movdqu xmm7,  [rsp + 112]
  add rsp, 128
end;

{ fill_block SIMD x64: prev/ref/next em ponteiros + flag. }
procedure SimdFillBlockX(Prev, Ref, Next: Pointer; WithXor: Integer);
asm
  push rbx
  push rsi
  push rdi
  push r12
  push r13
  push r14
  mov rsi, rcx
  mov rdi, rdx
  mov rbx, r8
  mov r13d, r9d
  sub rsp, 2048
  xor r10d, r10d
  test r13d, r13d
  jnz @@ix
@@init0:
  movdqu xmm0, [rsi + r10]
  movdqu xmm1, [rdi + r10]
  pxor xmm0, xmm1
  movdqu [rsp + r10], xmm0
  movdqu [rsp + 1024 + r10], xmm0
  add r10, 16
  cmp r10d, 1024
  jne @@init0
  jmp @@rowsp
@@ix:
@@initx:
  movdqu xmm0, [rsi + r10]
  movdqu xmm1, [rdi + r10]
  pxor xmm0, xmm1
  movdqu [rsp + r10], xmm0
  movdqu xmm2, [rbx + r10]
  pxor xmm0, xmm2
  movdqu [rsp + 1024 + r10], xmm0
  add r10, 16
  cmp r10d, 1024
  jne @@initx
@@rowsp:
  mov r12, rsp
  mov edx, 16
  mov r14d, 8
@@rowsl:
  mov rcx, r12
  call SimdRoundPair
  add r12, 128
  dec r14d
  jne @@rowsl
  mov r12, rsp
  mov edx, 128
  mov r14d, 8
@@colsl:
  mov rcx, r12
  call SimdRoundPair
  add r12, 16
  dec r14d
  jne @@colsl
  xor r10d, r10d
@@fin0:
  movdqu xmm0, [rsp + r10]
  movdqu xmm1, [rsp + 1024 + r10]
  pxor xmm0, xmm1
  movdqu [rbx + r10], xmm0
  add r10, 16
  cmp r10d, 1024
  jne @@fin0
@@dun:
  add rsp, 2048
  pop r14
  pop r13
  pop r12
  pop rdi
  pop rsi
  pop rbx
end;
{$ENDIF}

{$IFDEF CPUX64}
function CPUHaveSse2: Boolean;
begin
  Result := True; { SSE2 obrigatorio no ABI x64 }
end;
{$ELSE}
{$IFDEF CPUX86}
function CPUHaveSse2: Boolean;
asm
  push ebx
  mov eax, 1
  cpuid
  xor eax, eax
  test edx, $04000000
  setne al
  pop ebx
end;

{ args via record (o prologue do compilador impede leitura confiavel do stack) }
type
  TFillArgs = packed record
    Prev, Ref, Next: Pointer;
    WithXor: Integer;
  end;
  PFillArgs = ^TFillArgs;

procedure SimdRoundPair86(aBase: Pointer; aStride: NativeUInt);
asm
  sub esp, 160
  movdqu [esp + 96],  xmm4
  movdqu [esp + 112], xmm5
  movdqu [esp + 128], xmm6
  movdqu [esp + 144], xmm7
  { loads: A0..D1; A1 -> [esp+16]; xmm1 = scratch }
  movdqu xmm0, [eax]
  movdqu xmm1, [eax + edx]
  movdqu [esp + 16], xmm1
  lea ecx, [eax + edx*2]
  movdqu xmm2, [eax + edx*2]
  movdqu xmm3, [ecx + edx]
  lea ecx, [eax + edx*4]
  movdqu xmm4, [eax + edx*4]
  movdqu xmm5, [ecx + edx]
  movdqu xmm6, [ecx + edx*2]
  push eax
  lea eax, [eax + edx*4]
  add eax, edx
  movdqu xmm7, [eax + edx*2]
  pop eax
  { fb(xmm_a, xmm_b) register-only via xmm1:
      p = a.lo32 * b.lo32  (pmuludq dst=scratch)
      fb = (a + b) + 2*p }
  { ===== G1 ===== }
  { A0 = fb(A0, B0) }
  movdqa xmm1, xmm0
  pmuludq xmm1, xmm2
  paddq xmm1, xmm1
  paddq xmm0, xmm2
  paddq xmm0, xmm1
  { A1 = fb(A1, B1): sem 2o scratch -> via [esp+32]/[esp+48] }
  movdqu xmm1, [esp + 16]
  pmuludq xmm1, xmm3
  movdqu [esp + 32], xmm1
  movdqu xmm1, [esp + 16]
  paddq xmm1, xmm3
  movdqu [esp + 48], xmm4
  movdqu xmm4, [esp + 32]
  paddq xmm4, xmm4
  paddq xmm1, xmm4
  movdqu [esp + 16], xmm1
  movdqu xmm4, [esp + 48]
  { D0 ^= A0; rot32 }
  pxor xmm6, xmm0
  pshufd xmm6, xmm6, $B1
  { D1 ^= A1; rot32 }
  movdqu xmm1, [esp + 16]
  pxor xmm7, xmm1
  pshufd xmm7, xmm7, $B1
  { C0 = fb(C0, D0) }
  movdqa xmm1, xmm4
  pmuludq xmm1, xmm6
  paddq xmm1, xmm1
  paddq xmm4, xmm6
  paddq xmm4, xmm1
  { C1 = fb(C1, D1) }
  movdqa xmm1, xmm5
  pmuludq xmm1, xmm7
  paddq xmm1, xmm1
  paddq xmm5, xmm7
  paddq xmm5, xmm1
  { B0 ^= C0; rot24 }
  pxor xmm2, xmm4
  movdqa xmm1, xmm2
  psrlq xmm2, 24
  psllq xmm1, 40
  por xmm2, xmm1
  { B1 ^= C1; rot24 }
  pxor xmm3, xmm5
  movdqa xmm1, xmm3
  psrlq xmm3, 24
  psllq xmm1, 40
  por xmm3, xmm1
  { ===== G2 ===== (rot16 no D; rot63 no B) }
  movdqa xmm1, xmm0
  pmuludq xmm1, xmm2
  paddq xmm1, xmm1
  paddq xmm0, xmm2
  paddq xmm0, xmm1
  movdqu xmm1, [esp + 16]
  pmuludq xmm1, xmm3
  movdqu [esp + 32], xmm1
  movdqu xmm1, [esp + 16]
  paddq xmm1, xmm3
  movdqu [esp + 48], xmm4
  movdqu xmm4, [esp + 32]
  paddq xmm4, xmm4
  paddq xmm1, xmm4
  movdqu [esp + 16], xmm1
  movdqu xmm4, [esp + 48]
  pxor xmm6, xmm0
  movdqa xmm1, xmm6
  psrlq xmm6, 16
  psllq xmm1, 48
  por xmm6, xmm1
  movdqu xmm1, [esp + 16]
  pxor xmm7, xmm1
  movdqa xmm1, xmm7
  psrlq xmm7, 16
  psllq xmm1, 48
  por xmm7, xmm1
  movdqa xmm1, xmm4
  pmuludq xmm1, xmm6
  paddq xmm1, xmm1
  paddq xmm4, xmm6
  paddq xmm4, xmm1
  movdqa xmm1, xmm5
  pmuludq xmm1, xmm7
  paddq xmm1, xmm1
  paddq xmm5, xmm7
  paddq xmm5, xmm1
  pxor xmm2, xmm4
  movdqa xmm1, xmm2
  psllq xmm2, 1
  psrlq xmm1, 63
  por xmm2, xmm1
  pxor xmm3, xmm5
  movdqa xmm1, xmm3
  psllq xmm3, 1
  psrlq xmm1, 63
  por xmm3, xmm1
  { ===== DIAGONALIZE (SSE2) ===== }
  { B0' = (oldB0.q1, oldB1.q0); B1' = (oldB1.q1, oldB0.q0) }
  movdqu [esp + 0], xmm2          { old B0 }
  movdqu [esp + 64], xmm3         { old B1 }
  movdqa xmm1, xmm2
  punpcklqdq xmm1, xmm1           { dup(oldB0): q1 = oldB0.q0 }
  punpckhqdq xmm3, xmm1           { B1' }
  movdqu xmm1, [esp + 64]
  punpcklqdq xmm1, xmm1           { dup(oldB1) }
  punpckhqdq xmm2, xmm1           { B0' }
  { C0 <-> C1 }
  movdqu [esp + 32], xmm4
  movdqa xmm4, xmm5
  movdqu xmm5, [esp + 32]
  { D0' = (oldD1.q1, oldD0.q0); D1' = (oldD0.q1, oldD1.q0) }
  movdqu [esp + 48], xmm6         { old D0 }
  movdqu [esp + 64], xmm7         { old D1 }
  movdqa xmm1, xmm6
  punpcklqdq xmm1, xmm1           { dup(oldD0) }
  punpckhqdq xmm7, xmm1           { D0_new (em xmm7) }
  movdqu xmm1, [esp + 64]
  punpcklqdq xmm1, xmm1           { dup(oldD1) }
  punpckhqdq xmm6, xmm1           { D1_new (em xmm6) }
  movdqu [esp + 0], xmm6
  movdqa xmm6, xmm7
  movdqu xmm7, [esp + 0]
  { ===== G1 (2a) ===== }
  movdqa xmm1, xmm0
  pmuludq xmm1, xmm2
  paddq xmm1, xmm1
  paddq xmm0, xmm2
  paddq xmm0, xmm1
  movdqu xmm1, [esp + 16]
  pmuludq xmm1, xmm3
  movdqu [esp + 32], xmm1
  movdqu xmm1, [esp + 16]
  paddq xmm1, xmm3
  movdqu [esp + 48], xmm4
  movdqu xmm4, [esp + 32]
  paddq xmm4, xmm4
  paddq xmm1, xmm4
  movdqu [esp + 16], xmm1
  movdqu xmm4, [esp + 48]
  pxor xmm6, xmm0
  pshufd xmm6, xmm6, $B1
  movdqu xmm1, [esp + 16]
  pxor xmm7, xmm1
  pshufd xmm7, xmm7, $B1
  movdqa xmm1, xmm4
  pmuludq xmm1, xmm6
  paddq xmm1, xmm1
  paddq xmm4, xmm6
  paddq xmm4, xmm1
  movdqa xmm1, xmm5
  pmuludq xmm1, xmm7
  paddq xmm1, xmm1
  paddq xmm5, xmm7
  paddq xmm5, xmm1
  pxor xmm2, xmm4
  movdqa xmm1, xmm2
  psrlq xmm2, 24
  psllq xmm1, 40
  por xmm2, xmm1
  pxor xmm3, xmm5
  movdqa xmm1, xmm3
  psrlq xmm3, 24
  psllq xmm1, 40
  por xmm3, xmm1
  { ===== G2 (2a) ===== }
  movdqa xmm1, xmm0
  pmuludq xmm1, xmm2
  paddq xmm1, xmm1
  paddq xmm0, xmm2
  paddq xmm0, xmm1
  movdqu xmm1, [esp + 16]
  pmuludq xmm1, xmm3
  movdqu [esp + 32], xmm1
  movdqu xmm1, [esp + 16]
  paddq xmm1, xmm3
  movdqu [esp + 48], xmm4
  movdqu xmm4, [esp + 32]
  paddq xmm4, xmm4
  paddq xmm1, xmm4
  movdqu [esp + 16], xmm1
  movdqu xmm4, [esp + 48]
  pxor xmm6, xmm0
  movdqa xmm1, xmm6
  psrlq xmm6, 16
  psllq xmm1, 48
  por xmm6, xmm1
  movdqu xmm1, [esp + 16]
  pxor xmm7, xmm1
  movdqa xmm1, xmm7
  psrlq xmm7, 16
  psllq xmm1, 48
  por xmm7, xmm1
  movdqa xmm1, xmm4
  pmuludq xmm1, xmm6
  paddq xmm1, xmm1
  paddq xmm4, xmm6
  paddq xmm4, xmm1
  movdqa xmm1, xmm5
  pmuludq xmm1, xmm7
  paddq xmm1, xmm1
  paddq xmm5, xmm7
  paddq xmm5, xmm1
  pxor xmm2, xmm4
  movdqa xmm1, xmm2
  psllq xmm2, 1
  psrlq xmm1, 63
  por xmm2, xmm1
  pxor xmm3, xmm5
  movdqa xmm1, xmm3
  psllq xmm3, 1
  psrlq xmm1, 63
  por xmm3, xmm1
  { ===== UNDIAGONALIZE (SSE2) ===== }
  { B0 = (oldB1.q1, oldB0.q0); B1 = (oldB0.q1, oldB1.q0) }
  movdqu [esp + 0], xmm2
  movdqu [esp + 64], xmm3
  movdqu xmm1, [esp + 64]
  punpcklqdq xmm1, xmm1           { dup(oldB1) }
  punpckhqdq xmm2, xmm1           { B1_new (em xmm2) }
  movdqu xmm1, [esp + 0]
  punpcklqdq xmm1, xmm1           { dup(oldB0) }
  punpckhqdq xmm3, xmm1           { B0_new (em xmm3) }
  movdqu [esp + 0], xmm2
  movdqa xmm2, xmm3
  movdqu xmm3, [esp + 0]
  { C0 <-> C1 }
  movdqu [esp + 32], xmm4
  movdqa xmm4, xmm5
  movdqu xmm5, [esp + 32]
  { D0 = (oldD0.q1, oldD1.q0); D1 = (oldD1.q1, oldD0.q0) }
  movdqu [esp + 48], xmm6
  movdqu [esp + 64], xmm7
  movdqu xmm1, [esp + 64]
  punpcklqdq xmm1, xmm1           { dup(oldD1) }
  punpckhqdq xmm6, xmm1           { D0_new (home xmm6) }
  movdqu xmm1, [esp + 48]
  punpcklqdq xmm1, xmm1           { dup(oldD0) }
  punpckhqdq xmm7, xmm1           { D1_new (home xmm7) }
  { stores }
  movdqu [eax], xmm0
  movdqu xmm1, [esp + 16]
  movdqu [eax + edx], xmm1
  lea ecx, [eax + edx*2]
  movdqu [eax + edx*2], xmm2
  movdqu [ecx + edx], xmm3
  lea ecx, [eax + edx*4]
  movdqu [eax + edx*4], xmm4
  movdqu [ecx + edx], xmm5
  movdqu [ecx + edx*2], xmm6
  push eax
  lea eax, [eax + edx*4]
  add eax, edx
  movdqu [eax + edx*2], xmm7
  pop eax
  movdqu xmm4, [esp + 96]
  movdqu xmm5, [esp + 112]
  movdqu xmm6, [esp + 128]
  movdqu xmm7, [esp + 144]
  add esp, 160
end;

procedure SimdFillArgs86(A: PFillArgs);
asm
  push ebx                  { salvar ANTES de sobrescrever }
  push esi
  push edi
  mov esi, [eax]            { Prev }
  mov edi, [eax + 4]        { Ref }
  mov ebx, [eax + 8]        { Next }
  push dword ptr [eax + 12] { WithXor (4o push = topo) }
  sub esp, 2056
  xor ecx, ecx
  cmp dword ptr [esp + 2056], 0
  jne @@ix
@@init0:
  movdqu xmm0, [esi + ecx]
  movdqu xmm1, [edi + ecx]
  pxor xmm0, xmm1
  movdqu [esp + ecx], xmm0
  movdqu [esp + 1024 + ecx], xmm0
  add ecx, 16
  cmp ecx, 1024
  jne @@init0
  jmp @@rowsp
@@ix:
@@initx:
  movdqu xmm0, [esi + ecx]
  movdqu xmm1, [edi + ecx]
  pxor xmm0, xmm1
  movdqu [esp + ecx], xmm0
  movdqu xmm2, [ebx + ecx]
  pxor xmm0, xmm2
  movdqu [esp + 1024 + ecx], xmm0
  add ecx, 16
  cmp ecx, 1024
  jne @@initx
@@rowsp:
  mov dword ptr [esp + 2048], 0
@@rowsl:
  mov eax, [esp + 2048]
  shl eax, 7
  add eax, esp
  mov edx, 16
  call SimdRoundPair86
  inc dword ptr [esp + 2048]
  cmp dword ptr [esp + 2048], 8
  jb @@rowsl
  mov dword ptr [esp + 2048], 0
@@colsl:
  mov eax, [esp + 2048]
  shl eax, 4
  add eax, esp
  mov edx, 128
  call SimdRoundPair86
  inc dword ptr [esp + 2048]
  cmp dword ptr [esp + 2048], 8
  jb @@colsl
  xor ecx, ecx
@@fin0:
  movdqu xmm0, [esp + ecx]
  movdqu xmm1, [esp + 1024 + ecx]
  pxor xmm0, xmm1
  movdqu [ebx + ecx], xmm0
  add ecx, 16
  cmp ecx, 1024
  jne @@fin0
@@dun:
  add esp, 2056
  pop ecx                   { descarta WithXor }
  pop edi
  pop esi
  pop ebx
end;
{$ENDIF}
{$ENDIF}

{$ELSE}
function CPUHaveSse2: Boolean;
begin
  Result := False; { alvos sem Delphi-Windows: caminho escalar }
end;
{$IFEND}

{ Linux64 x64 (Delphi-Linux64 e FPC-Linux): objeto ELF externo (GAS),
  transcrito op-por-op do asm BASM Windows acima (mesma semantica de
  src/opt.c). Linkado estaticamente; SimdAvailable confere a flag "sse2"
  em /proc/cpuinfo. }
{$IF Defined(CPUX64) and (Defined(LINUX64) or Defined(LINUX))}

{$IFDEF FPC}
{$L HDArgon2SimdLinux.o}
{ SysV: hdargon2_simd_fill_block(prev=*rdi, ref=*rsi, next=*rdx, with_xor=ecx). }
procedure SimdFillBlockNix(Prev, Ref, Next: Pointer;
  WithXor: Integer); cdecl; external name 'hdargon2_simd_fill_block';
{$ELSE}
{ DCCLINUX64/LLVM: sintaxe "external object" (a diretiva $L dessa familia
  nao aceita objetos ELF). }
procedure SimdFillBlockNix(Prev, Ref, Next: Pointer;
  WithXor: Integer); cdecl; external object 'HDArgon2SimdLinux.o'
  name 'hdargon2_simd_fill_block';
{$ENDIF}

{ Procura a flag "sse2" em /proc/cpuinfo (basta o primeiro nucleo). }
function LinuxCpuHaveSse2: Boolean;
const
  Chunk = 8192;
var
  F: THandle;
  Buff: array[0..Chunk - 1] of Byte;
  R, I: Integer;
begin
  Result := False;
  FillChar(Buff, SizeOf(Buff), 0);
  F := FileOpen('/proc/cpuinfo', fmOpenRead or fmShareDenyNone);
  if F = THandle(-1) then
    Exit;
  try
    repeat
      R := FileRead(F, Buff[0], Chunk);
      if R <= 0 then
        Exit;
      I := 0;
      while I + 4 <= R do
      begin
        if (Buff[I] = Ord('s')) and (Buff[I + 1] = Ord('s')) and
           (Buff[I + 2] = Ord('e')) and (Buff[I + 3] = Ord('2')) then
        begin
          Result := True;
          Exit;
        end;
        Inc(I);
      end;
    until False;
  finally
    FileClose(F);
  end;
end;

{$IFEND}

{$IFDEF HDARGON2_AVX2}
{$IF Defined(MSWINDOWS)}
{$L HDArgon2Avx2Win64.obj}
procedure Avx2FillBlock(Prev, Ref, Next: Pointer; WithXor: Integer);
  external name 'hdargon2_avx2_fill_block';
function CpuHasAvx2: Integer; external name 'hdargon2_cpu_avx2';
procedure AvxFillBlock(Prev, Ref, Next: Pointer; WithXor: Integer);
  external name 'hdargon2_avx_fill_block';
function CpuHasAvx: Integer; external name 'hdargon2_cpu_avx';
{$ELSEIF Defined(FPC)}
{$L HDArgon2Avx2Linux.o}
procedure Avx2FillBlock(Prev, Ref, Next: Pointer; WithXor: Integer); cdecl;
  external name 'hdargon2_avx2_fill_block';
function CpuHasAvx2: Integer; cdecl; external name 'hdargon2_cpu_avx2';
procedure AvxFillBlock(Prev, Ref, Next: Pointer; WithXor: Integer); cdecl;
  external name 'hdargon2_avx_fill_block';
function CpuHasAvx: Integer; cdecl; external name 'hdargon2_cpu_avx';
{$ELSE}
procedure Avx2FillBlock(Prev, Ref, Next: Pointer; WithXor: Integer); cdecl;
  external object 'HDArgon2Avx2Linux.o' name 'hdargon2_avx2_fill_block';
function CpuHasAvx2: Integer; cdecl;
  external object 'HDArgon2Avx2Linux.o' name 'hdargon2_cpu_avx2';
procedure AvxFillBlock(Prev, Ref, Next: Pointer; WithXor: Integer); cdecl;
  external object 'HDArgon2Avx2Linux.o' name 'hdargon2_avx_fill_block';
function CpuHasAvx: Integer; cdecl;
  external object 'HDArgon2Avx2Linux.o' name 'hdargon2_cpu_avx';
{$IFEND}
{$ENDIF}

{ API publica: x64 = asm direto (register conv: RCX/RDX/R8/R9d);
  x86 = wrapper que empacota os args em um record (1 ponteiro por EAX). }
procedure SimdFillBlock(Prev, Ref, Next: Pointer; WithXor: Integer);
{$IF Defined(CPUX64) and Defined(MSWINDOWS) and not Defined(FPC)}
begin
  if SimdAvx2 then
    Avx2FillBlock(Prev, Ref, Next, WithXor)
  else if SimdAvx then
    AvxFillBlock(Prev, Ref, Next, WithXor)
  else
    SimdFillBlockX(Prev, Ref, Next, WithXor);
end;
{$ELSEIF Defined(CPUX64) and (Defined(LINUX64) or Defined(LINUX))}
begin
  if SimdAvx2 then
    Avx2FillBlock(Prev, Ref, Next, WithXor)
  else if SimdAvx then
    AvxFillBlock(Prev, Ref, Next, WithXor)
  else
    SimdFillBlockNix(Prev, Ref, Next, WithXor);
end;
{$ELSEIF Defined(HDARGON2_AVX2)}
begin
  { FPC-Windows x64: AVX2 ou AVX (o SSE2 em BASM e exclusivo do Delphi) }
  if SimdAvx2 then
    Avx2FillBlock(Prev, Ref, Next, WithXor)
  else
    AvxFillBlock(Prev, Ref, Next, WithXor);
end;
{$ELSEIF Defined(CPUX86) and Defined(MSWINDOWS) and not Defined(FPC)}
var
  A: TFillArgs;
begin
  A.Prev := Prev;
  A.Ref := Ref;
  A.Next := Next;
  A.WithXor := WithXor;
  SimdFillArgs86(@A);
end;
{$ELSE}
begin
  { outros alvos: caminho escalar (guardas em Blamka); no-op aqui. }
end;
{$IFEND}

initialization
{$IFDEF HDARGON2_AVX2}
  SimdAvx2 := CpuHasAvx2 <> 0;
  SimdAvx := CpuHasAvx <> 0;
{$ENDIF}
{$IF Defined(CPUX64) and Defined(MSWINDOWS) and not Defined(FPC)}
  SimdAvailable := True; { SSE2 obrigatorio no ABI x64 }
{$ELSEIF Defined(CPUX64) and (Defined(LINUX64) or Defined(LINUX))}
  SimdAvailable := LinuxCpuHaveSse2; { flag "sse2" em /proc/cpuinfo }
{$ELSEIF Defined(CPUX86) and Defined(MSWINDOWS) and not Defined(FPC)}
  SimdAvailable := CPUHaveSse2;
{$ELSEIF Defined(HDARGON2_AVX2)}
  SimdAvailable := SimdAvx2 or SimdAvx;
{$ELSE}
  SimdAvailable := False;
{$IFEND}

end.
