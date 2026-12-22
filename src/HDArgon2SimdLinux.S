/*
  HD-Argon2Lib4D - SIMD SSE2 para Linux64 (x86_64, ABI System V)

  Transcricao byte-a-byte-por-acao (op-por-op) das rotinas BASM do
  HDArgon2Lib4D.Simd.pas (Windows x64), que sao o espelho de src/opt.c +
  blake2/blamka-round-opt.h da referencia phc-winner-argon2:

    hdargon2_simd_round_pair   = SimdRoundPair  (12 rounds de um par)
    hdargon2_simd_fill_block   = SimdFillBlockX (fill_block completo)

  Diferencas da versao Windows (BASM):
    - La convencao de chamada e System V AMD64:
        round_pair: rdi = aBase, rsi = aStride  (Win: rcx, rdx)
        fill_block: rdi = prev, rsi = ref, rdx = next, ecx = with_xor
                    (Win: rcx, rdx, r8, r9d)
    - No System V todos os registradores XMM sao volateis (caller-saved),
      entao o round NAO precisa salvar/recuperar xmm8-xmm13 - o frame
      de 112 bytes da versao Windows desaparece (round vira leaf puro).
    - Os nao-volateis usados pelo fill (rbx, r12-r14) sao preservados
      com push/pop, como no Windows.
    - Nenhum acesso a dados globals (PIE-safe); apensar chamadas relativas.

  Registradores usados pelo round (todos volateis no SysV):
    rax, r8-r11 (enderecos), xmm0-xmm13 (estado/scratch).

  Montagem (uma vez, quando o asm mudar):
    as --64 -o HDArgon2SimdLinux.o HDArgon2SimdLinux.S

  O .o resultante e linkado estaticamente pela unit HDArgon2Lib4D.Simd.pas
  via {$L HDArgon2SimdLinux.o} + external (Delphi-Linux64 e FPC-Linux-x64).
*/

    .text
    .intel_syntax noprefix

/* --------------------------------------------------------------- */
/* Round de BLAKE2b-Argon2 (SIMD_ROUND de blamka-round-opt.h) sobre  */
/* UM par de slots em aBase com passo aStride bytes.                 */
/* SysV: rdi = aBase, rsi = aStride. Destroi todo xmm/r volatile.    */
/* --------------------------------------------------------------- */
    .globl hdargon2_simd_round_pair
    .type   hdargon2_simd_round_pair, @function

hdargon2_simd_round_pair:
    /* deslocamentos pre-calculados (stride*2..6) */
    lea     r8,  [rsi + rsi]
    lea     r9,  [r8 + rsi]
    lea     r10, [r8 + r8]
    lea     r11, [r10 + rsi]
    lea     rax, [r10 + r8]        /* 6s */
    movdqu  xmm0, [rdi]
    movdqu  xmm1, [rdi + rsi]
    movdqu  xmm2, [rdi + r8]
    movdqu  xmm3, [rdi + r9]
    movdqu  xmm4, [rdi + r10]
    movdqu  xmm5, [rdi + r11]
    movdqu  xmm6, [rdi + rax]
    add     rax, rsi               /* 7s */
    movdqu  xmm7, [rdi + rax]

    /* G1 */
    movdqa  xmm8, xmm0
    pmuludq xmm8, xmm2
    paddq   xmm8, xmm8
    paddq   xmm0, xmm2
    paddq   xmm0, xmm8
    movdqa  xmm8, xmm1
    pmuludq xmm8, xmm3
    paddq   xmm8, xmm8
    paddq   xmm1, xmm3
    paddq   xmm1, xmm8
    pxor    xmm6, xmm0
    pshufd  xmm6, xmm6, 0xB1
    pxor    xmm7, xmm1
    pshufd  xmm7, xmm7, 0xB1
    movdqa  xmm8, xmm4
    pmuludq xmm8, xmm6
    paddq   xmm8, xmm8
    paddq   xmm4, xmm6
    paddq   xmm4, xmm8
    movdqa  xmm8, xmm5
    pmuludq xmm8, xmm7
    paddq   xmm8, xmm8
    paddq   xmm5, xmm7
    paddq   xmm5, xmm8
    pxor    xmm2, xmm4
    movdqa  xmm9, xmm2
    psrlq   xmm9, 24
    psllq   xmm2, 40
    por     xmm2, xmm9
    pxor    xmm3, xmm5
    movdqa  xmm9, xmm3
    psrlq   xmm9, 24
    psllq   xmm3, 40
    por     xmm3, xmm9

    /* G2 */
    movdqa  xmm8, xmm0
    pmuludq xmm8, xmm2
    paddq   xmm8, xmm8
    paddq   xmm0, xmm2
    paddq   xmm0, xmm8
    movdqa  xmm8, xmm1
    pmuludq xmm8, xmm3
    paddq   xmm8, xmm8
    paddq   xmm1, xmm3
    paddq   xmm1, xmm8
    pxor    xmm6, xmm0
    movdqa  xmm9, xmm6
    psrlq   xmm9, 16
    psllq   xmm6, 48
    por     xmm6, xmm9
    pxor    xmm7, xmm1
    movdqa  xmm9, xmm7
    psrlq   xmm9, 16
    psllq   xmm7, 48
    por     xmm7, xmm9
    movdqa  xmm8, xmm4
    pmuludq xmm8, xmm6
    paddq   xmm8, xmm8
    paddq   xmm4, xmm6
    paddq   xmm4, xmm8
    movdqa  xmm8, xmm5
    pmuludq xmm8, xmm7
    paddq   xmm8, xmm8
    paddq   xmm5, xmm7
    paddq   xmm5, xmm8
    pxor    xmm2, xmm4
    movdqa  xmm9, xmm2
    psrlq   xmm9, 63
    psllq   xmm2, 1
    por     xmm2, xmm9
    pxor    xmm3, xmm5
    movdqa  xmm9, xmm3
    psrlq   xmm9, 63
    psllq   xmm3, 1
    por     xmm3, xmm9

    /* DIAGONALIZE (SSE2) */
    movdqa  xmm10, xmm6
    movdqa  xmm11, xmm2
    movdqa  xmm12, xmm4
    movdqa  xmm4, xmm5
    movdqa  xmm5, xmm12
    movdqa  xmm13, xmm10
    punpcklqdq xmm13, xmm13
    movdqa  xmm12, xmm7
    punpckhqdq xmm12, xmm13
    movdqa  xmm6, xmm12
    movdqa  xmm12, xmm7
    punpcklqdq xmm12, xmm12
    punpckhqdq xmm10, xmm12
    movdqa  xmm7, xmm10
    movdqa  xmm12, xmm3
    punpcklqdq xmm12, xmm12
    punpckhqdq xmm2, xmm12
    movdqa  xmm12, xmm11
    punpcklqdq xmm12, xmm12
    punpckhqdq xmm3, xmm12

    /* G1 */
    movdqa  xmm8, xmm0
    pmuludq xmm8, xmm2
    paddq   xmm8, xmm8
    paddq   xmm0, xmm2
    paddq   xmm0, xmm8
    movdqa  xmm8, xmm1
    pmuludq xmm8, xmm3
    paddq   xmm8, xmm8
    paddq   xmm1, xmm3
    paddq   xmm1, xmm8
    pxor    xmm6, xmm0
    pshufd  xmm6, xmm6, 0xB1
    pxor    xmm7, xmm1
    pshufd  xmm7, xmm7, 0xB1
    movdqa  xmm8, xmm4
    pmuludq xmm8, xmm6
    paddq   xmm8, xmm8
    paddq   xmm4, xmm6
    paddq   xmm4, xmm8
    movdqa  xmm8, xmm5
    pmuludq xmm8, xmm7
    paddq   xmm8, xmm8
    paddq   xmm5, xmm7
    paddq   xmm5, xmm8
    pxor    xmm2, xmm4
    movdqa  xmm9, xmm2
    psrlq   xmm9, 24
    psllq   xmm2, 40
    por     xmm2, xmm9
    pxor    xmm3, xmm5
    movdqa  xmm9, xmm3
    psrlq   xmm9, 24
    psllq   xmm3, 40
    por     xmm3, xmm9

    /* G2 */
    movdqa  xmm8, xmm0
    pmuludq xmm8, xmm2
    paddq   xmm8, xmm8
    paddq   xmm0, xmm2
    paddq   xmm0, xmm8
    movdqa  xmm8, xmm1
    pmuludq xmm8, xmm3
    paddq   xmm8, xmm8
    paddq   xmm1, xmm3
    paddq   xmm1, xmm8
    pxor    xmm6, xmm0
    movdqa  xmm9, xmm6
    psrlq   xmm9, 16
    psllq   xmm6, 48
    por     xmm6, xmm9
    pxor    xmm7, xmm1
    movdqa  xmm9, xmm7
    psrlq   xmm9, 16
    psllq   xmm7, 48
    por     xmm7, xmm9
    movdqa  xmm8, xmm4
    pmuludq xmm8, xmm6
    paddq   xmm8, xmm8
    paddq   xmm4, xmm6
    paddq   xmm4, xmm8
    movdqa  xmm8, xmm5
    pmuludq xmm8, xmm7
    paddq   xmm8, xmm8
    paddq   xmm5, xmm7
    paddq   xmm5, xmm8
    pxor    xmm2, xmm4
    movdqa  xmm9, xmm2
    psrlq   xmm9, 63
    psllq   xmm2, 1
    por     xmm2, xmm9
    pxor    xmm3, xmm5
    movdqa  xmm9, xmm3
    psrlq   xmm9, 63
    psllq   xmm3, 1
    por     xmm3, xmm9

    /* UNDIAGONALIZE (SSE2) */
    movdqa  xmm12, xmm4
    movdqa  xmm4, xmm5
    movdqa  xmm5, xmm12
    movdqa  xmm10, xmm2
    movdqa  xmm11, xmm6
    movdqa  xmm13, xmm3
    movdqa  xmm12, xmm2
    punpcklqdq xmm12, xmm12
    punpckhqdq xmm13, xmm12
    movdqa  xmm2, xmm13
    movdqa  xmm12, xmm3
    punpcklqdq xmm12, xmm12
    punpckhqdq xmm10, xmm12
    movdqa  xmm3, xmm10
    movdqa  xmm12, xmm7
    punpcklqdq xmm12, xmm12
    punpckhqdq xmm6, xmm12
    movdqa  xmm12, xmm11
    punpcklqdq xmm12, xmm12
    punpckhqdq xmm7, xmm12

    /* stores */
    movdqu  [rdi], xmm0
    movdqu  [rdi + rsi], xmm1
    movdqu  [rdi + r8], xmm2
    movdqu  [rdi + r9], xmm3
    movdqu  [rdi + r10], xmm4
    movdqu  [rdi + r11], xmm5
    movdqu  [rdi + rax], xmm7
    sub     rax, rsi
    movdqu  [rdi + rax], xmm6

    ret

/* --------------------------------------------------------------- */
/* fill_block completo (fill_block_with_xor de opt.c):               */
/*   state = SHA_ultimate(prev, ref, sem/with xor) 16 rounds,        */
/*   depois next = state (+ ref, com xor).                          */
/* SysV: rdi = prev, rsi = ref, rdx = next, ecx = with_xor.          */
/* Preserva rbx, r12-r14 (nao-volateis SysV).                       */
/* --------------------------------------------------------------- */
    .globl hdargon2_simd_fill_block
    .type   hdargon2_simd_fill_block, @function

hdargon2_simd_fill_block:
    push    rbx
    push    r12
    push    r13
    push    r14
    /* mapeia args do Win para os registradores de trabalho: */
    /* rdi = prev (ja certo), precisa mover next->rbx e flag->r13d; */
    /* ref: Win usava rdi (de rdx) - aqui ref esta em rsi. Para
       88reusar 1:1 as sequencias validadas, troca rdi<->rsi: */
    mov     rbx, rdx                /* next */
    mov     r13d, ecx               /* with_xor */
    mov     rax, rdi
    mov     rdi, rsi                /* rdi = ref  (como no Win) */
    mov     rsi, rax                /* rsi = prev */

    sub     rsp, 2048
    xor     r10d, r10d
    test    r13d, r13d
    jnz     .Lix

.Linit0:
    movdqu  xmm0, [rsi + r10]       /* prev */
    movdqu  xmm1, [rdi + r10]       /* ref  */
    pxor    xmm0, xmm1
    movdqu  [rsp + r10], xmm0
    movdqu  [rsp + 1024 + r10], xmm0
    add     r10, 16
    cmp     r10d, 1024
    jne     .Linit0
    jmp     .Lrowsp

.Lix:
.Linitx:
    movdqu  xmm0, [rsi + r10]       /* prev */
    movdqu  xmm1, [rdi + r10]       /* ref  */
    pxor    xmm0, xmm1
    movdqu  [rsp + r10], xmm0
    movdqu  xmm2, [rbx + r10]       /* next */
    pxor    xmm0, xmm2
    movdqu  [rsp + 1024 + r10], xmm0
    add     r10, 16
    cmp     r10d, 1024
    jne     .Linitx

.Lrowsp:
    mov     r12, rsp
    mov     rsi, 16                 /* stride das linhas */
    mov     r14d, 8
.Lrowsl:
    mov     rdi, r12
    call    hdargon2_simd_round_pair
    add     r12, 128
    dec     r14d
    jne     .Lrowsl

    mov     r12, rsp
    mov     rsi, 128                /* stride das colunas */
    mov     r14d, 8
.Lcolsl:
    mov     rdi, r12
    call    hdargon2_simd_round_pair
    add     r12, 16
    dec     r14d
    jne     .Lcolsl

    xor     r10d, r10d
.Lfin:
    movdqu  xmm0, [rsp + r10]
    movdqu  xmm1, [rsp + 1024 + r10]
    pxor    xmm0, xmm1
    movdqu  [rbx + r10], xmm0
    add     r10, 16
    cmp     r10d, 1024
    jne     .Lfin

    add     rsp, 2048
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

    .section .note.GNU-stack,"",@progbits
