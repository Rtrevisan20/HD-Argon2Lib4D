/*
  HD-Argon2Lib4D - fill_block AVX2 e AVX para x86-64 (Windows x64 e Linux x64)

  Mesma matematica do ramo AVX2 da referencia (src/opt.c +
  blake2/blamka-round-opt.h), com as passagens fundidas:
    1a passagem (linhas) : R = prev ^ ref; guarda XY = R [^ next]; round; estado
    2a passagem (colunas): round; next = estado ^ XY
  next so e escrito na 2a passagem, quando prev/ref/next ja foram lidos;
  por isso next pode ser o mesmo bloco que ref ou prev.

  Exporta:
    int  hdargon2_cpu_avx2(void)      1 se a CPU e o SO suportam AVX2
    void hdargon2_avx2_fill_block(prev, ref, next, int with_xor)
    int  hdargon2_cpu_avx(void)       1 se a CPU e o SO suportam AVX + SSSE3
    void hdargon2_avx_fill_block(prev, ref, next, int with_xor)

  O mesmo fonte gera os dois objetos (nenhuma relocacao; constantes ficam
  em .text). Montagem, so quando este arquivo mudar (binutils no Linux/WSL):
    as --64 -o HDArgon2Avx2Linux.o HDArgon2SimdAvx2.S
    as --64 --defsym WIN64=1 -o w.o HDArgon2SimdAvx2.S
    objcopy -O pe-x86-64 -R .note.GNU-stack -R .note.gnu.property w.o HDArgon2Avx2Win64.obj

  Licenca: CC0 1.0 / Apache 2.0 (atribuicao mantida).
*/
    .text
    .intel_syntax noprefix

/* a = a + b + 2 * lo32(a) * lo32(b) */
.macro FBLA a, b
    vpmuludq ymm8, \a, \b
    vpaddq  \a, \a, \b
    vpaddq  ymm8, ymm8, ymm8
    vpaddq  \a, \a, ymm8
.endm

/* Dois G em paralelo: (a0,b0,c0,d0) e (a1,b1,c1,d1).
   ymm8/ymm9 = temporarios, ymm10 = rotr24, ymm11 = rotr16 */
.macro GG a0, b0, c0, d0, a1, b1, c1, d1
    FBLA    \a0, \b0
    FBLA    \a1, \b1
    vpxor   \d0, \d0, \a0
    vpxor   \d1, \d1, \a1
    vpshufd \d0, \d0, 0xB1
    vpshufd \d1, \d1, 0xB1
    FBLA    \c0, \d0
    FBLA    \c1, \d1
    vpxor   \b0, \b0, \c0
    vpxor   \b1, \b1, \c1
    vpshufb \b0, \b0, ymm10
    vpshufb \b1, \b1, ymm10
    FBLA    \a0, \b0
    FBLA    \a1, \b1
    vpxor   \d0, \d0, \a0
    vpxor   \d1, \d1, \a1
    vpshufb \d0, \d0, ymm11
    vpshufb \d1, \d1, ymm11
    FBLA    \c0, \d0
    FBLA    \c1, \d1
    vpxor   \b0, \b0, \c0
    vpxor   \b1, \b1, \c1
    vpaddq  ymm8, \b0, \b0
    vpsrlq  \b0, \b0, 63
    vpor    \b0, \b0, ymm8
    vpaddq  ymm9, \b1, \b1
    vpsrlq  \b1, \b1, 63
    vpor    \b1, \b1, ymm9
.endm

/* carrega prev ^ ref, guarda em XY (rsp+1024) */
.macro LDX r, o
    vmovdqu \r, [rdi + rax + \o]
    vpxor   \r, \r, [rsi + rax + \o]
    vmovdqa [rsp + rax + 1024 + \o], \r
.endm

/* XY ^= next */
.macro XNX o
    vmovdqa ymm8, [rsp + rax + 1024 + \o]
    vpxor   ymm8, ymm8, [rdx + rax + \o]
    vmovdqa [rsp + rax + 1024 + \o], ymm8
.endm

/* next = estado ^ XY */
.macro STX r, o
    vpxor   \r, \r, [rsp + rax + 1024 + \o]
    vmovdqu [rdx + rax + \o], \r
.endm

    .globl  hdargon2_avx2_fill_block
    .p2align 5
hdargon2_avx2_fill_block:
    push    rbp
    mov     rbp, rsp
.ifdef WIN64
    /* ABI Windows: rdi, rsi e xmm6-xmm15 pertencem ao chamador */
    push    rdi
    push    rsi
    sub     rsp, 96
    movdqu  [rsp +  0], xmm6
    movdqu  [rsp + 16], xmm7
    movdqu  [rsp + 32], xmm8
    movdqu  [rsp + 48], xmm9
    movdqu  [rsp + 64], xmm10
    movdqu  [rsp + 80], xmm11
    mov     r11, rsp
    mov     rdi, rcx
    mov     rsi, rdx
    mov     rdx, r8
    mov     ecx, r9d
.endif
    and     rsp, -32
    sub     rsp, 2048
    vbroadcasti128 ymm10, [rip + .Lrot24]
    vbroadcasti128 ymm11, [rip + .Lrot16]

    /* linhas: 2 rounds independentes por volta (256 bytes) */
    xor     eax, eax
    .p2align 5
.Lrows:
    LDX     ymm0, 0
    LDX     ymm2, 32
    LDX     ymm4, 64
    LDX     ymm6, 96
    LDX     ymm1, 128
    LDX     ymm3, 160
    LDX     ymm5, 192
    LDX     ymm7, 224
    test    ecx, ecx
    jz      .Lnoxor
    XNX     0
    XNX     32
    XNX     64
    XNX     96
    XNX     128
    XNX     160
    XNX     192
    XNX     224
.Lnoxor:
    GG      ymm0, ymm2, ymm4, ymm6, ymm1, ymm3, ymm5, ymm7
    vpermq  ymm2, ymm2, 0x39
    vpermq  ymm3, ymm3, 0x39
    vpermq  ymm4, ymm4, 0x4E
    vpermq  ymm5, ymm5, 0x4E
    vpermq  ymm6, ymm6, 0x93
    vpermq  ymm7, ymm7, 0x93
    GG      ymm0, ymm2, ymm4, ymm6, ymm1, ymm3, ymm5, ymm7
    vpermq  ymm2, ymm2, 0x93
    vpermq  ymm3, ymm3, 0x93
    vpermq  ymm4, ymm4, 0x4E
    vpermq  ymm5, ymm5, 0x4E
    vpermq  ymm6, ymm6, 0x39
    vpermq  ymm7, ymm7, 0x39
    vmovdqa [rsp + rax +   0], ymm0
    vmovdqa [rsp + rax +  32], ymm2
    vmovdqa [rsp + rax +  64], ymm4
    vmovdqa [rsp + rax +  96], ymm6
    vmovdqa [rsp + rax + 128], ymm1
    vmovdqa [rsp + rax + 160], ymm3
    vmovdqa [rsp + rax + 192], ymm5
    vmovdqa [rsp + rax + 224], ymm7
    add     eax, 256
    cmp     eax, 1024
    jne     .Lrows

    /* colunas: cada faixa de 128 bits e um round independente */
    xor     eax, eax
    .p2align 5
.Lcols:
    vmovdqa ymm0, [rsp + rax +   0]
    vmovdqa ymm1, [rsp + rax + 128]
    vmovdqa ymm2, [rsp + rax + 256]
    vmovdqa ymm3, [rsp + rax + 384]
    vmovdqa ymm4, [rsp + rax + 512]
    vmovdqa ymm5, [rsp + rax + 640]
    vmovdqa ymm6, [rsp + rax + 768]
    vmovdqa ymm7, [rsp + rax + 896]
    GG      ymm0, ymm2, ymm4, ymm6, ymm1, ymm3, ymm5, ymm7
    /* diagonaliza: b0=(b0.1,b1.0) b1=(b1.1,b0.0) d0=(d1.1,d0.0) d1=(d0.1,d1.0);
       c0<->c1 resolvido trocando os registradores no GG */
    vpalignr ymm8, ymm3, ymm2, 8
    vpalignr ymm3, ymm2, ymm3, 8
    vmovdqa ymm2, ymm8
    vpalignr ymm9, ymm6, ymm7, 8
    vpalignr ymm7, ymm7, ymm6, 8
    vmovdqa ymm6, ymm9
    GG      ymm0, ymm2, ymm5, ymm6, ymm1, ymm3, ymm4, ymm7
    vpalignr ymm8, ymm2, ymm3, 8
    vpalignr ymm3, ymm3, ymm2, 8
    vpalignr ymm9, ymm7, ymm6, 8
    vpalignr ymm7, ymm6, ymm7, 8
    STX     ymm0, 0
    STX     ymm1, 128
    STX     ymm8, 256
    STX     ymm3, 384
    STX     ymm4, 512
    STX     ymm5, 640
    STX     ymm9, 768
    STX     ymm7, 896
    add     eax, 32
    cmp     eax, 128
    jne     .Lcols

    vzeroupper
.ifdef WIN64
    movdqu  xmm6,  [r11 +  0]
    movdqu  xmm7,  [r11 + 16]
    movdqu  xmm8,  [r11 + 32]
    movdqu  xmm9,  [r11 + 48]
    movdqu  xmm10, [r11 + 64]
    movdqu  xmm11, [r11 + 80]
    lea     rsp, [r11 + 96]
    pop     rsi
    pop     rdi
.else
    mov     rsp, rbp
.endif
    pop     rbp
    ret

/* AVX2 exige: OSXSAVE+AVX (leaf 1), XMM/YMM salvos pelo SO (XCR0) e leaf 7 */
    .globl  hdargon2_cpu_avx2
    .p2align 4
hdargon2_cpu_avx2:
    push    rbx
    xor     eax, eax
    cpuid
    cmp     eax, 7
    jb      .Lno
    mov     eax, 1
    xor     ecx, ecx
    cpuid
    and     ecx, 0x18000000
    cmp     ecx, 0x18000000
    jne     .Lno
    xor     ecx, ecx
    xgetbv
    and     eax, 6
    cmp     eax, 6
    jne     .Lno
    mov     eax, 7
    xor     ecx, ecx
    cpuid
    mov     eax, ebx
    shr     eax, 5
    and     eax, 1
    pop     rbx
    ret
.Lno:
    xor     eax, eax
    pop     rbx
    ret

    .p2align 4
.Lrot24:
    .byte 3,4,5,6,7,0,1,2,11,12,13,14,15,8,9,10
.Lrot16:
    .byte 2,3,4,5,6,7,0,1,10,11,12,13,14,15,8,9

/* ------------------------------------------------------------------ */
/* Nucleo AVX de 128 bits: CPUs com AVX e sem AVX2 (Intel Sandy/Ivy     */
/* Bridge, AMD Bulldozer/Jaguar). ".noavx2" faz o montador RECUSAR      */
/* qualquer instrucao AVX2 daqui ate o fim do arquivo.                  */
/* ------------------------------------------------------------------ */
    .text
    .arch   .noavx2

/* a = a + b + 2 * lo32(a) * lo32(b) */
.macro FBLX a, b
    vpmuludq xmm8, \a, \b
    vpaddq  \a, \a, \b
    vpaddq  xmm8, xmm8, xmm8
    vpaddq  \a, \a, xmm8
.endm

/* Idem, em 128 bits: (a0,b0,c0,d0) e (a1,b1,c1,d1).
   xmm8/xmm9 = temporarios, xmm10 = rotr24, xmm11 = rotr16 */
.macro GX a0, b0, c0, d0, a1, b1, c1, d1
    FBLX    \a0, \b0
    FBLX    \a1, \b1
    vpxor   \d0, \d0, \a0
    vpxor   \d1, \d1, \a1
    vpshufd \d0, \d0, 0xB1
    vpshufd \d1, \d1, 0xB1
    FBLX    \c0, \d0
    FBLX    \c1, \d1
    vpxor   \b0, \b0, \c0
    vpxor   \b1, \b1, \c1
    vpshufb \b0, \b0, xmm10
    vpshufb \b1, \b1, xmm10
    FBLX    \a0, \b0
    FBLX    \a1, \b1
    vpxor   \d0, \d0, \a0
    vpxor   \d1, \d1, \a1
    vpshufb \d0, \d0, xmm11
    vpshufb \d1, \d1, xmm11
    FBLX    \c0, \d0
    FBLX    \c1, \d1
    vpxor   \b0, \b0, \c0
    vpxor   \b1, \b1, \c1
    vpaddq  xmm8, \b0, \b0
    vpsrlq  \b0, \b0, 63
    vpor    \b0, \b0, xmm8
    vpaddq  xmm9, \b1, \b1
    vpsrlq  \b1, \b1, 63
    vpor    \b1, \b1, xmm9
.endm

/* carrega prev ^ ref, guarda em XY (rsp+1024) */
.macro LDXX r, o
    vmovdqu \r, [rdi + rax + \o]
    vpxor   \r, \r, [rsi + rax + \o]
    vmovdqa [rsp + rax + 1024 + \o], \r
.endm

/* XY ^= next */
.macro XNXX o
    vmovdqa xmm8, [rsp + rax + 1024 + \o]
    vpxor   xmm8, xmm8, [rdx + rax + \o]
    vmovdqa [rsp + rax + 1024 + \o], xmm8
.endm

    .globl  hdargon2_avx_fill_block
    .p2align 5
hdargon2_avx_fill_block:
    push    rbp
    mov     rbp, rsp
.ifdef WIN64
    /* ABI Windows: rdi, rsi e xmm6-xmm15 pertencem ao chamador */
    push    rdi
    push    rsi
    sub     rsp, 96
    movdqu  [rsp +  0], xmm6
    movdqu  [rsp + 16], xmm7
    movdqu  [rsp + 32], xmm8
    movdqu  [rsp + 48], xmm9
    movdqu  [rsp + 64], xmm10
    movdqu  [rsp + 80], xmm11
    mov     r11, rsp
    mov     rdi, rcx
    mov     rsi, rdx
    mov     rdx, r8
    mov     ecx, r9d
.endif
    and     rsp, -32
    sub     rsp, 2048
    vmovdqa xmm10, [rip + .Lrot24]
    vmovdqa xmm11, [rip + .Lrot16]
.ifndef NOPF
    /* ref vem de um endereco aleatorio da RAM: pede as 16 linhas ja */
    prefetcht0 [rsi + 0]
    prefetcht0 [rsi + 64]
    prefetcht0 [rsi + 128]
    prefetcht0 [rsi + 192]
    prefetcht0 [rsi + 256]
    prefetcht0 [rsi + 320]
    prefetcht0 [rsi + 384]
    prefetcht0 [rsi + 448]
    prefetcht0 [rsi + 512]
    prefetcht0 [rsi + 576]
    prefetcht0 [rsi + 640]
    prefetcht0 [rsi + 704]
    prefetcht0 [rsi + 768]
    prefetcht0 [rsi + 832]
    prefetcht0 [rsi + 896]
    prefetcht0 [rsi + 960]
.endif

    /* linhas: 1 round por volta (128 bytes) */
    xor     eax, eax
    .p2align 5
.Lxrows:
    LDXX    xmm0, 0
    LDXX    xmm1, 16
    LDXX    xmm2, 32
    LDXX    xmm3, 48
    LDXX    xmm4, 64
    LDXX    xmm5, 80
    LDXX    xmm6, 96
    LDXX    xmm7, 112
    test    ecx, ecx
    jz      .Lxnoxor
    XNXX    0
    XNXX    16
    XNXX    32
    XNXX    48
    XNXX    64
    XNXX    80
    XNXX    96
    XNXX    112
.Lxnoxor:
    GX      xmm0, xmm2, xmm4, xmm6, xmm1, xmm3, xmm5, xmm7
    /* diagonaliza (ver .Lcols); c0<->c1 por troca de registradores */
    vpalignr xmm8, xmm3, xmm2, 8
    vpalignr xmm3, xmm2, xmm3, 8
    vmovdqa xmm2, xmm8
    vpalignr xmm9, xmm6, xmm7, 8
    vpalignr xmm7, xmm7, xmm6, 8
    vmovdqa xmm6, xmm9
    GX      xmm0, xmm2, xmm5, xmm6, xmm1, xmm3, xmm4, xmm7
    vpalignr xmm8, xmm2, xmm3, 8
    vpalignr xmm3, xmm3, xmm2, 8
    vpalignr xmm9, xmm7, xmm6, 8
    vpalignr xmm7, xmm6, xmm7, 8
    vmovdqa [rsp + rax + 0], xmm0
    vmovdqa [rsp + rax + 16], xmm1
    vmovdqa [rsp + rax + 32], xmm8
    vmovdqa [rsp + rax + 48], xmm3
    vmovdqa [rsp + rax + 64], xmm4
    vmovdqa [rsp + rax + 80], xmm5
    vmovdqa [rsp + rax + 96], xmm9
    vmovdqa [rsp + rax + 112], xmm7
    sub     eax, -128
    cmp     eax, 1024
    jne     .Lxrows

    /* colunas: 1 round por volta (16 bytes) */
    xor     eax, eax
    .p2align 5
.Lxcols:
    vmovdqa xmm0, [rsp + rax + 0]
    vmovdqa xmm1, [rsp + rax + 128]
    vmovdqa xmm2, [rsp + rax + 256]
    vmovdqa xmm3, [rsp + rax + 384]
    vmovdqa xmm4, [rsp + rax + 512]
    vmovdqa xmm5, [rsp + rax + 640]
    vmovdqa xmm6, [rsp + rax + 768]
    vmovdqa xmm7, [rsp + rax + 896]
    GX      xmm0, xmm2, xmm4, xmm6, xmm1, xmm3, xmm5, xmm7
    /* diagonaliza (ver .Lcols); c0<->c1 por troca de registradores */
    vpalignr xmm8, xmm3, xmm2, 8
    vpalignr xmm3, xmm2, xmm3, 8
    vmovdqa xmm2, xmm8
    vpalignr xmm9, xmm6, xmm7, 8
    vpalignr xmm7, xmm7, xmm6, 8
    vmovdqa xmm6, xmm9
    GX      xmm0, xmm2, xmm5, xmm6, xmm1, xmm3, xmm4, xmm7
    vpalignr xmm8, xmm2, xmm3, 8
    vpalignr xmm3, xmm3, xmm2, 8
    vpalignr xmm9, xmm7, xmm6, 8
    vpalignr xmm7, xmm6, xmm7, 8
    vpxor   xmm0, xmm0, [rsp + rax + 1024]
    vmovdqu [rdx + rax + 0], xmm0
    vpxor   xmm1, xmm1, [rsp + rax + 1152]
    vmovdqu [rdx + rax + 128], xmm1
    vpxor   xmm8, xmm8, [rsp + rax + 1280]
    vmovdqu [rdx + rax + 256], xmm8
    vpxor   xmm3, xmm3, [rsp + rax + 1408]
    vmovdqu [rdx + rax + 384], xmm3
    vpxor   xmm4, xmm4, [rsp + rax + 1536]
    vmovdqu [rdx + rax + 512], xmm4
    vpxor   xmm5, xmm5, [rsp + rax + 1664]
    vmovdqu [rdx + rax + 640], xmm5
    vpxor   xmm9, xmm9, [rsp + rax + 1792]
    vmovdqu [rdx + rax + 768], xmm9
    vpxor   xmm7, xmm7, [rsp + rax + 1920]
    vmovdqu [rdx + rax + 896], xmm7
    add     eax, 16
    cmp     eax, 128
    jne     .Lxcols

.ifdef WIN64
    movdqu  xmm6,  [r11 +  0]
    movdqu  xmm7,  [r11 + 16]
    movdqu  xmm8,  [r11 + 32]
    movdqu  xmm9,  [r11 + 48]
    movdqu  xmm10, [r11 + 64]
    movdqu  xmm11, [r11 + 80]
    lea     rsp, [r11 + 96]
    pop     rsi
    pop     rdi
.else
    mov     rsp, rbp
.endif
    pop     rbp
    ret

/* SSSE3 (bit 9), OSXSAVE (27) e AVX (28); XMM/YMM salvos pelo SO */
    .globl  hdargon2_cpu_avx
    .p2align 4
hdargon2_cpu_avx:
    push    rbx
    mov     eax, 1
    xor     ecx, ecx
    cpuid
    and     ecx, 0x18000200
    xor     eax, eax
    cmp     ecx, 0x18000200
    jne     .Lxno
    xor     ecx, ecx
    xgetbv
    and     eax, 6
    cmp     eax, 6
    sete    al
    movzx   eax, al
.Lxno:
    pop     rbx
    ret

    .section .note.GNU-stack,"",@progbits
