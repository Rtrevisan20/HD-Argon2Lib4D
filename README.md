# HD-Argon2Lib4D

Porte **nativo** do [Argon2](https://github.com/P-H-C/phc-winner-argon2) para
**Pascal/Delphi** — implementação 100% em código Pascal, **sem DLL**. Compila em
**Delphi** (Win32/Win64) **e** em **FreePascal/Lazarus** (Windows **e** Linux).

Substituto drop-in do binding `libargon2.dll`: a mesma API pública (`argon2_hash`,
`argon2_verify`, `argon2_*_hash_encoded`, etc.) e ainda uma **fachada de uso
simples** (`THDArgon2`) para gerar e verificar senhas em poucas linhas.

**Mais rápido que a `libargon2.so` em C** nos testes em Linux64: 24% menos tempo
por login em um servidor com Core i3-2370M (124 MiB, t=4, p=4), com hashes
idênticos. Veja [Comparação com a lib em C](#comparação-com-a-lib-em-c).

## Por que Argon2

[Argon2](https://en.wikipedia.org/wiki/Argon2) é o vencedor da
[Password Hashing Competition](https://password-hashing.net/) de 2015 e a
recomendação da RFC 9106. Protege contra força bruta, GPU e ASIC por exigir
memória, tempo e paralelismo configuráveis. A variante padrão é o **Argon2id**.

- **Configurável:** memória, iterações (tempo) e paralelismo (threads).
- **Resistente:** difícil de acelerar com hardware especializado.
- **Variantes:**
  - `argon2d` — resiste a GPUs (ideal para criptomoedas).
  - `argon2i` — resiste a ataques de canal lateral.
  - `argon2id` — híbrido; recomendação padrão (RFC 9106).

O Argon2 é amplamente considerado superior a bcrypt e scrypt pela
configurabilidade e resistência a hardware avançado.

### Formato da string PHC

Por convenção o Argon2 produz uma string autoexplicativa:

```
$argon2id$v=19$m=65536,t=3,p=4$<salt-b64>$<hash-b64>
```

| Parte    | Significado            | Observações                                            |
| -------- | ---------------------- | ------------------------------------------------------ |
| argon2id | Algoritmo              | `argon2id`, `argon2i` ou `argon2d`                     |
| v=19     | Versão (decimal)       | `0x13` = 19 (v19); também suporta `v=16` (`0x10`)      |
| m=65536  | Memória em KiB         | `8*p` .. `0x7fffffff`; potência de 2 é recomendada     |
| t=3      | Iterações (tempo)      | 1 .. `0xffffffff`                                      |
| p=4      | Paralelismo (lanes)    | 1 .. `0x00ffffff`                                      |
| salt     | Salt em Base64 (sem `=`) | mínimo 8 bytes                                       |
| hash     | Hash em Base64 (sem `=`) | tamanho configurável (default 32)                    |

## Diferenças em relação ao binding DLL (`HDArgon2`)

- **Sem DLL:** nada para distribuir junto ao executável — tudo compila no binário.
- **Fachada com defaults sensatos** (`t=3`, `m=19 MiB`, `p=4`, salt 16, hash 32).
- **Salt criptograficamente seguro** via `BCryptGenRandom` (Windows) ou
  `/dev/urandom` (POSIX).
- **`VerifyPassword` auto-detecta** o tipo (`argon2i`/`argon2d`/`argon2id`)
  pelo prefixo da string.
- **`NeedsRehash`** para saber se um hash armazenado usa parâmetros antigos.

## Instalação

#### Via [boss](https://github.com/HashLoad/boss)

```sh
boss install github.com/Rtrevisan20/HD-Argon2Lib4D
```

#### Manual

Adicione a pasta `src` em _Project > Options > Delphi Compiler > Search path_:

```
../HD-Argon2Lib4D/src
```

#### Lazarus / FreePascal

Há um pacote Lazarus pronto: **`HDArgon2Lib4D.Package.lpk`** (registra as 8
units da Lib).

- **Na IDE do Lazarus:** _Package > Open Package File_ e abra o `.lpk`; depois
  _Use > Add to Project_ (ou `Project Inspector > Add > New Requirement`).
- **Sem IDE:** adicione a pasta `src` em _Project Options > Compiler Options >
  Paths > Other unit files_, ou compile o pacote na linha de comando:

  ```sh
  lazbuild HDArgon2Lib4D.Package.lpk
  ```

O `uses` é idêntico ao do Delphi. Há dois projetos Lazarus prontos, ambos
reaproveitando o **mesmo fonte** dos equivalentes Delphi:

- `Tests/Argon2StressTest/Argon2StressTest.lpi` — teste de estresse (veja
  `Tests/Argon2StressTest/README.md`);
- `Samples/Argon2Lib4DSample/Argon2Lib4DSample.lpi` — sample console
  (auto-teste, encode/verify e benchmark).

Para compilar pela linha de comando (sem IDE):

```sh
lazbuild Tests/Argon2StressTest/Argon2StressTest.lpi
lazbuild Samples/Argon2Lib4DSample/Argon2Lib4DSample.lpi
```

#### Uses

```delphi
uses
  HDArgon2Lib4D;          // uso simples (recomendado)
  // ou
  HDArgon2Lib4D.Api;      // API crua compatível com o binding DLL
```

## Uso simples (fachada `THDArgon2`)

```delphi
uses
  HDArgon2Lib4D;

// Gera a string PHC (salt aleatorio seguro automatico)
var Hash := THDArgon2.HashPassword('SuaSenhaSuperSegura');
// -> $argon2id$v=19$m=19456,t=3,p=4$....$....

// Verifica (aceita argon2i / argon2d / argon2id)
if THDArgon2.VerifyPassword(HashArmazenadoNoBanco, 'SuaSenhaSuperSegura') then
  ShowMessage('Senha correta')
else
  ShowMessage('Senha incorreta');

// Se os parametros mudaram, vale re-hashear no proximo login:
if THDArgon2.NeedsRehash(HashArmazenadoNoBanco) then
  HashArmazenadoNoBanco := THDArgon2.HashPassword('SuaSenhaSuperSegura');
```

### Propriedades da fachada

| Propriedade   | Default | Significado                          |
| ------------- | ------- | ------------------------------------ |
| `Iterations`  | `3`     | Iterações (tempo)                    |
| `Memory`      | `19456` | Memória em KiB (19 MiB)              |
| `Parallelism` | `4`     | Threads / lanes                      |
| `SaltLength`  | `16`    | Bytes de salt                        |
| `HashLength`  | `32`    | Bytes do hash                        |
| `Mode`        | `Argon2_id` | Variante (`Argon2_i`, `Argon2_d`) |

### Funções da fachada

```delphi
THDArgon2.HashPassword(const aPass: string): string;   // PHC + salt seguro
THDArgon2.HashRaw(const aPass: string; out aSalt: TBytes): TBytes;  // tag binaria + salt gerado
THDArgon2.HashRawWithSalt(const aPass: string; const aSalt: TBytes): TBytes;  // recalcula para conferir
THDArgon2.VerifyPassword(const aHash, aPass: string): Boolean;
THDArgon2.NeedsRehash(const aHash: string): Boolean;
THDArgon2.ErrorMessage(const aCode: Integer): string;
```

Erros levantam `EHDArgon2` (com a propriedade `Code` e a mensagem do Argon2).

`VerifyPassword` devolve `False` quando a senha não confere ou o texto não é um
hash Argon2 válido. Se não foi possível conferir (falta de memória, por
exemplo), levanta `EHDArgon2`: trate como erro do servidor, não como senha
errada.

`HashRaw(aPass)`, sem o salt, está `deprecated`: o salt se perdia e o hash não
podia mais ser conferido.

## Uso avançado (API crua)

Mesma assinatura da referência C / do binding DLL:

```delphi
uses
  HDArgon2Lib4D.Types,
  HDArgon2Lib4D.Api;

var
  Salt: array[0..15] of Byte;
  Hash: array[0..31] of Byte;
  Enc : array[0..255] of AnsiChar;
  rc  : Integer;
begin
  // ...preencher Salt...
  rc := argon2id_hash_encoded(3, 65536, 4, PAnsiChar(AnsiString(Pwd)),
          Length(Pwd), @Salt[0], 16, 32, @Enc[0], SizeOf(Enc));
  if rc <> ARGON2_OK then
    raise Exception.Create(argon2_error_message(rc));
end;
```

Funções disponíveis: `argon2_hash`, `argon2_ctx`,
`argon2{i,d,id}_hash_raw`, `argon2{i,d,id}_hash_encoded`,
`argon2_verify` / `argon2{i,d,id}_verify` (+ `_ctx`),
`argon2_encodedlen`, `argon2_error_message`, `argon2_type2string`.

## Estrutura do projeto

```
src/
  HDArgon2Lib4D.Types.pas      tipos, constantes, helpers little-endian
  HDArgon2Lib4D.Blake2b.pas    BLAKE2b + blake2b_long
  HDArgon2Lib4D.Blamka.pas     fBlaMka, round G, fill_block (dispatch SIMD)
  HDArgon2Lib4D.Simd.pas       SIMD com escolha automatica em execucao:
                               AVX2 > AVX > SSE2 > escalar
  HDArgon2SimdLinux.S / .o     fonte GAS + objeto ELF pre-montado (Linux64)
  HDArgon2SimdAvx2.S           fonte GAS dos nucleos AVX2 e AVX (Win64 e Linux64)
  HDArgon2Avx2Linux.o / HDArgon2Avx2Win64.obj   objetos AVX2/AVX pre-montados
  HDArgon2Lib4D.Core.pas       nucleo (H0, fill_segment, threading)
  HDArgon2Lib4D.Encoding.pas   Base64 PHC + encode/decode
  HDArgon2Lib4D.Api.pas        API publica (drop-in da DLL)
  HDArgon2Lib4D.pas            fachada THDArgon2 (uso simples)
Samples/
  Argon2Lib4DSample/           demonstracao (auto-teste, encode/verify, bench)
    Argon2Lib4DSample.dpr      fonte console (Delphi + FPC)
    Argon2Lib4DSample.lpi      projeto Lazarus
Tests/
  Argon2StressTest/            teste de estresse (correcao, concorrencia, bench)
    Argon2StressTest.dpr       projeto console (Delphi + FPC)
    Argon2StressTest.lpi       projeto Lazarus
    Win32|Win64/               executaveis prontos (rodar sem compilar)
  Argon2LinuxTest/             teste para servidor Linux (Delphi Linux64)
  Argon2LinuxTestDll/          comparacao com a libargon2.so em C (Linux64)
Argon2Lib4D.dpk / .dproj       pacote Delphi (Win32 + Win64, 8 units)
HDArgon2Lib4D.Package.lpk      pacote Lazarus/FPC (registra as 8 units; SIMD
                               ativo no FPC-Linux e no FPC-Win64)
```

## Validacao

Implementacao validada **byte-a-byte** contra os vetores oficiais (KATs) do
`phc-winner-argon2`, para `argon2i`, `argon2d` e `argon2id` nas **versões v16
(`0x10`) e v19 (`0x13`)**, incluindo:

- tags finais (hu) e o _pre-hashing digest_ (H0);
- **dump completo da memória final** (32 blocos × 128 palavras por KAT);
- verificação `encode`/`verify`;
- execução mono-thread e multi-thread (paralelismo por lane com `TThread`).
- **caminho SIMD** (`HDArgon2Lib4D.Simd`): `fill_block` conferido
  **byte-a-byte contra o `fill_block` da referência C** (espelho op-por-op do
  `src/opt.c`/`blamka-round-opt.h`, SSE2 puro), em **quatro alvos** com e sem
  XOR: Delphi Win64 (BASM), Delphi Win32 (round register-only), **FPC-Linux x64
  e Delphi-Linux64** (objeto ELF `HDArgon2SimdLinux.o` — GAS/ABI SysV,
  transcrição op-por-op do BASM validado; `SimdAvailable` via `/proc/cpuinfo`).
  O teste de estresse completo (120/120 vetores-ouro byte-a-byte, 7 PASS) roda
  com o SIMD ativo; no Linux, o `LinuxTest` revalida os 120 vetores-ouro
  (mono + multi-thread) com o SIMD ativo — 0 falhas nos dois compiladores.

### Portabilidade (Delphi + FreePascal/Lazarus)

A **mesma** implementação compila em **FreePascal 3.2.2 / Lazarus** (validado em
x86_64-win64), sem avisos: a fachada `THDArgon2` e o KAT do `argon2id` v19 são
conferidos byte-a-byte. Os `src/*.pas` trazem guardas `{$IFDEF FPC}` (diretiva
`{$MODE DELPHI}`, `uses` condicionais e códigos de aviso do FPC) que são
**ignoradas pelo Delphi** — o build Delphi permanece idêntico.

#### Linux / POSIX (FPC/Lazarus)

A biblioteca também foi **validada em Linux** (FPC 3.2.2, `linux/x86_64`): as 8
units compilam **sem avisos** e os **120 vetores-ouro** da referência C
(`argon2i/d/id`, v16/v19, `m` até 64 MiB, `t=1/3`, `p=1/2/4`) batem
**byte-a-byte**, tanto mono quanto multi-thread — **com o SIMD ativo** via
objeto ELF (`HDArgon2SimdLinux.o` no `src/`; nada a instalar). O mesmo vale para
o **Delphi-Linux64** (`dcclinux64`/LLVM): 120/120 vetores, cross-check byte-a-byte
idêntico ao Delphi Win64 e fachada OK. Fora do Windows, o salt seguro
passa a usar **`/dev/urandom`** (o ramo `BCryptGenRandom` só é compilado no
Windows).

> **Multithread no Linux:** em programas que usam a lib com `p > 1`, adicione a
> unit **`cthreads`** como a **primeira** do `uses` do *programa* (projetos novos
> do Lazarus já a incluem; no `fpc` puro, use `{$IFDEF UNIX}cthreads,{$ENDIF}` ou
> `-dUseCThreads`). É uma exigência do *programa*, não da biblioteca.

> O **Sample** (`Samples/Argon2Lib4DSample`) e o **teste de estresse**
> (`Tests/Argon2StressTest`) são **Windows-only** — usam `QueryPerformanceCounter`
> (`Windows`/`Winapi.Windows`) e scripts PowerShell. Somente a **biblioteca** é
> multiplataforma.

### Resultados dos testes

Tudo conferido contra a referencia C oficial (nunca so "auto-consistencia"):

| Verificação | Escopo | Resultado |
| ----------- | ------ | --------- |
| KATs oficiais | argon2i/d/id, v16 + v19 — tags, H0 e dump de memória | **12/12 PASS** |
| Vetores-ouro da ref. C | 120 configurações (m=8..65536 KiB, t=1/3, p=1/2/4) | **120/120 PASS** |
| Determinismo | configurações com memória grande executadas 2× | **4/4 PASS** |
| Concorrência | hashes em várias threads externas vs recomputo sequencial | **32/32 PASS** |
| Soak aleatório | 100 combinações (raw/encoded/verify) | **100/100 PASS** |
| Caminhos de erro + fachada | 15 casos | **15/15 PASS** |
| Falha ao criar threads | só 0 a 2 das 3 threads extras disponíveis: não trava, mesmo hash | **PASS** |
| Benchmark até 4 GiB | varredura completa, p=1/2/4/8 | **156 execuções, 0 falhas** |

O teste de estresse termina sempre com **`7 PASS, 0 FAIL, 0 SKIP`**, tanto em
**Win32** quanto em **Win64**.

#### Comparação com a lib em C

`Tests/Argon2LinuxTestDll` roda a `libargon2.so` oficial e esta lib no mesmo
processo, **alternando os logins**. As duas geram os mesmos hashes e uma aceita
os da outra. Argon2id v19, **m=124 MiB, t=4, p=4**, 50 logins de cada:

| Servidor Linux, Core i3-2370M (2 núcleos/4 threads, AVX) | C | Pascal | Diferença |
| --- | --- | --- | --- |
| Login, média | 331,4 ms | **253,1 ms** | -24% |
| Login, mediana | 328,6 ms | **244,2 ms** | -26% |
| Login, p95 | 396,6 ms | **309,8 ms** | -22% |
| 4 simultâneos, vazão | 2,8 logins/s | **3,6 logins/s** | +29% |
| 4 simultâneos, mediana | 1431,5 ms | **1095,6 ms** | -23% |
| Preso em 1 núcleo | 677,4 ms | **545,0 ms** | -20% |

No mesmo servidor com **m=64 MiB, t=3, p=4** (`--m=65536 --t=3`), 50 logins de
cada:

| Servidor Linux, Core i3-2370M, **64 MiB, t=3** | C | Pascal | Diferença |
| --- | --- | --- | --- |
| Login, média | 133,0 ms | **101,8 ms** | -23% |
| Login, mediana | 126,2 ms | **96,2 ms** | -24% |
| Login, p95 | 160,6 ms | **116,0 ms** | -28% |
| 4 simultâneos, vazão | 7,6 logins/s | **10,2 logins/s** | +35% |
| 4 simultâneos, mediana | 510,8 ms | **385,4 ms** | -25% |
| Preso em 1 núcleo | 292,0 ms | **212,6 ms** | -27% |

Em outra máquina, de novo com m=124 MiB, t=4, p=4:

| WSL, Ryzen 7 5800X (4 vCPU, AVX2) | C (`-march=native`) | Pascal | Diferença |
| --- | --- | --- | --- |
| Login, média | 91,2 ms | **64,5 ms** | -29% |
| 4 simultâneos, vazão | 13,4 logins/s | **14,1 logins/s** | +5% |
| Preso em 1 núcleo | 206,0 ms | **153,2 ms** | -26% |

O resultado do C depende de como a `.so` foi compilada; meça com a sua.

Evolução da lib no mesmo servidor (i3-2370M, 124 MiB, t=4, p=4, média de 50
logins):

| Versão | Login | 4 simultâneos |
| --- | --- | --- |
| Núcleo SSE2 | 385,6 ms | 2,6 logins/s |
| + núcleo AVX | 271,6-281,7 ms | 3,6-3,7 logins/s |
| + thread chamadora calculando | **253,1 ms** | **3,6 logins/s** |

Com m=64 MiB, t=3, p=4, antes da última otimização, o mesmo servidor fez
**123,1 ms** por login e 9,5 logins/s com 4 simultâneos.

#### Desempenho

O caminho quente foi otimizado **sem alterar nem um byte da saída** (todos os
vetores-ouro, KATs e cross-checks Linux⇄Delphi reconferidos depois das
mudanças):

- `fill_block`: os 16 rounds G ficam **desdobrados a mão** (expansão
  straight-line com variáveis locais e rotações de constante imediata) e os
  helpers de round ganham `inline` **só em Windows x86-64**
  (`{$IFDEF CPUX64}{$IFDEF MSWINDOWS}`) — no Win32 o inline do corpo grande
  derrama registradores, e no **Delphi-Linux64 o backend LLVM regride ~30%**
  com o inline (medido: 668→509 ms em 124 MiB p=4; o LLVM sempre otimiza e
  ignora `$O`).
  Descoberta medida: `inline` de procedures com **var params sobre array** no
  Delphi x64 gera roundtrip de memória (chegou a ficar 2× mais lento); a
  expansão manual + inline dos helpers é a forma rápida nos 3 compiladores.
- `fill_block` no caminho `with_xor = 0` (v16 inteiro + v19 passe 0): os
  rounds rodando **direto no bloco de saída** e `blockR` preservado p/ o XOR
  final — elimina a cópia via `block_tmp` (1 KiB de tráfego a menos por
  bloco); o `with_xor = 1` mantém as duas cópias (necessárias à semântica).
- `fill_memory_blocks_mt`: em vez de criar/destruir uma `TThread` por
  lane/slice, usa um **pool de workers** reutilizado entre slices (eventos
  `TEvent` por worker; barreira igual entre slices). Elimina ~48 criações de
  thread por hash com p=4. A **thread chamadora também calcula** uma das lanes
  (p=4 = 3 workers + ela), em vez de só esperar: ~15% menos tempo por hash com
  124 MiB, t=4, p=4 no WSL e 7% no servidor com i3-2370M. Com a CPU já cheia de logins
  simultâneos, o ganho é quase nulo.
- `fill_segment`: campos da instância em locais, `pos_in_lane` no lugar do
  `mod` por iteração, `with_xor` constante fora do laço.

Tempos na varredura completa do teste de estresse (Delphi 12.3, Win64,
Argon2id v19, t=3, mesma metodologia antes/depois):

| m | p | antes | depois | ganho |
| --- | --- | --- | --- | --- |
| 1 MiB | 1 | 5 ms | 3 ms | **x1,7** |
| 1 MiB | 4 | 4 ms | 2 ms | **x2,0** |
| 4 MiB | 1 | 20 ms | 11 ms | **x1,8** |
| 16 MiB | 1 | 83 ms | 43 ms | **x1,9** |
| 16 MiB | 4 | 28 ms | 18 ms | **x1,6** |
| 64 MiB | 1 | 333 ms | 182 ms | **x1,8** |
| 64 MiB | 4 | 105 ms | 75 ms | **x1,4** |

Com FPC 3.2.2 (Windows x64), melhor de 3: `-O2` 64 MiB p=1 = **172 ms**, p=4 =
**62 ms** (o FPC só honra o `inline` dos helpers no `-O3`: **157 ms** / **47 ms**).

##### SIMD (SSE2: Delphi Windows + Linux64)

Sobre todos os ganhos escalares acima, o `fill_block` passa a usar **SSE2 puro**
(asm embutido Delphi/BASM, espelho op-por-op do `opt.c` da referência — validado
byte-a-byte contra o oráculo C, sem mudar a saída; atividade automática e
transparente: `SimdAvailable` + dispatch no `Blamka`). Melhor de N, Delphi 12.3
Win64, Argon2id v19 t=3, sobre o melhor escalar (`after` da tabela acima, com
inline E1/E2):

| m | p | escalar | SIMD | ganho |
| --- | --- | --- | --- | --- |
| 16 MiB | 1 | 43 ms | **15 ms** | **x2,9** |
| 64 MiB | 1 | 156 ms | **93-109 ms** | **~x1,6** |
| 64 MiB | 4 | 47 ms | 47 ms | ≈x1,0 (banda de memória vira o limite) |
| 1 MiB | 4 | 2 ms | **<1 ms** | **x2+** |

No **Win32** o efeito é ainda maior relativo: o SIMD elimina a aritmética
manual de 64 bits do escalar 32-bit (16 MiB p=1 ≈ **31 ms**). No **Linux64**
(Delphi-Linux64/LLVM e FPC-Linux) o SIMD entra via **objeto ELF estático**
(`HDArgon2SimdLinux.o`, GAS/ABI SysV — mesma transcrição validada, sem DLL e
sem toolchain no build do usuário): no workload real do servidor
(m=126976 KiB, t=4, p=4, WSL com 4 vCPU), o melhor escalar desse alvo era
**~502-521 ms** e com SIMD fica em **220 ms (~x2,3)**; 16 MiB p=1 = 32 ms.

##### AVX2/AVX, limpeza de memória e huge pages

Em CPUs com AVX2 (detectadas em execução; sem AVX2 a lib usa sozinha o núcleo
AVX de 128 bits, o SSE2 ou o escalar), o `fill_block` usa um núcleo AVX2 em **Win64 e Linux64**, no
Delphi e no FPC. Fonte único: `HDArgon2SimdAvx2.S`, já montado em
`HDArgon2Avx2Win64.obj` e `HDArgon2Avx2Linux.o`. Além disso, a limpeza da
memória ao final deixou de ser byte a byte, e no Linux a lib pede páginas de
2 MiB ao kernel (`madvise`).

Medido antes de a thread chamadora passar a calcular. Mediana, Argon2id v19, Ryzen 7 5800X, Delphi 12.3 (Linux = WSL com 4 vCPU),
contra a versão só com SSE2 (o núcleo AVX de 128 bits, para CPUs como Sandy e
Ivy Bridge, fez 62 ms contra 81 ms do SSE2 em 64 MiB, t=3, p=1 no Linux64):

| m | t | p | Win64 | Linux64 |
| --- | --- | --- | --- | --- |
| 124 MiB | 4 | 4 | 101 → **68 ms** | 219 → **80 ms** |
| 64 MiB | 3 | 1 | 98 → **56 ms** | 166 → **50 ms** |
| 19 MiB | 3 | 4 | 11,8 → **4,6 ms** | 30 → **6 ms** |

> **Importante: otimização sempre ativa na lib.** Essas otimizações só produzem
> ganho com o compilador otimizando (`$O+`) — em build sem otimização o caminho
> novo fica até mais lento que o antigo. Por isso, a partir desta revisão as
> units do `src/` carregam **`{$IFDEF MSWINDOWS}{$O+}{$ENDIF}` próprio** (no
> `{$Q-}{$R-}`): no Windows a lib fica sempre otimizada, **mesmo que seu
> aplicativo compile em configuração Debug** (`$O-` de projeto se propaga às
> units compiladas dentro dele). Se você mediu o Argon2 mais lento que o
> esperado, verifique antes se o build do app estava em Debug/Release e se as
> units da lib usam essa revisão. **Exceção: no Delphi-Linux64 o backend LLVM
> ignora `$O` (sempre otimiza) — Debug/Release não muda a lib nesse target.**

Números de produção reais (WSL, App Delphi para Linux64, 50 logins sequenciais,
m=126976 KiB, t=4, p=4, Argon2id, média de 3): com o fonte antigo o
inline dos helpers custava ~30% no backend LLVM (687 ms vs 530 ms da 1.ª
versão); com a revisão atual (inline restrito ao Windows x86-64) voltou ao
nível esperado em Debug (**526 ms**) e a configuração Release do app ficou em
**406 ms/login** — x1,3 sobre a antiga melhor marca e x1,6 sobre o binding
anterior, com CPU/login de 1,07 s a ~1,9 núcleos efetivos.

### Teste de estresse

O projeto `Tests/Argon2StressTest` vai além dos KATs: confere **120 vetores-ouro**
gerados pela referência C (byte-a-byte), varre `m` de 1 MiB até gigabytes com
`threads ∈ {1,2,4,8}`, verifica **determinismo**, faz **hashes concorrentes** em
várias threads externas (reentrância), roda um **soak aleatório** e valida os
caminhos de erro + a fachada. O perfil default varre até **1 GiB** (e `--big` até
**4 GiB**, já validado). Veja `Tests/Argon2StressTest/README.md`.

#### Teste para servidor Linux

`Tests/Argon2LinuxTest` é um projeto Delphi Linux64 que confere a lib e mede o
tempo de login no próprio servidor. Veja `Tests/Argon2LinuxTest/README.md`.
Para comparar com a `libargon2.so` em C, use `Tests/Argon2LinuxTestDll`.

#### Binários prontos (sem compilar)

Os executáveis já compilados estão versionados no repositório:

```
Tests/Argon2StressTest/Win32/Argon2StressTest.exe    (32-bit)
Tests/Argon2StressTest/Win64/Argon2StressTest.exe    (64-bit, recomendado)
```

Basta executar:

```powershell
cd Tests\Argon2StressTest\Win64
.\Argon2StressTest.exe --quick     # perfil rapido (~10 s)
.\Argon2StressTest.exe             # default, varre ate 1 GiB (~80 s)
.\Argon2StressTest.exe --big       # ate 4 GiB (~5,5 min)
```

Para recompilar do zero (sem depender da IDE):

```powershell
cd Tests\Argon2StressTest
.\run-tests.ps1                       # compila e roda os perfis quick + big
.\build.ps1 -Platform Win64 -Run      # compila e roda o perfil default (1 GiB)
.\build-lazarus.ps1 -Run -Quick       # compila com Lazarus/FPC e roda --quick
.\run-tests-lazarus.ps1               # idem, mas o teste completo (FPC/Lazarus)
```

> Revisão de fonte dos binários versionados: **`9e25aca8c5d5`**
> (22/12/2026, recalculável com `Tests\Argon2StressTest\source-rev.ps1`).

## Licença

Copyright 2026 Rtrevisan20. Distribuído sob a **Apache License 2.0**: veja
[`LICENSE`](LICENSE) e [`NOTICE`](NOTICE). Pode ser usado em projetos comerciais
e de código fechado; ao redistribuir, mantenha os dois arquivos.

É um porte do [`phc-winner-argon2`](https://github.com/P-H-C/phc-winner-argon2)
(Copyright 2015 Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson e
Samuel Neves), oferecido em **CC0 1.0 ou Apache 2.0**; a atribuição também é
mantida nos cabeçalhos das units.

## Suporte

rtinformatica.ti@gmail.com
