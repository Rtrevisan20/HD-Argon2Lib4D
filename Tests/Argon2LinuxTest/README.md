# Teste para servidor Linux (Delphi Linux64)

Um executável só, sem dependências: confere se a lib está correta no servidor e
mede o tempo de login nele.

## Compilar

- **Na IDE:** abra `Argon2LinuxTest.dproj`, escolha **Linux 64-bit** e
  **Release**, e compile. É preciso ter um SDK Linux64 configurado.
- **Sem a IDE:** `.\build.ps1`

O executável sai em `Linux64\Release\Argon2LinuxTest`.

## Rodar no servidor

Copie só esse arquivo:

```bash
scp Linux64/Release/Argon2LinuxTest usuario@servidor:/tmp/
ssh usuario@servidor
chmod +x /tmp/Argon2LinuxTest
/tmp/Argon2LinuxTest
```

| Opção | Padrão | O que muda |
| --- | --- | --- |
| `--logins=N` | 50 | logins medidos |
| `--simult=N` | 4 | logins ao mesmo tempo |
| `--m=KiB` | 126976 | memória por hash (124 MiB) |
| `--t=N` | 4 | iterações |
| `--p=N` | 4 | paralelismo |

Cada login simultâneo usa `m` de RAM: o padrão ocupa cerca de 500 MiB na seção 7.

## Ler o resultado

- **Exit code:** 0 = tudo passou, 1 = houve falha, 2 = argumento inválido.
- **Caminho:** `AVX2` é o mais rápido; `AVX` é o esperado em CPUs sem AVX2
  (Intel de 2011 a 2012, por exemplo). `SSE2` ou `escalar` são os mais lentos.
- **Tempo por caminho (seção 8):** mostra o ganho de cada um nesta CPU.
- **Huge pages:** com `never`, o hash também fica um pouco mais lento.
- **Média ± desvio e CPU/login (seção 6):** compare com o login medido no seu
  app. O que passar disso é custo do app, não do Argon2.
