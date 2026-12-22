# Comparação com a libargon2.so (C) no Linux

Roda a `libargon2.so` oficial e a HD-Argon2Lib4D no mesmo executável,
**alternando os logins**, para que temperatura e carga do servidor pesem igual
nas duas. Mostra uma tabela C x Pascal no final.

Também confere a fachada `THDArgon2` contra o C: `VerifyPassword` com a memória
do processo limitada (deve dar o mesmo erro do C, nunca "senha errada") e
`HashRaw` com o salt devolvido.

## Compilar

Abra `Argon2LinuxTestDll.dproj`, escolha **Linux 64-bit** e **Release**, e
compile. Sem a IDE: `.\build.ps1`.

## Rodar no servidor

A `libargon2.so` precisa estar **na mesma pasta** do executável (ou use
`--lib=/caminho/libargon2.so`):

```bash
chmod +x Argon2LinuxTestDll
./Argon2LinuxTestDll
```

Opções: `--logins`, `--simult`, `--m`, `--t`, `--p` (iguais às do
`Argon2LinuxTest`) e `--lib`. Exit code: 0 = passou, 1 = falha, 2 = argumento
inválido ou `.so` não carregada.

A velocidade do C depende de como a `.so` foi compilada: com `-march=native` na
própria máquina ela é bem mais rápida do que um build genérico.
