<#
  Compila a comparacao com a libargon2.so para Linux64 sem abrir a IDE.

  Uso:
    .\build.ps1                  # Release
    .\build.ps1 -Config Debug

  Usa o Delphi mais recente instalado e o SDK Linux64 padrao configurado nele
  (Tools > Options > Deployment > SDK Manager).
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')]
    [string]$Config = 'Release'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

$rsvars = Get-ChildItem 'C:\Program Files (x86)\Embarcadero\Studio\*\bin\rsvars.bat',
    'C:\Program Files\Embarcadero\Studio\*\bin\rsvars.bat' -ErrorAction SilentlyContinue |
    Where-Object { Test-Path (Join-Path $_.DirectoryName 'dcclinux64.exe') } |
    Sort-Object { [version]$_.Directory.Parent.Name } -Descending |
    Select-Object -First 1
if (-not $rsvars) { throw 'Nao encontrei um Delphi com o compilador Linux64.' }

$proj = Join-Path $here 'Argon2LinuxTestDll.dproj'
Write-Host "== Compilando Linux64 $Config ==" -ForegroundColor Cyan
cmd /c "call `"$($rsvars.FullName)`" >nul && msbuild `"$proj`" /t:Build /p:Config=$Config /p:Platform=Linux64 /v:minimal /nologo"
if ($LASTEXITCODE -ne 0) { throw "Falha ao compilar (exit $LASTEXITCODE)." }
Write-Host "   OK -> $(Join-Path $here "Linux64\$Config\Argon2LinuxTestDll")" -ForegroundColor Green
