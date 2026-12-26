# Build and offline checks. Never installs the service or changes the network.
param([Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = 'Stop'
$build = Join-Path (Split-Path $PSScriptRoot) 'src\service\Build.ps1'
& $build -OutDir $OutDir
& $build -OutDir $OutDir -Source "$PSScriptRoot\catalog.cpp" -Name 'CatalogTest.exe'
& "$OutDir\CatalogTest.exe"
if ($LASTEXITCODE) { throw 'Catalog checks failed' }
& "$OutDir\AITunGuard.exe" plan
if ($LASTEXITCODE) { throw 'Plan failed' }
& "$OutDir\AITunGuard.exe" plan "$env:WINDIR\System32\svchost.exe"
if ($LASTEXITCODE -ne 1) { throw 'System program must not be covered' }
& "$OutDir\AITunGuard.exe" plan "$env:LOCALAPPDATA\Google\Gemini\app-99.0\future helper.exe"
if ($LASTEXITCODE) { throw 'Future version must be covered' }
& "$OutDir\AITunGuard.exe" plan "$env:USERPROFILE\.vscode\extensions\anthropic.claude-code-9.0\resources\claude.exe" "$env:USERPROFILE\.vscode\extensions\openai.chatgpt-99\bin\codex.exe"
if ($LASTEXITCODE) { throw 'Programs inside editor extensions must be covered' }
& "$OutDir\AITunGuard.exe" plan "$env:USERPROFILE\.vscode\extensions\ms-python.python-1\tool.exe"
if ($LASTEXITCODE -ne 1) { throw 'Other editor extensions must not be covered' }
if ((Get-Item "$OutDir\AITunGuard.exe").Length -gt 1MB) { throw 'Service exceeds size budget' }
if (Get-Service AITunGuard -ErrorAction SilentlyContinue) { throw 'Offline checks must not install anything' }
exit 0
