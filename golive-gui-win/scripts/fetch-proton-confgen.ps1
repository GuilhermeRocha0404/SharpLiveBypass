param(
    [string]$FromLocalPath = "",
    [string]$UpstreamRepo = "bezumiya/GoLiveBypass"
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$guiWinRoot = Split-Path -Parent $scriptDir
$repoRoot = Split-Path -Parent $guiWinRoot
$toolsDir = Join-Path $guiWinRoot ".tools"
$targetExe = Join-Path $toolsDir "proton-confgen.exe"
$goProjectDir = Join-Path $repoRoot "tools\proton-confgen"

New-Item -ItemType Directory -Path $toolsDir -Force | Out-Null

if (-not [string]::IsNullOrWhiteSpace($FromLocalPath)) {
    if (-not (Test-Path -LiteralPath $FromLocalPath -PathType Leaf)) {
        throw "Arquivo não encontrado: $FromLocalPath"
    }
    Copy-Item -LiteralPath $FromLocalPath -Destination $targetExe -Force
    Write-Host "proton-confgen.exe copiado para $targetExe" -ForegroundColor Green
    exit 0
}

$goCmd = Get-Command "go" -ErrorAction SilentlyContinue
if ($null -ne $goCmd) {
    Write-Host "Compilando tools/proton-confgen localmente com Go..." -ForegroundColor Cyan
    Push-Location $goProjectDir
    try {
        $env:GOOS = "windows"
        $env:GOARCH = "amd64"
        $env:CGO_ENABLED = "0"
        & go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o $targetExe ./cmd/protonvpn-wg
        if ($LASTEXITCODE -ne 0) {
            throw "Falha ao compilar proton-confgen com Go (exit $LASTEXITCODE)."
        }
    }
    finally {
        Pop-Location
    }
    Write-Host "proton-confgen.exe compilado com sucesso em $targetExe" -ForegroundColor Green
    exit 0
}

Write-Host "Go não encontrado no PATH. Buscando última release verificada de $UpstreamRepo..." -ForegroundColor Yellow
$headers = @{ "User-Agent" = "SharpLiveBypass-DevFetch"; "Accept" = "application/vnd.github+json" }
$release = Invoke-RestMethod -Uri "https://api.github.com/repos/$UpstreamRepo/releases/latest" -Headers $headers

$manifestAsset = $release.assets | Where-Object { $_.name -eq "proton-confgen-manifest.json" } | Select-Object -First 1
if ($null -eq $manifestAsset) {
    throw "Release mais recente ($($release.tag_name)) não contém proton-confgen-manifest.json."
}

$manifestJson = Invoke-RestMethod -Uri $manifestAsset.browser_download_url -Headers $headers
$winEntry = $manifestJson.assets."win32-x64"
if ($null -eq $winEntry -or [string]::IsNullOrWhiteSpace($winEntry.asset) -or [string]::IsNullOrWhiteSpace($winEntry.sha256)) {
    throw "Manifesto não possui entrada win32-x64 válida."
}

$binAsset = $release.assets | Where-Object { $_.name -eq $winEntry.asset } | Select-Object -First 1
if ($null -eq $binAsset) {
    throw "Asset $($winEntry.asset) não encontrado na release $($release.tag_name)."
}

$tempFile = Join-Path $toolsDir ".proton-confgen.download.tmp"
try {
    Write-Host "Baixando $($winEntry.asset) ($($release.tag_name))..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $binAsset.browser_download_url -OutFile $tempFile -Headers @{ "User-Agent" = "SharpLiveBypass-DevFetch" }
    $actualHash = (Get-FileHash -LiteralPath $tempFile -Algorithm SHA256).Hash.ToLowerInvariant()
    $expectedHash = $winEntry.sha256.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 inválido! Esperado: $expectedHash | Obtido: $actualHash"
    }
    Move-Item -LiteralPath $tempFile -Destination $targetExe -Force
    Write-Host "SHA-256 verificado! proton-confgen.exe salvo em $targetExe" -ForegroundColor Green
}
finally {
    if (Test-Path -LiteralPath $tempFile) {
        Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
    }
}
