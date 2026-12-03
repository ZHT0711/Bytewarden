param(
    [string]$TargetPath = "apps/Bytewarden.Gpui/target/release/bytewarden-gpui-preview.exe",
    [string]$CertDir = "work/keys",
    [string]$Subject = "CN=ZHT0711 Bytewarden Self-Signed",
    [string]$PasswordPlain = "bytewarden-local-dev"
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$resolvedCertDir = Join-Path $repoRoot $CertDir
New-Item -ItemType Directory -Force -Path $resolvedCertDir | Out-Null

$pfxPath = Join-Path $resolvedCertDir 'bytewarden-codesign.pfx'
$cerPath = Join-Path $resolvedCertDir 'bytewarden-codesign.cer'
$secPw = ConvertTo-SecureString -String $PasswordPlain -Force -AsPlainText

if ($env:BYTEWARDEN_WINDOWS_PFX_BASE64) {
    [IO.File]::WriteAllBytes($pfxPath, [Convert]::FromBase64String($env:BYTEWARDEN_WINDOWS_PFX_BASE64))
}

if (-not (Test-Path -LiteralPath $pfxPath)) {
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -KeyAlgorithm RSA `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -NotAfter (Get-Date).AddYears(5)
    Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $secPw | Out-Null
    Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null
    Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -Force -ErrorAction SilentlyContinue
} elseif (-not (Test-Path -LiteralPath $cerPath)) {
    $loaded = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($pfxPath, $secPw)
    [IO.File]::WriteAllBytes($cerPath, $loaded.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
}

$roots = @(
    "${env:ProgramFiles(x86)}\Windows Kits\10\bin",
    "$env:ProgramFiles\Windows Kits\10\bin"
)
$signtool = @(
    foreach ($root in $roots) {
        if (Test-Path -LiteralPath $root) {
            Get-ChildItem -LiteralPath $root -Filter signtool.exe -File -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '[\\/]x64[\\/]signtool\.exe$' }
        }
    }
) | Sort-Object FullName -Descending | Select-Object -First 1

if ($null -eq $signtool) {
    throw 'Windows SDK x64 signtool.exe was not found.'
}

$fullTarget = if ([IO.Path]::IsPathRooted($TargetPath)) { $TargetPath } else { Join-Path $repoRoot $TargetPath }
if (-not (Test-Path -LiteralPath $fullTarget)) {
    throw "Target binary/package not found: $fullTarget"
}

& $signtool.FullName sign /fd SHA256 /f $pfxPath /p $PasswordPlain $fullTarget
if ($LASTEXITCODE -ne 0) {
    throw "signtool failed with exit code $LASTEXITCODE"
}

$trustScript = Join-Path (Split-Path -Parent $fullTarget) 'trust-self-signed-cert.ps1'
@"
# Run in an elevated PowerShell once if installing a self-signed MSIX package:
Import-Certificate -FilePath "`$PSScriptRoot\bytewarden-codesign.cer" -CertStoreLocation Cert:\LocalMachine\TrustedPeople
"@ | Set-Content -LiteralPath $trustScript -Encoding UTF8

[PSCustomObject]@{
    SignedFile = $fullTarget
    PublicCert = $cerPath
    TrustHelper = $trustScript
}
