param(
    [string]$Version = "0.3.0",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path $PSScriptRoot).Path
$releaseRoot = Join-Path $root "dist\release"
$appOutput = Join-Path $releaseRoot "AttachmentGuard"
$innoCompiler = @(
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $innoCompiler) {
    throw "Inno Setup 6 compiler (ISCC.exe) was not found."
}

if (-not $SkipTests) {
    & python -m pytest -q
    if ($LASTEXITCODE -ne 0) {
        throw "Tests failed; release build was stopped."
    }
}

& python -m PyInstaller `
    --noconfirm --clean --onedir --windowed `
    --name AttachmentGuard `
    --distpath $releaseRoot `
    --workpath (Join-Path $root "build\gui") `
    --specpath (Join-Path $root "build\specs") `
    --add-data "$(Join-Path $root 'policy');policy" `
    --add-data "$(Join-Path $root 'rules');rules" `
    --add-data "$(Join-Path $root 'config.ini.example');." `
    --collect-all yara `
    (Join-Path $root "main.py")
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed while building the GUI."
}

& python -m PyInstaller `
    --noconfirm --clean --onefile --console `
    --name AttachmentGuardCLI `
    --distpath $appOutput `
    --workpath (Join-Path $root "build\cli") `
    --specpath (Join-Path $root "build\specs") `
    --add-data "$(Join-Path $root 'policy');policy" `
    --add-data "$(Join-Path $root 'rules');rules" `
    --add-data "$(Join-Path $root 'config.ini.example');." `
    --hidden-import=yara `
    (Join-Path $root "cli.py")
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed while building the CLI."
}

Copy-Item -LiteralPath (Join-Path $root "README.md") -Destination $appOutput -Force
Copy-Item -LiteralPath (Join-Path $root "LICENSE") -Destination $appOutput -Force
Copy-Item -LiteralPath (Join-Path $root "config.ini.example") -Destination $appOutput -Force

$guiExe = Join-Path $appOutput "AttachmentGuard.exe"
$cliExe = Join-Path $appOutput "AttachmentGuardCLI.exe"
foreach ($requiredFile in @($guiExe, $cliExe, (Join-Path $appOutput "_internal\policy\default_policy.yaml"))) {
    if (-not (Test-Path $requiredFile)) {
        throw "Required packaged file is missing: $requiredFile"
    }
}

& $cliExe --help | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Packaged CLI smoke test failed."
}

& $innoCompiler "/DMyAppVersion=$Version" (Join-Path $root "installer\AttachmentGuard.iss")
if ($LASTEXITCODE -ne 0) {
    throw "Inno Setup failed to compile the installer."
}

$installer = Join-Path $root "dist\installer\AttachmentGuard-Setup-$Version-x64.exe"
if (-not (Test-Path $installer)) {
    throw "Installer output was not created: $installer"
}

Write-Host "Installer created: $installer"
