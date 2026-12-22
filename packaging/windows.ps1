param([Parameter(Mandatory)][ValidateSet('x64','arm64')][string]$Architecture)
$ErrorActionPreference = 'Stop'
function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed ($LASTEXITCODE)" }
}
function Require-Payload {
    param([string]$Directory)
    foreach ($name in $payloadNames) {
        $actual = @(Get-ChildItem -LiteralPath $Directory -Recurse -Filter $name -File)
        $expectedHash = (Get-FileHash -LiteralPath (Join-Path $payload.FullName $name)).Hash
        if ($actual.Count -ne 1 -or (Get-FileHash -LiteralPath $actual[0].FullName).Hash -ne $expectedHash) {
            throw "Package payload mismatch: $name"
        }
    }
    $cli = @(Get-ChildItem -LiteralPath $Directory -Recurse -Filter 'ectool.exe' -File)
    Invoke-Checked $cli[0].FullName @('--version')
}
$version = (& python -c "import tomllib; print(tomllib.load(open('Cargo.toml','rb'))['package']['version'])")
if ($LASTEXITCODE -ne 0 -or $version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid package version' }
$upgradeCode = @{
    x64 = '35F06DF5-2593-4DFE-B468-DF3A0A3FA80A'
    arm64 = '55D4B65D-68D8-4F91-B1DE-E403794E9D51'
}[$Architecture]
$work = Join-Path $env:RUNNER_TEMP ('ecc-package-' + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $work
$payload = New-Item -ItemType Directory -Path (Join-Path $work 'payload')
$payloadNames = @('ectool.exe','ecc-gui.exe','license.md')
foreach ($name in @('ectool.exe','ecc-gui.exe')) {
    Copy-Item -LiteralPath "target/release/$name" -Destination $payload.FullName
}
Copy-Item -LiteralPath 'license.md' -Destination $payload.FullName
$dest = (Resolve-Path './dist').Path
$base = "ecc-$version-windows-$Architecture"
$msi = Join-Path $dest "$base.msi"
$setup = Join-Path $dest "$base-setup.exe"
Invoke-Checked dotnet @('tool','install','--tool-path',(Join-Path $work 'wix'),'wix','--version','6.0.2')
$wix = Join-Path $work 'wix/wix.exe'
Invoke-Checked $wix @('build','-arch',$Architecture,'-d',"Version=$version",'-d',"Payload=$($payload.FullName)",'-d',"UpgradeCode=$upgradeCode",'-out',$msi,'packaging/windows.wxs')
$nsis = Get-Command makensis.exe -CommandType Application -ErrorAction SilentlyContinue
if (-not $nsis) {
    $nsisPath = Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe'
} else { $nsisPath = $nsis.Source }
if (-not (Test-Path -LiteralPath $nsisPath -PathType Leaf)) {
    if ($Architecture -ne 'x64') { throw 'NSIS is not present on the Windows ARM64 runner.' }
    $archive = Join-Path $work 'nsis-3.10.zip'
    $toolDir = Join-Path $work 'nsis'
    $expected = 'fcdce3229717a2a148e7cda0ab5bdb667f39d8fb33ede1da8dabc336bd5ad110'
    Invoke-WebRequest -Uri 'https://downloads.sourceforge.net/project/nsis/NSIS%203/3.10/nsis-3.10.zip' -OutFile $archive -TimeoutSec 120
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) {
        throw 'NSIS 3.10 archive SHA256 mismatch'
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $toolDir
    $compilers = @(Get-ChildItem -LiteralPath $toolDir -Recurse -File -Filter 'makensis.exe')
    if ($compilers.Count -ne 1) { throw 'Expected one pinned NSIS compiler' }
    $nsisPath = $compilers[0].FullName
}
Write-Host "NSIS compiler: $nsisPath"
Invoke-Checked $nsisPath @('/VERSION')
Invoke-Checked $nsisPath @("/DOUTPUT=$setup", "/DPAYLOAD=$($payload.FullName)", 'packaging/windows.nsi')

# Administrative extraction, not an installed MSI on the build host.
$admin = Join-Path $work 'msi-unpack'
$extract = Start-Process msiexec.exe -ArgumentList @('/a', ('"' + $msi + '"'), '/qn', ('TARGETDIR="' + $admin + '"')) -PassThru -Wait
if ($extract.ExitCode -ne 0) { throw "MSI administrative extraction failed ($($extract.ExitCode))" }
Require-Payload $admin

# Use an isolated installer destination, not any user profile install path.
$fromSetup = Join-Path $work 'setup-install'
$install = Start-Process -FilePath $setup -Wait -PassThru -ArgumentList ('/S /D=' + $fromSetup)
if ($install.ExitCode -ne 0) { throw "Setup failed ($($install.ExitCode))" }
Require-Payload $fromSetup
$repeat = Start-Process -FilePath $setup -Wait -PassThru -ArgumentList ('/S /D=' + $fromSetup)
if ($repeat.ExitCode -ne 1) { throw 'Setup did not refuse overwrite' }
$foreign = Join-Path $fromSetup 'unrelated-test.txt'
Set-Content -LiteralPath $foreign 'keep'
$wrongRoot = Join-Path $work 'not-an-ecc-install'
$null = New-Item -ItemType Directory -Path $wrongRoot
$lookalike = Join-Path $wrongRoot 'license.md'
Set-Content -LiteralPath $lookalike 'unrelated license'
$wrong = Start-Process -FilePath (Join-Path $fromSetup 'Uninstall.exe') -Wait -PassThru -ArgumentList ('/S _?=' + $wrongRoot)
if ($wrong.ExitCode -ne 1 -or (Get-Content -LiteralPath $lookalike -Raw).Trim() -ne 'unrelated license') {
    throw 'Setup uninstaller did not refuse an unowned destination'
}
$uninstall = Start-Process -FilePath (Join-Path $fromSetup 'Uninstall.exe') -Wait -PassThru -ArgumentList ('/S _?=' + $fromSetup)
if ($uninstall.ExitCode -ne 0 -or (Get-Content -LiteralPath $foreign -Raw).Trim() -ne 'keep') {
    throw 'Setup uninstall did not preserve the unrelated file'
}
foreach ($name in $payloadNames) {
    if (Test-Path -LiteralPath (Join-Path $fromSetup $name)) { throw "Uninstall left $name" }
}
foreach ($file in @($msi,$setup)) {
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $(Split-Path -Leaf $file)" | Set-Content -LiteralPath "$file.sha256" -Encoding ascii
}
