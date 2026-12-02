# QsCrypt for Windows - local build, one command (build-windows.bat).
# Requirements: Windows 10/11 x64, Rust (rustup, MSVC toolchain), Visual Studio
# Build Tools with "Desktop development with C++", internet on the first run
# (Rust crates; the Dokany installer).
# NOTE: this file is ASCII only on purpose (Windows PowerShell 5.1 reads
# non-BOM UTF-8 as ANSI).
#
# Options (all optional):
#   -PepperFile <path>   QS_ACTIVATION_PEPPER.txt (asked for if not found)
#   -CodeFile <path>     a file with the activation code (else it is typed):
#                        checks the finished exe and locks the installer
#   -NoSetup             no installer, only the portable program
#   -NoDrives            build without whole-USB-drive access
#   -NoMount             build without drive letters (Dokany)
#   -NoDokany            do not download the Dokany installer
param(
  [string]$PepperFile = '',
  [string]$CodeFile = '',
  [switch]$NoDrives,
  [switch]$NoMount,
  [switch]$NoDokany,
  [switch]$NoSetup
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$Desktop = (Get-Location).Path
$Repo = Split-Path $Desktop -Parent
function Step($t) { Write-Host "`n==> $t" -ForegroundColor Green }
function Warn($t) { Write-Host "!!  $t" -ForegroundColor Yellow }
# Typed with stars, kept only in memory.
function Read-Secret([string]$prompt) {
  $s = Read-Host $prompt -AsSecureString
  $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
  try { return ([Runtime.InteropServices.Marshal]::PtrToStringBSTR($b)).Trim() } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

Step 'Checking Rust'
$rustc = (Get-Command rustc -ErrorAction SilentlyContinue)
if (-not $rustc) { throw 'Rust is not installed. Install it from https://rustup.rs (choose the default MSVC toolchain) and run again.' }
$host_line = (rustc -vV | Select-String '^host:').ToString()
if ($host_line -notmatch 'x86_64-pc-windows-msvc') { throw "The Rust toolchain must be x86_64-pc-windows-msvc (found: $host_line). Run: rustup default stable-x86_64-pc-windows-msvc" }
$rv = (rustc --version).Split(' ')[1]
$parts = $rv.Split('.')
if ([int]$parts[0] -lt 1 -or ([int]$parts[0] -eq 1 -and [int]$parts[1] -lt 80)) { throw "Rust 1.80 or newer is required (found $rv). Run: rustup update" }
Write-Host "rustc $rv"

Step 'Checking the C++ build tools'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = $null
if (Test-Path $vswhere) { $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath }
if (-not $vs) { throw 'Visual Studio Build Tools with "Desktop development with C++" are missing. Install them from https://visualstudio.microsoft.com/visual-cpp-build-tools/ and run again.' }
Write-Host "C++ tools: $vs"

Step 'Finding the activation pepper'
$PepperName = 'QS_ACTIVATION_PEPPER.txt'

# A pepper file holds 64 hex digits (32 bytes); whitespace is ignored.
function Read-PepperText([string]$path) {
  try {
    $h = ([IO.File]::ReadAllText($path)) -replace '\s', ''
    if ($h -match '^[0-9a-fA-F]{64}$') { return $h.ToLowerInvariant() }
  } catch {}
  return $null
}

function Get-DownloadsFolder {
  try {
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $v = (Get-ItemProperty -Path $k -ErrorAction Stop).'{374DE290-123F-4565-9164-39C4925E467B}'
    if ($v) { return [Environment]::ExpandEnvironmentVariables($v) }
  } catch {}
  return (Join-Path $HOME 'Downloads')
}

# Breadth-first search by file name only (nothing is opened but the matches).
function Search-Named($roots, [string]$name, [int]$seconds) {
  $skip = @('node_modules', '.git', '.gradle', '.idea', '.vs', '.dart_tool', '.cargo', '.rustup',
            'target', 'intermediates', 'obj', 'AppData', '$Recycle.Bin', 'System Volume Information',
            'Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'WindowsApps',
            'Recovery', 'PerfLogs', 'Config.Msi', '$WinREAgent', '$SysReset')
  $found = New-Object System.Collections.Generic.List[string]
  $seen = @{}
  $queue = New-Object System.Collections.Generic.Queue[object]
  foreach ($r in $roots) {
    if ($r[0] -and [IO.Directory]::Exists($r[0])) { $queue.Enqueue(@([IO.Path]::GetFullPath($r[0]), 0, $r[1])) }
  }
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $limit = [double]$seconds
  while ($queue.Count -gt 0 -and $clock.Elapsed.TotalSeconds -lt $limit) {
    $it = $queue.Dequeue()
    $dir = $it[0]; $depth = $it[1]; $max = $it[2]
    $key = $dir.TrimEnd('\').ToLowerInvariant()
    if ($seen.ContainsKey($key)) { continue }
    $seen[$key] = $true
    $f = [IO.Path]::Combine($dir, $name)
    if ([IO.File]::Exists($f)) {
      $found.Add($f)
      # Found one: look a little longer for other copies, then stop.
      $limit = [Math]::Min($limit, $clock.Elapsed.TotalSeconds + 15)
    }
    if ($depth -ge $max) { continue }
    $subs = @()
    try { $subs = [IO.Directory]::GetDirectories($dir) } catch { continue }
    foreach ($s in $subs) {
      $leaf = [IO.Path]::GetFileName($s)
      if ($skip -contains $leaf) { continue }
      if ($depth -ge 1 -and ($leaf -ieq 'build' -or $leaf -ieq 'bin')) { continue }
      $queue.Enqueue(@($s, ($depth + 1), $max))
    }
  }
  return $found
}

# Joins two path parts; an empty first part gives nothing.
function J($a, [string]$b) {
  if ($a) { return [IO.Path]::Combine([string]$a, $b) }
  return $null
}

function Find-Pepper {
  $desk = [Environment]::GetFolderPath('Desktop')
  $docs = [Environment]::GetFolderPath('MyDocuments')
  $down = Get-DownloadsFolder
  $above = Split-Path $Repo -Parent
  if (-not $above) { $above = $Repo }
  $direct = @(
    $env:QS_PEPPER_FILE,
    (J $Desktop $PepperName), (J $Repo $PepperName), (J $above $PepperName),
    (J $Repo "signing\$PepperName"), (J $above "signing\$PepperName"),
    (J $desk $PepperName), (J $down $PepperName), (J $down "Documents\$PepperName"),
    (J $docs $PepperName), (J $HOME $PepperName)
  )
  foreach ($c in $direct) {
    if ($c -and [IO.File]::Exists($c) -and (Read-PepperText $c)) { return @($c) }
  }
  Write-Host 'Not next to the project. Searching this computer by name (Desktop, Downloads,'
  Write-Host 'Documents, OneDrive, other drives and USB sticks). This can take a minute...'
  $roots = New-Object System.Collections.Generic.List[object]
  foreach ($r in @($desk, (J $HOME 'Desktop'), $down, $docs, $env:OneDrive, $env:OneDriveConsumer,
                   $env:OneDriveCommercial, (J $HOME 'OneDrive'), $above, $HOME)) {
    if ($r) { $roots.Add(@($r, 6)) }
  }
  $sys = $env:SystemDrive.TrimEnd('\') + '\'
  foreach ($d in [IO.DriveInfo]::GetDrives()) {
    try {
      if (-not $d.IsReady) { continue }
      if ($d.DriveType -ne [IO.DriveType]::Fixed -and $d.DriveType -ne [IO.DriveType]::Removable) { continue }
      $root = $d.RootDirectory.FullName
      if ($root -ieq $sys) { $roots.Add(@($root, 2)) } else { $roots.Add(@($root, 5)) }
    } catch {}
  }
  $hits = @(Search-Named $roots $PepperName 180)
  if ($hits.Count -eq 0) { return @() }
  return @($hits | Where-Object { $_ -and (Read-PepperText $_) })
}

function Pick-Pepper {
  Write-Host 'QS_ACTIVATION_PEPPER.txt was not found on this computer.'
  Write-Host 'A window is open to choose it (Cancel = build without it).'
  try {
    Add-Type -AssemblyName System.Windows.Forms
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = 'QsCrypt: choose QS_ACTIVATION_PEPPER.txt (Cancel = build without it)'
    $dlg.Filter = 'Pepper (QS_ACTIVATION_PEPPER.txt)|QS_ACTIVATION_PEPPER.txt|Text files (*.txt)|*.txt|All files (*.*)|*.*'
    $dlg.InitialDirectory = [Environment]::GetFolderPath('Desktop')
    $owner = New-Object System.Windows.Forms.Form
    $owner.TopMost = $true
    $result = $dlg.ShowDialog($owner)
    $owner.Dispose()
    if ($result -eq [System.Windows.Forms.DialogResult]::OK) { return $dlg.FileName }
    return ''
  } catch {
    return (Read-Host 'Drag the pepper file into this window and press Enter (or just Enter to skip)').Trim('"', ' ')
  }
}

if ($PepperFile -and (Test-Path -LiteralPath $PepperFile -PathType Container)) { $PepperFile = J $PepperFile $PepperName }
if (-not $PepperFile) {
  $hits = @(Find-Pepper)
  if ($hits.Count -gt 0) {
    $distinct = @($hits | ForEach-Object { Read-PepperText $_ } | Select-Object -Unique)
    if ($distinct.Count -eq 1) {
      $PepperFile = $hits[0]
      if ($hits.Count -gt 1) { Write-Host "Found $($hits.Count) copies, all the same." }
    } else {
      Warn 'Found DIFFERENT pepper files:'
      for ($i = 0; $i -lt $hits.Count; $i++) {
        $when = (Get-Item -LiteralPath $hits[$i]).LastWriteTime.ToString('yyyy-MM-dd HH:mm')
        Write-Host ("  [{0}] {1}  ({2})" -f ($i + 1), $hits[$i], $when)
      }
      $n = (Read-Host 'Type the number of the one used for the Android app and press Enter (Enter = 1)').Trim()
      if (-not $n) { $n = '1' }
      if ($n -notmatch '^\d+$' -or [int]$n -lt 1 -or [int]$n -gt $hits.Count) { throw "No file number $n." }
      $PepperFile = $hits[[int]$n - 1]
    }
  }
}
if (-not $PepperFile) { $PepperFile = Pick-Pepper }
if ($PepperFile -and (Test-Path -LiteralPath $PepperFile -PathType Container)) { $PepperFile = J $PepperFile $PepperName }
if ($PepperFile -and -not [IO.File]::Exists($PepperFile)) { throw "Pepper file not found: $PepperFile" }
if ($PepperFile -and -not (Read-PepperText $PepperFile)) { throw "This is not a pepper file (it must hold 64 hex digits): $PepperFile" }
if ($PepperFile) { Write-Host "Pepper: $PepperFile" } else { Warn 'No pepper: this build will stop at the activation screen.' }

# The activation code: checks the finished program, and is the installer's
# password (the program inside the installer is sealed with it).
$ActCode = ''
if ($PepperFile) {
  Step 'The activation code (the installer password)'
  if (-not $CodeFile) {
    $c = @((J (Split-Path $PepperFile -Parent) 'QS_ACTIVATION_CODE.txt'), (J $Desktop 'QS_ACTIVATION_CODE.txt'), (J $Repo 'QS_ACTIVATION_CODE.txt')) | Where-Object { $_ -and [IO.File]::Exists($_) }
    if ($c) { $CodeFile = @($c)[0] }
  }
  if ($CodeFile) {
    $ActCode = ([IO.File]::ReadAllText($CodeFile)).Trim()
    Write-Host "Code file: $CodeFile"
  } elseif (-not $NoSetup) {
    Write-Host 'The installer is locked with the activation code (the same code the app asks for).'
    $ActCode = Read-Secret 'Type the activation code and press Enter (just Enter = no installer)'
  }
  if (-not $ActCode) { Warn 'No activation code: only the portable program is made, no installer.' }
}

$features = @('custom-protocol')
if (-not $NoDrives) { $features += 'drives' }
if (-not $NoMount) { $features += 'mount' }
# Everything cargo prints also goes to build-log.txt: on an error, that file is all that is needed.
$Log = Join-Path $Desktop 'build-log.txt'
$env:CARGO_TERM_COLOR = 'never'
$exe = Join-Path $Desktop 'target\release\QsCrypt.exe'
function Build-App([switch]$Again) {
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  cmd /c "cargo build --release --manifest-path src-tauri\Cargo.toml --no-default-features --features $($features -join ',') 2>&1" | Tee-Object -FilePath $Log -Append:$Again
  $rc = $LASTEXITCODE
  $ErrorActionPreference = $old
  if ($rc -ne 0) {
    Warn "The whole log is in: $Log"
    Warn 'Send that file and it gets fixed.'
    Start-Process explorer.exe "/select,`"$Log`""
    throw 'The build failed (see the errors above).'
  }
  if (-not (Test-Path $exe)) { throw "Built exe not found: $exe" }
}
Step 'Building QsCrypt.exe (the first build takes several minutes)'
Build-App

Step 'Self-test of the engine (known-answer tests)'
$out = Join-Path $Desktop 'target\selftest.json'
if (Test-Path $out) { Remove-Item -Force $out }
$p = Start-Process -FilePath $exe -ArgumentList "--self-test=`"$out`"" -Wait -PassThru
if ($p.ExitCode -ne 0) { Get-Content $out -ErrorAction SilentlyContinue; throw 'Self-test failed.' }
Write-Host 'Self-test passed.'

$dist = Join-Path $Desktop 'dist'
$ver = (Get-Content src-tauri\tauri.conf.json -Raw | ConvertFrom-Json).version
$name = "QsCrypt-$ver-windows-x64"
# Older builds put the portable program at the top of dist.
Remove-Item -Recurse -Force (Join-Path $dist $name), (Join-Path $dist "$name.zip") -ErrorAction SilentlyContinue
$pack = Join-Path $dist "portable\$name"
if (Test-Path $pack) { Remove-Item -Recurse -Force $pack }
New-Item -ItemType Directory -Force $pack | Out-Null
$final = Join-Path $pack 'QsCrypt.exe'
Copy-Item $exe $final -Force

function Write-Pepper {
  cargo run --quiet --release --manifest-path tools\pepper\Cargo.toml -- $final --pepper-file $PepperFile
  if ($LASTEXITCODE -ne 0) { throw 'Writing the pepper failed.' }
}
function Test-ActCode([string]$c) {
  $env:QS_ACTIVATION_CODE = $c
  $p = Start-Process -FilePath $final -ArgumentList '--verify-activation=env' -Wait -PassThru
  Remove-Item Env:QS_ACTIVATION_CODE -ErrorAction SilentlyContinue
  return ($p.ExitCode -eq 0)
}

if ($PepperFile) {
  Step 'Writing the activation pepper into QsCrypt.exe'
  Write-Pepper
  if ($ActCode) {
    Step 'Checking the activation code against the finished exe'
    if (Test-ActCode $ActCode) {
      Write-Host 'The activation code works with this build.'
    } elseif ($CodeFile) {
      # The code chosen in QS_ACTIVATION_CODE.txt is not the one the fonts were
      # sealed with: seal them again for it, opened with the earlier code
      # (no plain copy of the fonts is written anywhere).
      Warn "The code in $CodeFile does not open the fonts sealed in this project."
      Write-Host 'To make it the activation code, type the EARLIER activation code once:'
      Write-Host 'the fonts are sealed again for the new code, and the new code is the one asked from then on.'
      $newQsa = Join-Path $Desktop 'target\fonts-new.qsa'
      $resealed = $false
      for ($try = 1; $try -le 3 -and -not $resealed; $try++) {
        $earlier = Read-Secret 'The earlier activation code (just Enter = no installer)'
        if (-not $earlier) { break }
        Remove-Item $newQsa -Force -ErrorAction SilentlyContinue
        $env:QS_OLD_CODE = $earlier
        $env:QS_ACTIVATION_CODE = $ActCode
        $p = Start-Process -FilePath $final -ArgumentList "--reseal-fonts=`"$newQsa`"" -Wait -PassThru
        Remove-Item Env:QS_OLD_CODE, Env:QS_ACTIVATION_CODE -ErrorAction SilentlyContinue
        $earlier = ''
        if ($p.ExitCode -eq 0 -and (Test-Path $newQsa)) { $resealed = $true } else { Warn 'That code does not open the fonts either.' }
      }
      if ($resealed) {
        $qsa = Join-Path $Repo 'android\app\src\main\assets\fonts.qsa'
        Copy-Item $qsa (Join-Path $Desktop 'target\fonts-earlier-code.qsa') -Force
        Copy-Item $newQsa $qsa -Force
        Remove-Item $newQsa -Force -ErrorAction SilentlyContinue
        Step 'Building QsCrypt.exe again with the fonts sealed for the new code'
        Build-App -Again
        Copy-Item $exe $final -Force
        Write-Pepper
        if (-not (Test-ActCode $ActCode)) { throw 'The fonts were sealed again, but the new code still does not open them.' }
        Write-Host 'The new activation code works with this build.'
        Warn 'android\app\src\main\assets\fonts.qsa changed: the Android app asks for the new code after its next build.'
      } else {
        $ActCode = ''
        Warn 'No installer is made (check the code and QS_ACTIVATION_PEPPER.txt).'
      }
    } else {
      $ok = $false
      for ($try = 2; $try -le 3 -and -not $ok; $try++) {
        Warn 'This activation code does NOT open the fonts with this pepper.'
        $ActCode = Read-Secret 'Type the activation code again (just Enter = no installer)'
        if (-not $ActCode) { break }
        $ok = Test-ActCode $ActCode
      }
      if ($ok) { Write-Host 'The activation code works with this build.' } else { $ActCode = ''; Warn 'No installer is made (check the code and QS_ACTIVATION_PEPPER.txt).' }
    }
  }
}

if (-not $NoMount -and -not $NoDokany) {
  Step 'Getting the Dokany installer (to open vaults as drive letters)'
  $dokan = Join-Path $Desktop 'build\DokanSetup.exe'
  if (-not (Test-Path $dokan)) {
    $url = 'https://github.com/dokan-dev/dokany/releases/download/v2.3.1.1000/DokanSetup.exe'
    try {
      [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
      $old = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
      Invoke-WebRequest -Uri $url -OutFile "$dokan.part" -UseBasicParsing
      $ProgressPreference = $old
      Move-Item -Force "$dokan.part" $dokan
    } catch {
      Remove-Item -Force "$dokan.part" -ErrorAction SilentlyContinue
      Warn "Could not download Dokany ($($_.Exception.Message)). Download DokanSetup.exe 2.3.1 from https://github.com/dokan-dev/dokany/releases and put it in desktop\build\."
    }
  }
  if (Test-Path $dokan) {
    $sig = Get-AuthenticodeSignature $dokan
    if ($sig.Status -ne 'Valid') {
      Remove-Item -Force $dokan
      Warn 'The Dokany installer is not validly signed; it was removed.'
    } else {
      Copy-Item $dokan (Join-Path $pack 'DokanSetup.exe') -Force
      Write-Host "Dokany installer added (signed by: $($sig.SignerCertificate.Subject))"
    }
  }
}

Step 'Packing'
Copy-Item (Join-Path $Desktop 'build\README-ar.txt') (Join-Path $pack 'README-ar.txt') -Force -ErrorAction SilentlyContinue
$hash = (Get-FileHash $final -Algorithm SHA256).Hash.ToLower()
Set-Content -Path (Join-Path $pack 'QsCrypt.exe.sha256') -Encoding ascii -Value "$hash  QsCrypt.exe"
$zip = Join-Path $dist "$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path (Join-Path $pack '*') -DestinationPath $zip

$SetupOut = ''
if ($PepperFile -and $ActCode -and -not $NoSetup) {
  Step 'Building the installer (QsCrypt Setup)'
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  cmd /c "cargo build --release --manifest-path setup\src-tauri\Cargo.toml 2>&1" | Tee-Object -FilePath $Log -Append
  $exit = $LASTEXITCODE
  $ErrorActionPreference = $old
  if ($exit -ne 0) {
    Warn "The installer did not build (the portable program is ready). Send this file: $Log"
  } else {
    Step 'Sealing QsCrypt into the installer with the activation code'
    $stub = Join-Path $Desktop 'target\setup-stub.exe'
    Copy-Item (Join-Path $Desktop 'target\release\QsCrypt-Setup.exe') $stub -Force
    cargo run --quiet --release --manifest-path tools\pepper\Cargo.toml -- $stub --pepper-file $PepperFile
    if ($LASTEXITCODE -ne 0) { throw 'Writing the pepper into the installer failed.' }
    $SetupOut = Join-Path $dist "QsCrypt-Setup-$ver.exe"
    $rep = Join-Path $Desktop 'target\setup-report.json'
    Remove-Item $SetupOut, "$SetupOut.sha256", $rep -Force -ErrorAction SilentlyContinue
    $a = @('--pack', '--out', "`"$SetupOut`"", '--version', $ver, '--report', "`"$rep`"", "`"QsCrypt.exe=$final`"")
    $dk = Join-Path $pack 'DokanSetup.exe'
    if (Test-Path $dk) { $a += "`"DokanSetup.exe=$dk`"" }
    $rd = Join-Path $pack 'README-ar.txt'
    if (Test-Path $rd) { $a += "`"README-ar.txt=$rd`"" }
    $env:QS_SETUP_CODE = $ActCode
    $p = Start-Process -FilePath $stub -ArgumentList ($a -join ' ') -Wait -PassThru
    Remove-Item Env:QS_SETUP_CODE -ErrorAction SilentlyContinue
    if ($p.ExitCode -ne 0 -or -not (Test-Path $SetupOut)) { throw "Making the installer failed: $(Get-Content $rep -Raw -ErrorAction SilentlyContinue)" }

    Step 'Checking the installer opens with the code'
    $rep2 = Join-Path $Desktop 'target\setup-verify.json'
    $env:QS_SETUP_CODE = $ActCode
    $p = Start-Process -FilePath $SetupOut -ArgumentList "--verify --report `"$rep2`"" -Wait -PassThru
    Remove-Item Env:QS_SETUP_CODE -ErrorAction SilentlyContinue
    if ($p.ExitCode -ne 0) { Remove-Item $SetupOut -Force -ErrorAction SilentlyContinue; throw "The installer does not open with the code: $(Get-Content $rep2 -Raw -ErrorAction SilentlyContinue)" }
    Write-Host "Inside: $((Get-Content $rep2 -Raw | ConvertFrom-Json).message)"
    $SetupHash = (Get-FileHash $SetupOut -Algorithm SHA256).Hash.ToLower()
    Set-Content -Path "$SetupOut.sha256" -Encoding ascii -Value "$SetupHash  QsCrypt-Setup-$ver.exe"
    Remove-Item $stub, $rep, $rep2 -Force -ErrorAction SilentlyContinue
  }
}
$ActCode = ''

Write-Host "`nDONE." -ForegroundColor Cyan
if ($SetupOut) {
  Write-Host "INSTALLER (share this file): $SetupOut" -ForegroundColor Cyan
  Write-Host "  Its password is the activation code. SHA-256: $SetupHash"
}
Write-Host "Portable program : $final"
Write-Host "Portable zip     : $zip"
Write-Host "SHA-256 (exe)    : $hash"
if ($SetupOut) { Start-Process explorer.exe "/select,`"$SetupOut`"" }
if (-not $PepperFile) {
  Warn 'Built WITHOUT the pepper: QsCrypt.exe will stop at the activation screen.'
  Warn 'Put QS_ACTIVATION_PEPPER.txt on the Desktop and run build-windows.bat again (about a minute).'
}
