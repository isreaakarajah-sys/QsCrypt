# QsCrypt for Windows - local build, one command (build-windows.bat).
# Requirements: Windows 10/11 x64, Rust (rustup, MSVC toolchain), Visual Studio
# Build Tools with "Desktop development with C++", internet on the first run
# (Rust crates; the Dokany installer).
# NOTE: this file is ASCII only on purpose (Windows PowerShell 5.1 reads
# non-BOM UTF-8 as ANSI).
#
# Options (all optional):
#   -PepperFile <path>   QS_ACTIVATION_PEPPER.txt (asked for if not found)
#   -CodeFile <path>     a file with the activation code: checks the finished exe
#   -NoDrives            build without whole-USB-drive access
#   -NoMount             build without drive letters (Dokany)
#   -NoDokany            do not download the Dokany installer
#   -NoInstaller         only the portable zip, no Setup file
#
# Results in desktop\dist: QsCrypt-<version>-setup.exe (one file to install
# QsCrypt, with the Dokany installer inside) and the portable zip.
param(
  [string]$PepperFile = '',
  [string]$CodeFile = '',
  [switch]$NoDrives,
  [switch]$NoMount,
  [switch]$NoDokany,
  [switch]$NoInstaller
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$Desktop = (Get-Location).Path
$Repo = Split-Path $Desktop -Parent
function Step($t) { Write-Host "`n==> $t" -ForegroundColor Green }
function Warn($t) { Write-Host "!!  $t" -ForegroundColor Yellow }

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

Step 'Building QsCrypt.exe (the first build takes several minutes)'
$features = @('custom-protocol')
if (-not $NoDrives) { $features += 'drives' }
if (-not $NoMount) { $features += 'mount' }
$env:CARGO_TERM_COLOR = 'always'
cargo build --release --manifest-path src-tauri\Cargo.toml --no-default-features --features ($features -join ',')
if ($LASTEXITCODE -ne 0) { throw 'The build failed (see the errors above).' }
$exe = Join-Path $Desktop 'target\release\QsCrypt.exe'
if (-not (Test-Path $exe)) { throw "Built exe not found: $exe" }

Step 'Self-test of the engine (known-answer tests)'
$out = Join-Path $Desktop 'target\selftest.json'
if (Test-Path $out) { Remove-Item -Force $out }
$p = Start-Process -FilePath $exe -ArgumentList "--self-test=`"$out`"" -Wait -PassThru
if ($p.ExitCode -ne 0) { Get-Content $out -ErrorAction SilentlyContinue; throw 'Self-test failed.' }
Write-Host 'Self-test passed.'

$dist = Join-Path $Desktop 'dist'
$ver = (Get-Content src-tauri\tauri.conf.json -Raw | ConvertFrom-Json).version
$name = "QsCrypt-$ver-windows-x64"
$pack = Join-Path $dist $name
if (Test-Path $pack) { Remove-Item -Recurse -Force $pack }
New-Item -ItemType Directory -Force $pack | Out-Null
$final = Join-Path $pack 'QsCrypt.exe'
Copy-Item $exe $final -Force

if ($PepperFile) {
  Step 'Writing the activation pepper into QsCrypt.exe'
  cargo run --quiet --release --manifest-path tools\pepper\Cargo.toml -- $final --pepper-file $PepperFile
  if ($LASTEXITCODE -ne 0) { throw 'Writing the pepper failed.' }
  if (-not $CodeFile) {
    $c = @((Join-Path (Split-Path $PepperFile -Parent) 'QS_ACTIVATION_CODE.txt')) | Where-Object { Test-Path $_ }
    if ($c) { $CodeFile = @($c)[0] }
  }
  if ($CodeFile) {
    Step 'Checking the activation code against the finished exe'
    $p = Start-Process -FilePath $final -ArgumentList "--verify-activation=`"$CodeFile`"" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw 'The activation code does NOT open the fonts with this pepper. Check QS_ACTIVATION_PEPPER.txt.' }
    Write-Host 'Activation code works with this build.'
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

# Whether the Tauri 2 command line tool (cargo tauri) is installed.
function Test-TauriCli {
  $old = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try { $v = (& cargo tauri --version 2>$null) -join ' '; return ($LASTEXITCODE -eq 0 -and $v -match 'tauri-cli 2\.') } catch { return $false } finally { $ErrorActionPreference = $old }
}

$setup = $null
if (-not $NoInstaller -and -not $PepperFile) {
  Warn 'No Setup file without the pepper (it would stop at the activation screen).'
} elseif (-not $NoInstaller) {
  Step 'Building the Setup file (one file to install QsCrypt)'
  if (-not (Test-TauriCli)) {
    Write-Host 'Installing the Tauri command line tool, once (several minutes)...'
    cargo install tauri-cli --version '^2.0.0' --locked
    if ($LASTEXITCODE -ne 0 -or -not (Test-TauriCli)) { throw 'Installing tauri-cli failed (see the errors above).' }
  }
  $built = Join-Path $Desktop 'target\release\QsCrypt.exe'
  $nsisOut = Join-Path $Desktop 'target\release\bundle\nsis'
  if (Test-Path $nsisOut) { Remove-Item -Recurse -Force $nsisOut }
  # Installed for the current user (no administrator rights), with Dokany's
  # installer next to QsCrypt.exe, where Settings looks for it.
  $res = ''
  if (Test-Path (Join-Path $Desktop 'build\DokanSetup.exe')) { $res = ',"resources":{"../build/DokanSetup.exe":"DokanSetup.exe"}' }
  $conf = Join-Path $Desktop 'target\installer.conf.json'
  [IO.File]::WriteAllText($conf, '{"bundle":{"active":true,"targets":["nsis"],"publisher":"SaJedApps"' + $res + ',"windows":{"nsis":{"installMode":"currentUser"}}}}')
  # Same exe as in the zip (no bundle-type patch), when this tauri-cli can skip it.
  $extra = @()
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { if (((& cargo tauri bundle --help 2>$null) -join "`n") -match 'no-binary-patching') { $extra += '--no-binary-patching' } } catch {} finally { $ErrorActionPreference = $old }
  # The tool may rewrite Cargo.toml's tauri features from tauri.conf.json (it
  # would drop tray-icon): the file is put back as it was afterwards.
  $manifest = Join-Path $Desktop 'src-tauri\Cargo.toml'
  $manifestText = [IO.File]::ReadAllText($manifest)
  # The bundler packs target\release\QsCrypt.exe: the finished copy (with the
  # pepper) goes there for this step only, so the next build links a clean one.
  Copy-Item $final $built -Force
  try {
    cargo tauri bundle --bundles nsis --config $conf @extra
    if ($LASTEXITCODE -ne 0) { throw 'Building the Setup file failed (see the errors above).' }
  } finally {
    Remove-Item -Force $built -ErrorAction SilentlyContinue
    if ([IO.File]::ReadAllText($manifest) -ne $manifestText) { [IO.File]::WriteAllText($manifest, $manifestText) }
  }
  $made = @(Get-ChildItem -LiteralPath $nsisOut -Filter '*-setup.exe' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
  if (-not $made.Count) { throw "The Setup file was not found in $nsisOut" }
  $setup = Join-Path $dist "QsCrypt-$ver-setup.exe"
  Copy-Item $made[0].FullName $setup -Force
  $setupHash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
  Set-Content -Path "$setup.sha256" -Encoding ascii -Value "$setupHash  QsCrypt-$ver-setup.exe"
}

Write-Host "`nDONE." -ForegroundColor Cyan
if ($setup) {
  Write-Host "Setup   : $setup" -ForegroundColor Cyan
  Write-Host "          (one file for your friends; it asks for the activation code on first start)"
}
Write-Host "Program : $final"
Write-Host "Zip     : $zip"
Write-Host "SHA-256 : $hash"
if (-not $PepperFile) {
  Warn 'Built WITHOUT the pepper: QsCrypt.exe will stop at the activation screen.'
  Warn 'Put QS_ACTIVATION_PEPPER.txt on the Desktop and run build-windows.bat again (about a minute).'
}
