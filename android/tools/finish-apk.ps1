# QsCrypt for Android - finishes the APKs built on GitHub, one command
# (android\finish-apk.bat): writes the activation pepper into them
# (desktop\tools\pepper, Rust) and signs them with the release key, so they
# accept the activation code and install over the previous version.
# The pepper and the key never leave this computer, and the finished APKs
# must not go to GitHub (next to the unfinished copies there, they would
# reveal the pepper).
#
# Requirements: Rust (the same as for the Windows build), Java, and the
# Android build-tools (apksigner), e.g. from Android Studio.
# NOTE: this file is ASCII only on purpose (Windows PowerShell 5.1 reads
# non-BOM UTF-8 as ANSI).
#
# Options (all optional):
#   -Apk <path>        QsCrypt-apk.zip downloaded from the GitHub build page,
#                      a folder of APKs, or one .apk (default: the newest
#                      QsCrypt-apk*.zip or QsCrypt-*.apk in Downloads)
#   -Signing <folder>  the folder with QS_ACTIVATION_PEPPER.txt, the release
#                      key (.jks) and QS_KEYSTORE_PASSWORD.txt, QS_KEY_ALIAS.txt,
#                      QS_KEY_PASSWORD.txt (looked for if not given)
#   -Out <folder>      where the finished APKs go (default: Desktop\QsCrypt-<version>)
param(
  [string]$Apk = '',
  [string]$Signing = '',
  [string]$Out = ''
)
$ErrorActionPreference = 'Stop'
$Android = Split-Path $PSScriptRoot -Parent
$Repo = Split-Path $Android -Parent
function Step($t) { Write-Host "`n==> $t" -ForegroundColor Green }
function Warn($t) { Write-Host "!!  $t" -ForegroundColor Yellow }
function J($a, [string]$b) {
  if ($a) { return [IO.Path]::Combine([string]$a, $b) }
  return $null
}

function Downloads-Folder {
  try {
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $v = (Get-ItemProperty -Path $k -ErrorAction Stop).'{374DE290-123F-4565-9164-39C4925E467B}'
    if ($v) { return [Environment]::ExpandEnvironmentVariables($v) }
  } catch {}
  return (Join-Path $HOME 'Downloads')
}
$down = Downloads-Folder
$desk = [Environment]::GetFolderPath('Desktop')
$docs = [Environment]::GetFolderPath('MyDocuments')
$above = Split-Path $Repo -Parent

$work = J ([IO.Path]::GetTempPath()) ('qscrypt-finish-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
  Step 'Finding the APKs'
  $autoFound = $false
  if (-not $Apk) {
    $cand = @()
    if (Test-Path -LiteralPath $down) {
      $cand = @(Get-ChildItem -LiteralPath $down -File | Where-Object { $_.Name -like 'QsCrypt-apk*.zip' -or $_.Name -like 'QsCrypt-*.apk' } | Sort-Object LastWriteTime -Descending)
    }
    if (-not $cand.Count) { throw "No QsCrypt-apk.zip in $down. Download it from the GitHub build page (Artifacts), or run: android\finish-apk.bat -Apk <file>" }
    $Apk = $cand[0].FullName
    $autoFound = $true
  }
  if (-not (Test-Path -LiteralPath $Apk)) { throw "Not found: $Apk" }
  $inputs = @()
  if ((Get-Item -LiteralPath $Apk).PSIsContainer) {
    $inputs = @(Get-ChildItem -LiteralPath $Apk -Filter *.apk -File)
  } elseif ($Apk -like '*.zip') {
    Expand-Archive -LiteralPath $Apk -DestinationPath (J $work 'in')
    $inputs = @(Get-ChildItem -LiteralPath (J $work 'in') -Filter *.apk -File -Recurse)
  } else {
    $inputs = @(Get-Item -LiteralPath $Apk)
    # Downloaded one by one from the Releases page: the other APKs of that version too.
    if ($autoFound -and $inputs[0].Name -match '^(QsCrypt-\d+\.\d+\.\d+)-') {
      $same = '^' + [regex]::Escape($Matches[1]) + '-[A-Za-z0-9-]+\.apk$'
      $inputs = @(Get-ChildItem -LiteralPath $inputs[0].DirectoryName -File | Where-Object { $_.Name -match $same } | Sort-Object Name)
    }
  }
  if (-not $inputs.Count) { throw "No .apk in $Apk" }
  $inputs | ForEach-Object { Write-Host "  $($_.Name)" }

  Step 'Finding the signing folder (the pepper and the release key)'
  $PepperName = 'QS_ACTIVATION_PEPPER.txt'
  if (-not $Signing) {
    $places = @($env:QS_SIGNING_DIR, (J $Repo 'signing'), (J $above 'signing'), $Repo, $above,
                (J $desk 'signing'), $desk, (J $down 'signing'), $down, (J $docs 'signing'), $docs, $HOME) | Where-Object { $_ }
    foreach ($p in $places) {
      if ([IO.File]::Exists((J $p $PepperName))) { $Signing = $p; break }
    }
  }
  if (-not $Signing) {
    Write-Host "$PepperName was not found in the usual places."
    try {
      Add-Type -AssemblyName System.Windows.Forms
      $dlg = New-Object System.Windows.Forms.OpenFileDialog
      $dlg.Title = 'QsCrypt: choose QS_ACTIVATION_PEPPER.txt (in the folder with the release key)'
      $dlg.Filter = 'Pepper (QS_ACTIVATION_PEPPER.txt)|QS_ACTIVATION_PEPPER.txt|All files (*.*)|*.*'
      if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $Signing = Split-Path $dlg.FileName -Parent }
    } catch {}
  }
  if (-not $Signing) { throw "No $PepperName. Keep it with the release key in a 'signing' folder next to the project, or run: android\finish-apk.bat -Signing <folder>" }
  $pepper = J $Signing $PepperName
  if (-not [IO.File]::Exists($pepper)) { throw "Missing $pepper" }
  $ks = @(Get-ChildItem -LiteralPath $Signing -File | Where-Object { $_.Extension -eq '.jks' -or $_.Extension -eq '.keystore' } | Select-Object -First 1)
  if (-not $ks.Count) { throw "No release key (.jks) in $Signing" }
  $ksPass = J $Signing 'QS_KEYSTORE_PASSWORD.txt'
  $aliasFile = J $Signing 'QS_KEY_ALIAS.txt'
  $keyPass = J $Signing 'QS_KEY_PASSWORD.txt'
  foreach ($f in @($ksPass, $aliasFile, $keyPass)) { if (-not [IO.File]::Exists($f)) { throw "Missing $f" } }
  $alias = (Get-Content -LiteralPath $aliasFile -Raw).Trim()
  Write-Host "Signing folder: $Signing"
  Write-Host "Release key:    $($ks[0].Name)"

  Step 'Finding apksigner (Android build-tools) and Java'
  $sdks = @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT, (J $env:LOCALAPPDATA 'Android\Sdk')) | Where-Object { $_ -and (Test-Path -LiteralPath (J $_ 'build-tools')) }
  $apksigner = $null
  foreach ($s in $sdks) {
    $bt = @(Get-ChildItem -LiteralPath (J $s 'build-tools') -Directory | Sort-Object -Descending {
      $v = $null
      [void][version]::TryParse(($_.Name -replace '[^0-9.].*$', ''), [ref]$v)
      $v
    })
    foreach ($d in $bt) {
      $c = J $d.FullName 'apksigner.bat'
      if ([IO.File]::Exists($c)) { $apksigner = $c; break }
    }
    if ($apksigner) { break }
  }
  if (-not $apksigner) { throw 'apksigner was not found. Install Android Studio (or the command-line tools with "build-tools"), or set ANDROID_HOME to the Android SDK folder.' }
  if (-not (Get-Command java -ErrorAction SilentlyContinue) -and -not $env:JAVA_HOME) {
    # Android Studio carries its own Java (jbr); apksigner finds it through JAVA_HOME.
    $jbr = @((J $env:ProgramFiles 'Android\Android Studio\jbr'), (J $env:LOCALAPPDATA 'Programs\Android Studio\jbr'), (J $env:ProgramFiles 'Android\Android Studio\jre')) |
      Where-Object { $_ -and [IO.File]::Exists((J $_ 'bin\java.exe')) } | Select-Object -First 1
    if (-not $jbr) { throw 'Java was not found (apksigner needs it). Install JDK 17, or set JAVA_HOME.' }
    $env:JAVA_HOME = $jbr
    Write-Host "Java: $jbr (Android Studio)"
  }
  Write-Host "apksigner: $apksigner"

  Step 'Building the pepper tool (Rust)'
  if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Rust is not installed. Install it from https://rustup.rs and run again.' }
  $manifest = J $Repo 'desktop\tools\pepper\Cargo.toml'
  cargo build --quiet --release --manifest-path $manifest
  if ($LASTEXITCODE -ne 0) { throw 'Building the pepper tool failed.' }
  $tool = J $Repo 'desktop\tools\pepper\target\release\qs-pepper.exe'

  $ver = $null
  foreach ($i in $inputs) { if ($i.Name -match 'QsCrypt-(\d+\.\d+\.\d+)') { $ver = $Matches[1]; break } }
  if (-not $ver) { $ver = 'android' }
  if (-not $Out) { $Out = J $desk ('QsCrypt-' + $ver) }
  New-Item -ItemType Directory -Force -Path $Out | Out-Null

  foreach ($in in $inputs) {
    Step "Finishing $($in.Name)"
    $tmp = J $work ($in.BaseName + '-pepper.apk')
    & $tool $in.FullName --pepper-file $pepper --out $tmp
    if ($LASTEXITCODE -ne 0) { throw "Writing the pepper failed for $($in.Name) (is it already finished?)" }
    $final = J $Out $in.Name
    if ([IO.File]::Exists($final)) { Remove-Item -LiteralPath $final -Force }
    & $apksigner sign --ks $ks[0].FullName --ks-key-alias $alias --ks-pass "file:$ksPass" --key-pass "file:$keyPass" --out $final $tmp
    if ($LASTEXITCODE -ne 0) { throw "Signing failed for $($in.Name)" }
    $certs = & $apksigner verify --print-certs $final
    if ($LASTEXITCODE -ne 0) { throw "The signed APK does not verify: $final" }
    $certs | Select-String 'SHA-256' | ForEach-Object { Write-Host "  $_" }
  }
  Get-ChildItem -LiteralPath $Out -Filter *.idsig -File | Remove-Item -Force -ErrorAction SilentlyContinue

  $sums = Get-ChildItem -LiteralPath $Out -Filter *.apk -File | Sort-Object Name | ForEach-Object {
    (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant() + '  ' + $_.Name
  }
  [IO.File]::WriteAllLines((J $Out 'SHA256SUMS.txt'), [string[]]$sums)

  Step 'Done'
  Write-Host "Finished APKs: $Out"
  Write-Host 'They accept the activation code and install over the previous version (same key).'
  Warn 'Share them by flash drive or Bluetooth only. Never upload them to GitHub.'
} finally {
  Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
