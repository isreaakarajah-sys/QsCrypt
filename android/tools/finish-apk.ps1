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
# Tools fetched once when this computer has no Android SDK or Java.
$tools = J $env:LOCALAPPDATA 'QsCrypt-tools'

function Use-Tls12 {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

# apksigner from Android build-tools, taken from Google's own SDK repository:
# the newest stable build-tools 30-35 for Windows, checked against the
# checksum the repository lists, unpacked under %LOCALAPPDATA%\QsCrypt-tools.
function Get-BuildTools {
  $have = @(Get-ChildItem -LiteralPath $tools -Filter apksigner.bat -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1)
  if ($have.Count) { return $have[0].FullName }
  Write-Host 'No Android SDK here: getting Android build-tools (apksigner) from Google, once (about 60 MB)...'
  Use-Tls12
  $base = 'https://dl.google.com/android/repository/'
  $oldp = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
  try {
    [xml]$repo = (Invoke-WebRequest -Uri ($base + 'repository2-1.xml') -UseBasicParsing).Content
    $best = $null; $bestV = $null
    foreach ($p in $repo.SelectNodes("//*[local-name()='remotePackage'][starts-with(@path,'build-tools;')]")) {
      $vs = $p.GetAttribute('path').Substring(12)
      if ($vs -match '[^0-9.]') { continue }
      $v = $null
      if (-not [version]::TryParse($vs, [ref]$v)) { continue }
      if ($v.Major -lt 30 -or $v.Major -gt 35) { continue }
      foreach ($a in $p.SelectNodes("*[local-name()='archives']/*[local-name()='archive']")) {
        $os = $a.SelectSingleNode("*[local-name()='host-os']")
        if ($os -and $os.InnerText.Trim() -eq 'windows' -and ($null -eq $bestV -or $v -gt $bestV)) { $best = $a; $bestV = $v }
      }
    }
    if (-not $best) { throw 'no build-tools for Windows in the Android repository' }
    $url = $best.SelectSingleNode("*[local-name()='complete']/*[local-name()='url']").InnerText.Trim()
    $sum = $best.SelectSingleNode("*[local-name()='complete']/*[local-name()='checksum']").InnerText.Trim().ToLowerInvariant()
    if ($url -notmatch '^https?://') { $url = $base + $url }
    Write-Host "  build-tools $bestV"
    $zip = J $work 'build-tools.zip'
    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
    $alg = 'SHA1'
    if ($sum.Length -eq 64) { $alg = 'SHA256' }
    if ((Get-FileHash -Algorithm $alg -LiteralPath $zip).Hash.ToLowerInvariant() -ne $sum) { throw 'the build-tools download does not match its checksum' }
    $dest = J $tools ('build-tools-' + $bestV)
    if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -LiteralPath $zip -DestinationPath $dest
  } finally {
    $ProgressPreference = $oldp
  }
  $found = @(Get-ChildItem -LiteralPath $tools -Filter apksigner.bat -File -Recurse | Select-Object -First 1)
  if (-not $found.Count) { throw 'apksigner.bat is not in the downloaded build-tools' }
  return $found[0].FullName
}

# A Java runtime for apksigner: Eclipse Temurin 17 (JRE) from Adoptium's
# API, checked against its SHA-256, unpacked under %LOCALAPPDATA%\QsCrypt-tools.
function Get-Java {
  $have = @(Get-ChildItem -LiteralPath $tools -Filter java.exe -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Directory.Name -eq 'bin' } | Select-Object -First 1)
  if ($have.Count) { return $have[0].Directory.Parent.FullName }
  Write-Host 'No Java here: getting Eclipse Temurin 17 (Java runtime), once (about 45 MB)...'
  Use-Tls12
  $oldp = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
  try {
    $rel = @(Invoke-RestMethod -Uri 'https://api.adoptium.net/v3/assets/latest/17/hotspot?architecture=x64&image_type=jre&os=windows&vendor=eclipse' -UseBasicParsing)
    $pkg = $rel | ForEach-Object { $_.binary.package } | Where-Object { $_ -and ([string]$_.name) -like '*.zip' } | Select-Object -First 1
    if (-not $pkg) { throw 'no Java download for Windows was found' }
    $zip = J $work 'java.zip'
    Invoke-WebRequest -Uri ([string]$pkg.link) -OutFile $zip -UseBasicParsing
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant() -ne ([string]$pkg.checksum).Trim().ToLowerInvariant()) { throw 'the Java download does not match its checksum' }
    $dest = J $tools 'java-17'
    if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -LiteralPath $zip -DestinationPath $dest
  } finally {
    $ProgressPreference = $oldp
  }
  $java = @(Get-ChildItem -LiteralPath $tools -Filter java.exe -File -Recurse | Where-Object { $_.Directory.Name -eq 'bin' } | Select-Object -First 1)
  if (-not $java.Count) { throw 'java.exe is not in the downloaded Java' }
  return $java[0].Directory.Parent.FullName
}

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
                (J $desk 'signing'), (J $desk 'QsCrypt'), (J $desk 'QsCrypt\signing'), $desk, (J $down 'signing'), $down, (J $docs 'signing'), $docs, $HOME) | Where-Object { $_ }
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
  if (-not $apksigner) {
    try { $apksigner = Get-BuildTools } catch { throw "apksigner was not found and could not be downloaded ($($_.Exception.Message)). Install Android Studio, then run this again." }
  }
  if (-not (Get-Command java -ErrorAction SilentlyContinue) -and -not $env:JAVA_HOME) {
    # Android Studio carries its own Java (jbr); apksigner finds it through JAVA_HOME.
    $jbr = @((J $env:ProgramFiles 'Android\Android Studio\jbr'), (J $env:LOCALAPPDATA 'Programs\Android Studio\jbr'), (J $env:ProgramFiles 'Android\Android Studio\jre')) |
      Where-Object { $_ -and [IO.File]::Exists((J $_ 'bin\java.exe')) } | Select-Object -First 1
    if ($jbr) {
      Write-Host "Java: $jbr (Android Studio)"
    } else {
      try { $jbr = Get-Java } catch { throw "Java was not found and could not be downloaded ($($_.Exception.Message)). Install JDK 17, then run this again." }
      Write-Host "Java: $jbr"
    }
    $env:JAVA_HOME = $jbr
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
