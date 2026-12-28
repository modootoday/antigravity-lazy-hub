#Requires -Version 5.1
[CmdletBinding()]
param(
  [string]$Version = "0.1.0-rc.16",
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\agy-lazy\bin"),
  [string]$PluginDir = (Join-Path $HOME ".gemini\config\plugins\agy-lazy"),
  [switch]$NoPluginUpdate
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
catch {
  # Ignore on runtimes where ServicePointManager or Tls12 is unavailable.
}

if ($Version -notmatch '^\d+\.\d+\.\d+(-rc\.\d+)?$') {
  throw "Invalid -Version '$Version'. Expected X.Y.Z or X.Y.Z-rc.N."
}

$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
if ($arch -ne [System.Runtime.InteropServices.Architecture]::X64) {
  throw "Unsupported Windows architecture '$arch'. Only X64 (x86_64-pc-windows-msvc) release artifacts are published."
}

$repo = "modootoday/antigravity-lazy-hub"
$target = "x86_64-pc-windows-msvc"
$tag = "v$Version"
$dirName = "agy-lazy-$tag-$target"
$archive = "$dirName.zip"
$baseUrl = "https://github.com/$repo/releases/download/$tag"

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-lazy-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir | Out-Null

try {
  $archivePath = Join-Path $tempDir $archive
  $sumsPath = Join-Path $tempDir "SHA256SUMS"

  Write-Host "Downloading $archive..."
  Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/$archive" -OutFile $archivePath
  Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsPath

  $expected = $null
  foreach ($rawLine in (Get-Content -LiteralPath $sumsPath -Encoding UTF8)) {
    $line = $rawLine.Trim()
    if (-not $line -or $line.StartsWith("#")) {
      continue
    }
    if ($line -notmatch '^([a-fA-F0-9]{64})\s+\*?(\S+)$') {
      throw "Malformed SHA256SUMS entry: '$line'"
    }
    $digest = $Matches[1].ToLowerInvariant()
    $name = $Matches[2]
    if ($name -eq $archive) {
      if ($null -ne $expected -and $expected -ne $digest) {
        throw "Conflicting SHA256SUMS entries for '$archive'."
      }
      $expected = $digest
    }
  }

  if ($null -eq $expected) {
    throw "SHA256SUMS does not contain an entry for '$archive'."
  }

  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash.ToLowerInvariant()
  if ($actual -ne $expected) {
    throw "SHA-256 verification failed for '$archive': expected $expected, got $actual."
  }

  $extractDir = Join-Path $tempDir "extract"
  Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force

  $binSrc = Join-Path $extractDir (Join-Path $dirName "agy-lazy.exe")
  if (-not (Test-Path -LiteralPath $binSrc -PathType Leaf)) {
    throw "Archive '$archive' did not contain expected '$dirName\agy-lazy.exe'."
  }

  if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  }

  # Sweep stale artifacts left by earlier upgrades whose previous process has exited.
  Get-ChildItem -LiteralPath $InstallDir -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "agy-lazy.exe.old-*" -or $_.Name -like "agy-lazy.exe.new-*" } |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }

  $binDest = Join-Path $InstallDir "agy-lazy.exe"
  $stagedPath = Join-Path $InstallDir ("agy-lazy.exe.new-" + [System.Guid]::NewGuid().ToString("N"))

  $oldPath = $null
  try {
    Copy-Item -LiteralPath $binSrc -Destination $stagedPath -Force
    if (Test-Path -LiteralPath $binDest -PathType Leaf) {
      $oldPath = Join-Path $InstallDir ("agy-lazy.exe.old-" + [System.Guid]::NewGuid().ToString("N"))
      Move-Item -LiteralPath $binDest -Destination $oldPath -Force
    }
    Move-Item -LiteralPath $stagedPath -Destination $binDest -Force
  }
  catch {
    if ($null -ne $oldPath -and (Test-Path -LiteralPath $oldPath -PathType Leaf) -and -not (Test-Path -LiteralPath $binDest -PathType Leaf)) {
      Move-Item -LiteralPath $oldPath -Destination $binDest -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $stagedPath -PathType Leaf) {
      Remove-Item -LiteralPath $stagedPath -Force -ErrorAction SilentlyContinue
    }
    throw
  }

  if ($null -ne $oldPath -and (Test-Path -LiteralPath $oldPath -PathType Leaf)) {
    Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $oldPath -PathType Leaf) {
      Write-Host "Note: previous binary is held by a running process (stays active until restart) and will be cleaned up automatically on next install."
    }
  }

  Write-Host "Installed agy-lazy $Version to $binDest"

  # In-place live plugin update (never renames $PluginDir so Antigravity directory watchers stay unblocked).
  # Writes .antigravity-plugin\plugin.json LAST so Layer 2/3 HMR reloads cleanly once companion files are in place.
  if (-not $NoPluginUpdate -and (Test-Path -LiteralPath (Join-Path $PluginDir ".antigravity-plugin\plugin.json") -PathType Leaf)) {
    $pluginSrc = Join-Path $extractDir (Join-Path $dirName "plugin")
    if (Test-Path -LiteralPath $pluginSrc -PathType Container) {
      $pluginFiles = @(
        "assets\logo.svg",
        "rules\AGENTS.md",
        "mcp_config.json",
        "hooks.json",
        "scripts\agy-lazy-mcp.mjs",
        "scripts\agy-lazy-hmr.mjs",
        "scripts\agy-lazy-session-hook.mjs",
        ".antigravity-plugin\plugin.json"
      )
      foreach ($relFile in $pluginFiles) {
        $srcFile = Join-Path $pluginSrc $relFile
        if (Test-Path -LiteralPath $srcFile -PathType Leaf) {
          $dstFile = Join-Path $PluginDir $relFile
          $dstParent = Split-Path -Parent $dstFile
          if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
            New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
          }
          $tmpPluginFile = Join-Path $dstParent (".agy-lazy-upd-" + [System.Guid]::NewGuid().ToString("N"))
          try {
            Copy-Item -LiteralPath $srcFile -Destination $tmpPluginFile -Force
            Move-Item -LiteralPath $tmpPluginFile -Destination $dstFile -Force
          }
          catch {
            if (Test-Path -LiteralPath $tmpPluginFile -PathType Leaf) {
              Remove-Item -LiteralPath $tmpPluginFile -Force -ErrorAction SilentlyContinue
            }
            throw
          }
        }
      }
      Write-Host "Updated Antigravity plugin in-place at $PluginDir ($Version); running HMR will hot-reload automatically."
    }
  }

  $normalizedInstallDir = $InstallDir.Trim().Trim('"').Replace('/', '\').TrimEnd('\')
  $pathEntries = @($env:PATH -split ';' | ForEach-Object {
    $_.Trim().Trim('"').Replace('/', '\').TrimEnd('\')
  } | Where-Object { $_ -ne "" })
  if ($pathEntries -notcontains $normalizedInstallDir) {
    Write-Warning "Add '$InstallDir' to your PATH to invoke agy-lazy directly."
  }
}
finally {
  if (Test-Path -LiteralPath $tempDir) {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
