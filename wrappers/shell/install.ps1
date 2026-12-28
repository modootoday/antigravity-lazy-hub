#Requires -Version 5.1
[CmdletBinding()]
param(
  [string]$Version = "1.0.0-rc.1",
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\agy-lazy\bin"),
  [string]$PluginDir = (Join-Path $HOME ".gemini\config\plugins\agy-lazy"),
  [string]$BaseUrl = "",
  [string]$ArchivePath = "",
  [string]$Sha256SumsPath = "",
  [string]$Proxy = "",
  [switch]$AddToPath,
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
switch ($arch) {
  ([System.Runtime.InteropServices.Architecture]::X64) { $target = "x86_64-pc-windows-msvc" }
  ([System.Runtime.InteropServices.Architecture]::Arm64) { $target = "aarch64-pc-windows-msvc" }
  default {
    throw "Unsupported Windows architecture '$arch'. Supported architectures: X64 (x86_64-pc-windows-msvc), Arm64 (aarch64-pc-windows-msvc)."
  }
}

$repo = "modootoday/antigravity-lazy-hub"
$defaultBaseUrl = "https://github.com/$repo/releases/download"
$effectiveBaseRoot = if ([string]::IsNullOrWhiteSpace($BaseUrl)) {
  $defaultBaseUrl
} else {
  $BaseUrl.Trim().TrimEnd('/')
}

$parsedBaseUri = $null
if (-not [System.Uri]::TryCreate($effectiveBaseRoot, [System.UriKind]::Absolute, [ref]$parsedBaseUri)) {
  throw "Invalid -BaseUrl '$BaseUrl'. Expected an absolute https:// URL."
}
if ($parsedBaseUri.Scheme -ne "https") {
  throw "Refusing non-HTTPS -BaseUrl '$BaseUrl'. Only https:// URLs are allowed."
}
if (-not [string]::IsNullOrEmpty($parsedBaseUri.UserInfo)) {
  throw "Refusing -BaseUrl '$BaseUrl' containing credentials."
}
if (-not [string]::IsNullOrEmpty($parsedBaseUri.Fragment)) {
  throw "Refusing -BaseUrl '$BaseUrl' containing URL fragments."
}
if (-not [string]::IsNullOrEmpty($parsedBaseUri.Query)) {
  throw "Refusing -BaseUrl '$BaseUrl' containing query parameters."
}

$hasArchiveOverride = -not [string]::IsNullOrWhiteSpace($ArchivePath)
$hasSumsOverride = -not [string]::IsNullOrWhiteSpace($Sha256SumsPath)
if ($hasArchiveOverride -xor $hasSumsOverride) {
  throw "Both -ArchivePath and -Sha256SumsPath must be provided together for offline installation."
}
if ($hasArchiveOverride) {
  if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) {
    throw "Offline -ArchivePath not found or is not a file: '$ArchivePath'."
  }
  if (-not (Test-Path -LiteralPath $Sha256SumsPath -PathType Leaf)) {
    throw "Offline -Sha256SumsPath not found or is not a file: '$Sha256SumsPath'."
  }
}

$effectiveProxy = if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
  $Proxy.Trim()
} elseif (-not [string]::IsNullOrWhiteSpace($env:HTTPS_PROXY)) {
  $env:HTTPS_PROXY.Trim()
} elseif (-not [string]::IsNullOrWhiteSpace($env:HTTP_PROXY)) {
  $env:HTTP_PROXY.Trim()
} else {
  ""
}
if (-not [string]::IsNullOrWhiteSpace($effectiveProxy)) {
  $parsedProxyUri = $null
  if (-not [System.Uri]::TryCreate($effectiveProxy, [System.UriKind]::Absolute, [ref]$parsedProxyUri) -or ($parsedProxyUri.Scheme -ne "http" -and $parsedProxyUri.Scheme -ne "https")) {
    throw "Invalid proxy URL '$effectiveProxy'. Expected http:// or https:// URL."
  }
}

$tag = "v$Version"
$dirName = "agy-lazy-$tag-$target"
$archive = "$dirName.zip"
$baseUrl = "$effectiveBaseRoot/$tag"

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-lazy-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir | Out-Null

try {
  if ($hasArchiveOverride) {
    $archiveFile = $ArchivePath
    $sumsFile = $Sha256SumsPath
    Write-Host "Using offline archive $archiveFile..."
  } else {
    function Invoke-HttpsDownload {
      param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [hashtable]$BaseParams = @{}
      )
      $currentUri = $Uri
      $maxRedirects = 10
      for ($hop = 0; $hop -le $maxRedirects; $hop++) {
        $parsed = [Uri]$currentUri
        if ($parsed.Scheme -ne "https") {
          throw "Refusing non-HTTPS download URL: '$currentUri'"
        }
        $reqParams = @{}
        foreach ($k in $BaseParams.Keys) { $reqParams[$k] = $BaseParams[$k] }
        $reqParams["Uri"] = $currentUri
        $reqParams["OutFile"] = $OutFile
        $reqParams["MaximumRedirection"] = 0
        try {
          $null = Invoke-WebRequest @reqParams
          return
        }
        catch {
          $resp = $_.Exception.Response
          if ($null -eq $resp) { throw }
          $status = [int]$resp.StatusCode
          if ($status -notin @(301, 302, 303, 307, 308)) { throw }
          $location = $null
          $headers = $resp.Headers
          if ($null -ne $headers) {
            if ($headers.PSObject.Properties["Location"] -and $null -ne $headers.Location) {
              if ($headers.Location -is [System.Uri]) {
                $location = $headers.Location.OriginalString
              } else {
                $location = [string]$headers.Location
              }
            } elseif ($headers.PSObject.Methods["TryGetValues"]) {
              $vals = $null
              if ($headers.TryGetValues("Location", [ref]$vals)) {
                $location = [string]($vals | Select-Object -First 1)
              }
            } else {
              $locationRaw = $headers["Location"]
              if ($locationRaw -is [System.Collections.IEnumerable] -and -not ($locationRaw -is [string])) {
                $location = [string]($locationRaw | Select-Object -First 1)
              } else {
                $location = [string]$locationRaw
              }
            }
          }
          if ([string]::IsNullOrWhiteSpace($location)) {
            throw "Redirect response ($status) missing Location header for '$currentUri'"
          }
          $nextUri = [Uri]::new($parsed, $location)
          if ($nextUri.Scheme -ne "https") {
            throw "Refusing HTTPS downgrade redirect to '$($nextUri.AbsoluteUri)'"
          }
          $currentUri = $nextUri.AbsoluteUri
        }
      }
      throw "Exceeded maximum redirect limit ($maxRedirects) downloading '$Uri'"
    }

    $archiveFile = Join-Path $tempDir $archive
    $sumsFile = Join-Path $tempDir "SHA256SUMS"
    $webParams = @{ UseBasicParsing = $true }
    if (-not [string]::IsNullOrWhiteSpace($effectiveProxy)) {
      $webParams["Proxy"] = $effectiveProxy
    }
    Write-Host "Downloading $archive..."
    Invoke-HttpsDownload -Uri "$baseUrl/$archive" -OutFile $archiveFile -BaseParams $webParams
    Invoke-HttpsDownload -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsFile -BaseParams $webParams
  }

  $expected = $null
  foreach ($rawLine in (Get-Content -LiteralPath $sumsFile -Encoding UTF8)) {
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

  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archiveFile).Hash.ToLowerInvariant()
  if ($actual -ne $expected) {
    throw "SHA-256 verification failed for '$archive': expected $expected, got $actual."
  }

  $extractDir = Join-Path $tempDir "extract"
  Expand-Archive -LiteralPath $archiveFile -DestinationPath $extractDir -Force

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
  if ($AddToPath) {
    $userPathRaw = [Environment]::GetEnvironmentVariable("Path", "User")
    $userEntries = @()
    if (-not [string]::IsNullOrEmpty($userPathRaw)) {
      $userEntries = @($userPathRaw -split ';' | Where-Object { $_ -ne "" })
    }
    $normalizedUserEntries = @($userEntries | ForEach-Object {
      $_.Trim().Trim('"').Replace('/', '\').TrimEnd('\')
    })
    if ($normalizedUserEntries -inotcontains $normalizedInstallDir) {
      $newUserPath = if ($userEntries.Count -gt 0) {
        ($userEntries + $InstallDir) -join ';'
      } else {
        $InstallDir
      }
      [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
      Write-Host "Added '$InstallDir' to User PATH."
    }
    $currentEntries = @($env:PATH -split ';' | ForEach-Object {
      $_.Trim().Trim('"').Replace('/', '\').TrimEnd('\')
    } | Where-Object { $_ -ne "" })
    if ($currentEntries -inotcontains $normalizedInstallDir) {
      $env:PATH = if ([string]::IsNullOrEmpty($env:PATH)) { $InstallDir } else { "$($env:PATH.TrimEnd(';'));$InstallDir" }
    }
  }

  $pathEntries = @($env:PATH -split ';' | ForEach-Object {
    $_.Trim().Trim('"').Replace('/', '\').TrimEnd('\')
  } | Where-Object { $_ -ne "" })
  if ($pathEntries -inotcontains $normalizedInstallDir) {
    Write-Warning "Add '$InstallDir' to your PATH to invoke agy-lazy directly."
  }
}
finally {
  if (Test-Path -LiteralPath $tempDir) {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
