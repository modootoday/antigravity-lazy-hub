#Requires -Version 5.1
[CmdletBinding()]
param(
  [string]$Version = "1.1.3",
  [string]$InstallDir = "",
  [string]$PluginDir = "",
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

$effectiveHome = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
  $env:USERPROFILE
} elseif (-not [string]::IsNullOrWhiteSpace($HOME)) {
  $HOME
} else {
  [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
  $effectiveLocalAppData = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    $env:LOCALAPPDATA
  } elseif (-not [string]::IsNullOrWhiteSpace($effectiveHome)) {
    Join-Path $effectiveHome "AppData\Local"
  } else {
    throw "LOCALAPPDATA and user profile directory are empty; pass -InstallDir explicitly."
  }
  $InstallDir = Join-Path $effectiveLocalAppData "Programs\agy-lazy\bin"
}

if ([string]::IsNullOrWhiteSpace($PluginDir)) {
  if ([string]::IsNullOrWhiteSpace($effectiveHome)) {
    if (-not $NoPluginUpdate) {
      throw "USERPROFILE and HOME are empty; pass -PluginDir or -NoPluginUpdate explicitly."
    }
    $PluginDir = ""
  } else {
    $PluginDir = Join-Path $effectiveHome ".gemini\config\plugins\agy-lazy"
  }
}

$target = $null
try {
  $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
  switch ($osArch) {
    ([System.Runtime.InteropServices.Architecture]::X64) { $target = "x86_64-pc-windows-msvc" }
    ([System.Runtime.InteropServices.Architecture]::Arm64) { $target = "aarch64-pc-windows-msvc" }
  }
}
catch {
  $target = $null
}
if ([string]::IsNullOrWhiteSpace($target)) {
  $envArch = if (-not [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITEW6432)) {
    $env:PROCESSOR_ARCHITEW6432
  } else {
    $env:PROCESSOR_ARCHITECTURE
  }
  $archName = if (-not [string]::IsNullOrWhiteSpace($envArch)) {
    $envArch.Trim().ToUpperInvariant()
  } else {
    ""
  }
  switch ($archName) {
    { $_ -eq "X64" -or $_ -eq "AMD64" } { $target = "x86_64-pc-windows-msvc" }
    { $_ -eq "ARM64" } { $target = "aarch64-pc-windows-msvc" }
    default {
      throw "Unsupported Windows architecture '$archName'. Supported architectures: X64 (x86_64-pc-windows-msvc), Arm64 (aarch64-pc-windows-msvc)."
    }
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

$tempDir = $null
try {
  $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-lazy-install-" + [System.Guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Path $tempDir | Out-Null

  if ($hasArchiveOverride) {
    function Resolve-OfflineFileSystemPath {
      param(
        [Parameter(Mandatory = $true)][string]$LiteralPath,
        [Parameter(Mandatory = $true)][string]$Label
      )
      $resolved = Resolve-Path -LiteralPath $LiteralPath
      if ($resolved.Provider.Name -ne "FileSystem" -or -not [System.IO.Path]::IsPathRooted($resolved.ProviderPath)) {
        throw "Offline $Label must resolve to an absolute FileSystem path: '$LiteralPath'."
      }
      return $resolved.ProviderPath
    }
    $archiveFile = Resolve-OfflineFileSystemPath -LiteralPath $ArchivePath -Label "-ArchivePath"
    $sumsFile = Resolve-OfflineFileSystemPath -LiteralPath $Sha256SumsPath -Label "-Sha256SumsPath"
    Write-Host "Using offline archive $archiveFile..."
  } else {
    function Invoke-HttpsDownload {
      param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [string]$ProxyUrl = "",
        [int]$TimeoutSec = 120,
        [int]$MaxRetries = 2,
        [int64]$MaxBytes = 268435456
      )
      $currentUri = $Uri
      $maxRedirects = 10
      $retryAttempt = 0
      for ($hop = 0; $hop -le $maxRedirects; ) {
        $parsed = [Uri]$currentUri
        if ($parsed.Scheme -ne "https") {
          throw "Refusing non-HTTPS download URL: '$currentUri'"
        }
        if (-not [string]::IsNullOrEmpty($parsed.UserInfo)) {
          throw "Refusing download URL containing embedded credentials: '$currentUri'"
        }
        $req = [System.Net.HttpWebRequest]::Create($currentUri)
        $req.Method = "GET"
        $req.AllowAutoRedirect = $false
        $req.Timeout = $TimeoutSec * 1000
        $req.ReadWriteTimeout = $TimeoutSec * 1000
        $req.UserAgent = "agy-lazy-installer/$Version"
        if (-not [string]::IsNullOrWhiteSpace($ProxyUrl)) {
          $parsedProxyUri = [Uri]$ProxyUrl
          if (-not [string]::IsNullOrEmpty($parsedProxyUri.UserInfo)) {
            $colonIdx = $parsedProxyUri.UserInfo.IndexOf(':')
            if ($colonIdx -ge 0) {
              $proxyUser = [Uri]::UnescapeDataString($parsedProxyUri.UserInfo.Substring(0, $colonIdx))
              $proxyPass = [Uri]::UnescapeDataString($parsedProxyUri.UserInfo.Substring($colonIdx + 1))
            } else {
              $proxyUser = [Uri]::UnescapeDataString($parsedProxyUri.UserInfo)
              $proxyPass = ""
            }
            $proxyBuilder = [System.UriBuilder]::new($parsedProxyUri)
            $proxyBuilder.UserName = ""
            $proxyBuilder.Password = ""
            $proxy = [System.Net.WebProxy]::new($proxyBuilder.Uri)
            $proxy.Credentials = [System.Net.NetworkCredential]::new($proxyUser, $proxyPass)
            $req.Proxy = $proxy
          } else {
            $req.Proxy = [System.Net.WebProxy]::new($parsedProxyUri)
          }
        }
        $resp = $null
        $shouldRetry = $false
        $retryDelayMs = 0
        $nextUriStr = $null
        try {
          $webEx = $null
          $ex = $null
          try {
            $resp = $req.GetResponse()
          }
          catch {
            $webEx = $_
            $ex = if ($_.Exception -is [System.Net.WebException]) {
              $_.Exception
            } elseif ($null -ne $_.Exception.InnerException -and $_.Exception.InnerException -is [System.Net.WebException]) {
              $_.Exception.InnerException
            } else {
              $null
            }
            if ($null -ne $ex -and $null -ne $ex.Response) {
              $resp = $ex.Response
            } else {
              throw
            }
          }
          if (-not $shouldRetry -and $null -ne $resp) {
            $status = [int]$resp.StatusCode
            if ($status -ge 200 -and $status -le 299) {
              if ($resp.ContentLength -gt $MaxBytes) {
                throw "Download exceeded maximum allowed size ($MaxBytes bytes): '$currentUri'"
              }
              $inStream = $resp.GetResponseStream()
              try {
                $outStream = [System.IO.File]::Create($OutFile)
                try {
                  $buffer = New-Object byte[] 65536
                  [int64]$totalBytes = 0
                  while ($true) {
                    $read = $inStream.Read($buffer, 0, $buffer.Length)
                    if ($read -le 0) {
                      break
                    }
                    $totalBytes += $read
                    if ($totalBytes -gt $MaxBytes) {
                      throw "Download exceeded maximum allowed size ($MaxBytes bytes): '$currentUri'"
                    }
                    $outStream.Write($buffer, 0, $read)
                  }
                }
                finally {
                  $outStream.Dispose()
                }
              }
              catch {
                if (Test-Path -LiteralPath $OutFile -PathType Leaf) {
                  Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
                }
                throw
              }
              finally {
                $inStream.Dispose()
              }
              return
            }
            if (($status -eq 429 -or ($status -ge 500 -and $status -le 599)) -and $retryAttempt -lt $MaxRetries) {
              $retryDelayMs = [int](250 * [Math]::Pow(2, $retryAttempt))
              if ($status -eq 429 -and $null -ne $resp.Headers) {
                $retryAfterRaw = $null
                if ($resp.Headers.PSObject.Methods["Get"]) {
                  $retryAfterRaw = $resp.Headers.Get("Retry-After")
                }
                if (-not [string]::IsNullOrWhiteSpace($retryAfterRaw)) {
                  $trimmedRetry = $retryAfterRaw.Trim()
                  [int64]$retrySec = 0
                  [DateTimeOffset]$retryDate = [DateTimeOffset]::MinValue
                  if ([int64]::TryParse($trimmedRetry, [ref]$retrySec) -and $retrySec -ge 0) {
                    $retryDelayMs = [int][Math]::Min($retrySec * 1000, 30000)
                  } elseif ([DateTimeOffset]::TryParse($trimmedRetry, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$retryDate)) {
                    $diffMs = [int64][Math]::Ceiling(($retryDate - [DateTimeOffset]::UtcNow).TotalMilliseconds)
                    $retryDelayMs = [int][Math]::Min([Math]::Max([int64]0, $diffMs), 30000)
                  }
                }
              }
              $shouldRetry = $true
            } elseif ($status -notin @(301, 302, 303, 307, 308)) {
              if ($null -ne $ex) {
                throw $ex
              }
              if ($null -ne $webEx) {
                throw $webEx.Exception
              }
              throw "HTTP $status downloading '$currentUri'"
            } else {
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
              if (-not [string]::IsNullOrEmpty($nextUri.UserInfo)) {
                throw "Refusing redirect containing embedded credentials: '$($nextUri.AbsoluteUri)'"
              }
              $nextUriStr = $nextUri.AbsoluteUri
            }
          }
        }
        finally {
          if ($null -ne $resp) {
            $resp.Dispose()
          }
        }
        if ($shouldRetry) {
          Start-Sleep -Milliseconds $retryDelayMs
          $retryAttempt++
          continue
        }
        $currentUri = $nextUriStr
        $hop++
      }
      throw "Exceeded maximum redirect limit ($maxRedirects) downloading '$Uri'"
    }

    $archiveFile = Join-Path $tempDir $archive
    $sumsFile = Join-Path $tempDir "SHA256SUMS"
    Write-Host "Downloading $archive..."
    Invoke-HttpsDownload -Uri "$baseUrl/$archive" -OutFile $archiveFile -ProxyUrl $effectiveProxy -MaxBytes 268435456
    Invoke-HttpsDownload -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsFile -ProxyUrl $effectiveProxy -MaxBytes 1048576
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

  $sha256 = [System.Security.Cryptography.SHA256]::Create()
  try {
    $archiveStream = [System.IO.File]::OpenRead($archiveFile)
    try {
      $actual = ([System.BitConverter]::ToString($sha256.ComputeHash($archiveStream))).Replace("-", "").ToLowerInvariant()
    }
    finally {
      $archiveStream.Dispose()
    }
  }
  finally {
    $sha256.Dispose()
  }
  if ($actual -ne $expected) {
    throw "SHA-256 verification failed for '$archive': expected $expected, got $actual."
  }

  # Inspect zip entries before extraction to reject Zip Slip, rooted/drive/ADS paths,
  # control characters, and symlink/reparse-point entries.
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [System.IO.Compression.ZipFile]::OpenRead($archiveFile)
  try {
    foreach ($entry in $zip.Entries) {
      $entryName = $entry.FullName
      if ($entryName -match '[\x00-\x1f\x7f-\x9f]') {
        throw "Archive '$archive' contains control characters in entry '$entryName'."
      }
      if ($entryName -match '^[\\/]' -or $entryName -match '^[A-Za-z]:' -or $entryName -match ':') {
        throw "Archive '$archive' contains unsafe rooted/drive/ADS entry '$entryName'."
      }
      $normEntry = $entryName -replace '\\', '/'
      if ($normEntry -match '(^|/)\.\.(/|$)') {
        throw "Archive '$archive' contains path traversal entry '$entryName'."
      }
      $unixMode = ($entry.ExternalAttributes -shr 16) -band 0xF000
      if ($unixMode -eq 0xA000) {
        throw "Archive '$archive' contains forbidden symlink entry '$entryName'."
      }
      if (($entry.ExternalAttributes -band 0x400) -ne 0) {
        throw "Archive '$archive' contains forbidden reparse point entry '$entryName'."
      }
    }
  }
  finally {
    $zip.Dispose()
  }

  $extractDir = Join-Path $tempDir "extract"
  [System.IO.Compression.ZipFile]::ExtractToDirectory($archiveFile, $extractDir)

  $binParent = Join-Path $extractDir $dirName
  $binSrc = Join-Path $binParent "agy-lazy.exe"
  $binParentItem = Get-Item -LiteralPath $binParent -Force -ErrorAction SilentlyContinue
  if ($null -eq $binParentItem -or -not $binParentItem.PSIsContainer -or (($binParentItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
    throw "Archive '$archive' extracted directory '$dirName' is missing or a reparse point."
  }
  $binSrcItem = Get-Item -LiteralPath $binSrc -Force -ErrorAction SilentlyContinue
  if ($null -eq $binSrcItem -or $binSrcItem.PSIsContainer -or (($binSrcItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
    throw "Archive '$archive' did not contain expected regular file '$dirName\agy-lazy.exe'."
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
  if (-not $NoPluginUpdate -and -not [string]::IsNullOrWhiteSpace($PluginDir) -and (Test-Path -LiteralPath (Join-Path $PluginDir ".antigravity-plugin\plugin.json") -PathType Leaf)) {
    $pluginRootItem = Get-Item -LiteralPath $PluginDir -Force -ErrorAction SilentlyContinue
    if ($null -ne $pluginRootItem -and (($pluginRootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
      throw "Refusing to update plugin directory that is a symlink/reparse point: '$PluginDir'"
    }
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
      $appliedBackups = New-Object System.Collections.Generic.List[object]
      try {
        foreach ($relFile in $pluginFiles) {
          $srcFile = Join-Path $pluginSrc $relFile
          if (-not (Test-Path -LiteralPath $srcFile -PathType Leaf)) {
            continue
          }
          $srcItem = Get-Item -LiteralPath $srcFile -Force -ErrorAction SilentlyContinue
          if ($null -eq $srcItem -or $srcItem.PSIsContainer -or (($srcItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw "Refusing reparse-point plugin source file: '$srcFile'"
          }
          $dstFile = Join-Path $PluginDir $relFile
          $dstParent = Split-Path -Parent $dstFile
          if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
            New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
          }
          $dstParentItem = Get-Item -LiteralPath $dstParent -Force -ErrorAction SilentlyContinue
          if ($null -ne $dstParentItem -and (($dstParentItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw "Refusing to write inside symlink/reparse-point directory: '$dstParent'"
          }
          $dstItem = Get-Item -LiteralPath $dstFile -Force -ErrorAction SilentlyContinue
          if ($null -ne $dstItem -and (($dstItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw "Refusing to overwrite symlink/reparse-point plugin file: '$dstFile'"
          }
          $tmpPluginFile = Join-Path $dstParent (".agy-lazy-upd-" + [System.Guid]::NewGuid().ToString("N"))
          $bakPluginFile = $null
          $existed = $null -ne $dstItem
          try {
            Copy-Item -LiteralPath $srcFile -Destination $tmpPluginFile -Force
            if ($existed) {
              $bakPluginFile = Join-Path $dstParent (".agy-lazy-bak-" + [System.Guid]::NewGuid().ToString("N"))
              Move-Item -LiteralPath $dstFile -Destination $bakPluginFile -Force
            }
            Move-Item -LiteralPath $tmpPluginFile -Destination $dstFile -Force
            $appliedBackups.Add([pscustomobject]@{
              Dst = $dstFile
              Bak = $bakPluginFile
              Existed = $existed
            }) | Out-Null
          }
          catch {
            if ($null -ne $bakPluginFile -and (Test-Path -LiteralPath $bakPluginFile -PathType Leaf) -and -not (Test-Path -LiteralPath $dstFile -PathType Leaf)) {
              Move-Item -LiteralPath $bakPluginFile -Destination $dstFile -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath $tmpPluginFile -PathType Leaf) {
              Remove-Item -LiteralPath $tmpPluginFile -Force -ErrorAction SilentlyContinue
            }
            throw
          }
        }
      }
      catch {
        for ($i = $appliedBackups.Count - 1; $i -ge 0; $i--) {
          $entry = $appliedBackups[$i]
          if ($entry.Existed -and $null -ne $entry.Bak -and (Test-Path -LiteralPath $entry.Bak -PathType Leaf)) {
            if (Test-Path -LiteralPath $entry.Dst -PathType Leaf) {
              Remove-Item -LiteralPath $entry.Dst -Force -ErrorAction SilentlyContinue
            }
            Move-Item -LiteralPath $entry.Bak -Destination $entry.Dst -Force -ErrorAction SilentlyContinue
          } elseif (-not $entry.Existed -and (Test-Path -LiteralPath $entry.Dst -PathType Leaf)) {
            Remove-Item -LiteralPath $entry.Dst -Force -ErrorAction SilentlyContinue
          }
        }
        throw
      }
      foreach ($entry in $appliedBackups) {
        if ($null -ne $entry.Bak -and (Test-Path -LiteralPath $entry.Bak -PathType Leaf)) {
          Remove-Item -LiteralPath $entry.Bak -Force -ErrorAction SilentlyContinue
        }
      }
      Write-Host "Updated Antigravity plugin in-place at $PluginDir ($Version); running HMR will hot-reload automatically."
    }
  }

  $normalizedInstallDir = $InstallDir.Trim().Trim('"').Replace('/', '\').TrimEnd('\')
  if ($AddToPath) {
    $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    if ($null -eq $envKey) {
      throw "Failed to open HKCU\Environment for writing."
    }
    $pathUpdated = $false
    try {
      $userPathRaw = [string]$envKey.GetValue(
        "Path",
        "",
        [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
      )
      $userEntries = @()
      if (-not [string]::IsNullOrEmpty($userPathRaw)) {
        $userEntries = @($userPathRaw -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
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
        $envKey.SetValue(
          "Path",
          $newUserPath,
          [Microsoft.Win32.RegistryValueKind]::ExpandString
        )
        $pathUpdated = $true
        Write-Host "Added '$InstallDir' to User PATH."
      }
    }
    finally {
      $envKey.Close()
    }
    if ($pathUpdated) {
      try {
        if (-not ("AgyLazy.NativeMethods" -as [type])) {
          Add-Type -Namespace "AgyLazy" -Name "NativeMethods" -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(
  IntPtr hWnd,
  uint Msg,
  UIntPtr wParam,
  string lParam,
  uint fuFlags,
  uint uTimeout,
  out UIntPtr lpdwResult);
'@
        }
        $resultPtr = [UIntPtr]::Zero
        $null = [AgyLazy.NativeMethods]::SendMessageTimeout(
          [IntPtr]0xffff,
          0x001A,
          [UIntPtr]::Zero,
          "Environment",
          0x0002,
          5000,
          [ref]$resultPtr
        )
      }
      catch {
        # Ignore broadcast failure in restricted environments.
      }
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
  if (-not [string]::IsNullOrWhiteSpace($tempDir) -and (Test-Path -LiteralPath $tempDir)) {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
