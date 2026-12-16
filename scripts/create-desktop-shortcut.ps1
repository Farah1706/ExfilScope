<#
.SYNOPSIS
  Creates an "ExfilScope" shortcut on the current user's desktop that runs Start-ExfilScope.cmd.

.DESCRIPTION
  Run once after setup. The shortcut points at this checkout's Start-ExfilScope.cmd, starts in
  the repository folder and uses the ExfilScope icon if one is present. It changes nothing
  else: no global configuration, no registry keys, no certificate trust. Delete the shortcut
  to undo it. Moving the repository folder requires running this script again.

.PARAMETER Destination  Folder for the shortcut (default: the current user's desktop).
#>
param([string]$Destination = [Environment]::GetFolderPath("Desktop"))

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Launcher = Join-Path $Root "Start-ExfilScope.cmd"
if (-not (Test-Path $Launcher)) { Write-Host "Start-ExfilScope.cmd was not found in $Root." -ForegroundColor Red; exit 1 }
if (-not (Test-Path $Destination)) { Write-Host "The folder $Destination does not exist." -ForegroundColor Red; exit 1 }

$Path = Join-Path $Destination "ExfilScope.lnk"
$Shell = New-Object -ComObject WScript.Shell
$Shortcut = $Shell.CreateShortcut($Path)
$Shortcut.TargetPath = $Launcher
$Shortcut.WorkingDirectory = $Root
$Shortcut.Description = "Start the local ExfilScope platform and open it in the browser"
$Icon = Join-Path $Root "webapp\static\img\exfilscope.ico"
if (Test-Path $Icon) { $Shortcut.IconLocation = $Icon }
$Shortcut.Save()
Write-Host "Created $Path" -ForegroundColor Green
Write-Host "Double-click it to start ExfilScope; press Enter in its window to stop it." -ForegroundColor Gray
