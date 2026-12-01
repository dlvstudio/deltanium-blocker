<#
.SYNOPSIS
  Like New-BlockerDatabase.ps1, for when the MySQL root password is not at hand: stores the Blocker's connection
  string now and writes the SQL that creates its database and user, for someone signed in to MySQL to run.

.DESCRIPTION
  Run as Administrator on the IIS server that hosts the Blocker site.
  1. Generates a random password for the Blocker's MySQL user, in memory (never displayed).
  2. Stores the connection string as ConnectionStrings__Default (DPAPI, LocalMachine) in
     %ProgramData%\Deltanium\<Site>\env.dpapi.json, keeping the other settings (backup kept beside it).
  3. Appends CREATE DATABASE / CREATE USER / GRANT statements to -SqlFile, readable by Administrators only.
     That file holds the password: run it as a MySQL admin (Workbench: File > Run SQL Script, or
     mysql -u root -p < file), then delete it.
  Refuses when the site already has a connection string, so it never replaces a working one.

.EXAMPLE
  .\Prepare-BlockerDatabase.ps1 -Site testnet-blocker-2.deltanium.com -Database deltanium_blocker2_testnet -User deltanium_tblocker2 -SqlFile C:\deploy-staging\blocker2.sql
#>
#requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $true)] [string] $Site,
    [Parameter(Mandatory = $true)] [ValidatePattern('^[a-z0-9_]{1,64}$')] [string] $Database,
    [Parameter(Mandatory = $true)] [ValidatePattern('^[a-z0-9_]{1,32}$')] [string] $User,
    [Parameter(Mandatory = $true)] [string] $SqlFile,
    [string] $DbHost = "127.0.0.1",
    [int] $Port = 3306
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Security
$dir = Join-Path $env:ProgramData "Deltanium\$Site"
if (-not (Test-Path $dir)) { throw "No settings folder for $Site ($dir): create the site first." }
$secretsPath = Join-Path $dir "env.dpapi.json"
$map = [ordered]@{}
if (Test-Path $secretsPath) {
    $existing = Get-Content $secretsPath -Raw | ConvertFrom-Json
    foreach ($p in $existing.PSObject.Properties) { $map[$p.Name] = $p.Value }
}
if ($map.Contains("ConnectionStrings__Default")) { throw "$Site already has a connection string; nothing changed." }

$chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 40
$rng.GetBytes($bytes); $rng.Dispose()
$pw = -join ($bytes | % { $chars[$_ % $chars.Length] })

# SQL first: if the file cannot be written, the settings stay as they were.
$new = -not (Test-Path $SqlFile)
# No BOM (PowerShell 4's UTF8 adds one, and MySQL Workbench rejects it).
[IO.File]::AppendAllText($SqlFile, @"
CREATE DATABASE ``$Database`` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER '$User'@'localhost' IDENTIFIED BY '$pw';
CREATE USER '$User'@'127.0.0.1' IDENTIFIED BY '$pw';
GRANT ALL PRIVILEGES ON ``$Database``.* TO '$User'@'localhost';
GRANT ALL PRIVILEGES ON ``$Database``.* TO '$User'@'127.0.0.1';
FLUSH PRIVILEGES;

"@, (New-Object Text.UTF8Encoding $false))
if ($new) { icacls $SqlFile /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" | Out-Null }

$b = [Text.Encoding]::UTF8.GetBytes("Server=$DbHost;Port=$Port;Database=$Database;User=$User;Password=$pw;")
$pw = $null
$map["ConnectionStrings__Default"] = "dpapi:" + [Convert]::ToBase64String(
    [Security.Cryptography.ProtectedData]::Protect($b, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine))
if (Test-Path $secretsPath) { Copy-Item $secretsPath "$secretsPath.bak-$(Get-Date -Format yyyyMMddHHmmss)" }
($map | ConvertTo-Json -Depth 4) | Set-Content -Path $secretsPath -Encoding UTF8
Write-Host "OK: $Site connection string stored (DPAPI); SQL for $Database / $User appended to $SqlFile. No password was displayed."
