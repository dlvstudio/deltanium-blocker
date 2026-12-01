<#
.SYNOPSIS
  Give a Blocker its own MySQL database and user, without any password being shown or written in plaintext.

.DESCRIPTION
  Run as Administrator on the IIS server that hosts the Blocker site. Each Blocker keeps its own chain copy, so two
  nodes must never share a database.

  1. Asks for the MySQL root password (hidden input). It is used only for this run, through a temporary
     options file that is deleted at the end, never on a command line.
  2. Creates the database (utf8mb4) and a user that can reach only that database, with a random password generated
     in memory. Refuses if the database or the user already exists.
  3. Stores the connection string as ConnectionStrings__Default (DPAPI, LocalMachine) in
     %ProgramData%\Deltanium\<Site>\env.dpapi.json, keeping the other settings in that file.
  The node creates its tables on first start.

.EXAMPLE
  .\New-BlockerDatabase.ps1 -Site blocker-2.deltanium.com -Database deltanium_blocker2 -User deltanium_blocker2
  .\New-BlockerDatabase.ps1 -Site testnet-blocker-2.deltanium.com -Database deltanium_blocker2_testnet -User deltanium_tblocker2
#>
#requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $true)] [string] $Site,
    [Parameter(Mandatory = $true)] [ValidatePattern('^[a-z0-9_]{1,64}$')] [string] $Database,
    [Parameter(Mandatory = $true)] [ValidatePattern('^[a-z0-9_]{1,32}$')] [string] $User,
    [string] $MySql = "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe",
    [string] $DbHost = "127.0.0.1",
    [int] $Port = 3306
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Security
if (-not (Test-Path $MySql)) { throw "mysql.exe not found: $MySql" }
$dir = Join-Path $env:ProgramData "Deltanium\$Site"
if (-not (Test-Path $dir)) { throw "No settings folder for $Site ($dir): create the site first." }

function Protect-Dpapi([string]$Plain) {
    $b = [Text.Encoding]::UTF8.GetBytes($Plain)
    $p = [Security.Cryptography.ProtectedData]::Protect($b, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    return "dpapi:" + [Convert]::ToBase64String($p)
}

function New-Password {
    $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 40
        $rng.GetBytes($bytes)
        return -join ($bytes | % { $chars[$_ % $chars.Length] })
    } finally { $rng.Dispose() }
}

$secure = Read-Host "MySQL root password" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
$opts = Join-Path $env:TEMP ("my-" + [Guid]::NewGuid().ToString("N") + ".cnf")
try {
    $rootPw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    # Options file readable by Administrators only, deleted in finally.
    Set-Content -Path $opts -Value "[client]`r`nuser=root`r`npassword=`"$($rootPw -replace '\\','\\' -replace '"','\"')`"`r`nhost=$DbHost`r`nport=$Port" -Encoding ASCII
    $rootPw = $null
    icacls $opts /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" | Out-Null

    function Invoke-Sql([string]$Sql) {
        $out = $Sql | & $MySql "--defaults-extra-file=$opts" --batch --skip-column-names 2>&1
        if ($LASTEXITCODE -ne 0) { throw "mysql: $($out -join ' ')" }
        return $out
    }

    if (Invoke-Sql "SHOW DATABASES LIKE '$Database';") { throw "Database $Database already exists; nothing changed." }
    if ((Invoke-Sql "SELECT COUNT(*) FROM mysql.user WHERE user = '$User';") -ne '0') { throw "MySQL user $User already exists; nothing changed." }

    $pw = New-Password
    Invoke-Sql @"
CREATE DATABASE ``$Database`` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER '$User'@'localhost' IDENTIFIED BY '$pw';
CREATE USER '$User'@'127.0.0.1' IDENTIFIED BY '$pw';
GRANT ALL PRIVILEGES ON ``$Database``.* TO '$User'@'localhost';
GRANT ALL PRIVILEGES ON ``$Database``.* TO '$User'@'127.0.0.1';
FLUSH PRIVILEGES;
"@ | Out-Null

    $secretsPath = Join-Path $dir "env.dpapi.json"
    $map = [ordered]@{}
    if (Test-Path $secretsPath) {
        Copy-Item $secretsPath "$secretsPath.bak-$(Get-Date -Format yyyyMMddHHmmss)"
        $existing = Get-Content $secretsPath -Raw | ConvertFrom-Json
        foreach ($p in $existing.PSObject.Properties) { $map[$p.Name] = $p.Value }
    }
    $map["ConnectionStrings__Default"] = Protect-Dpapi "Server=$DbHost;Port=$Port;Database=$Database;User=$User;Password=$pw;"
    $pw = $null
    ($map | ConvertTo-Json -Depth 4) | Set-Content -Path $secretsPath -Encoding UTF8
    Write-Host "OK: database $Database and user $User created; connection string stored in $secretsPath (DPAPI). No password was displayed."
}
finally {
    if (Test-Path $opts) { Remove-Item $opts -Force }
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}
