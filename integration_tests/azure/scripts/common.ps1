# Prepended by gwim-it.ps1 to every Windows script, after "param([string]$Config)".
# $Config is base64 JSON: containerUrl, sas, password, dcIp and webIp.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
trap {
    Write-Output "FAILED: $_"
    Write-Output $_.ScriptStackTrace
    exit 1
}

$cfg = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Config)) | ConvertFrom-Json
$work = 'C:\gwim'
$null = New-Item -ItemType Directory -Force "$work\logs"

function Get-Blob([string]$Name) {
    $path = Join-Path $work (Split-Path $Name -Leaf)
    # Windows can hold a program's file for a moment after the program ends.
    Wait-Until "the download of $Name" -Seconds 60 {
        Invoke-WebRequest -UseBasicParsing -Uri "$($cfg.containerUrl)/${Name}?$($cfg.sas)" -OutFile $path
        $true
    }
    $path
}

function Send-Blob([string]$Path, [string]$Name) {
    $null = Invoke-WebRequest -UseBasicParsing -Method Put -InFile $Path -ContentType 'application/octet-stream' `
        -Headers @{ 'x-ms-blob-type' = 'BlockBlob' } -Uri "$($cfg.containerUrl)/${Name}?$($cfg.sas)"
}

# Repeats a script block until it returns something truthy.
function Wait-Until([string]$What, [scriptblock]$Test, [int]$Seconds = 600) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    $last = ''
    while ((Get-Date) -lt $deadline) {
        try { if (& $Test) { return } } catch { $last = $_ }
        Start-Sleep -Seconds 3
    }
    throw "timed out waiting for $What. $last"
}

$labPassword = ConvertTo-SecureString $cfg.password -AsPlainText -Force
$lab = Get-Content -Raw (Get-Blob 'directory.json') | ConvertFrom-Json
$dcFqdn = "dc01.$($lab.domain)"
$webFqdn = "web01.$($lab.domain)"
$domainDN = ($lab.domain.Split('.') | ForEach-Object { "DC=$_" }) -join ','
$usersDN = "OU=$($lab.usersOU),$domainDN"

# Runs a command line as a domain account, in a batch logon of its own. That
# logon holds the account's real Kerberos credentials, which is what gwim uses.
function Start-AsDomainUser([string]$Name, [string]$Sam, [string]$CommandLine) {
    $account = "$($lab.netbios)\$Sam"
    # Members of this built-in group may log on as a batch job.
    if (-not (Get-LocalGroupMember 'Performance Log Users' | Where-Object Name -eq $account)) {
        Add-LocalGroupMember 'Performance Log Users' -Member $account
    }
    $cmd = "$work\$Name.cmd"
    $exit = "$work\logs\$Name.exit"
    Remove-Item $exit -ErrorAction SilentlyContinue
    Set-Content -Encoding Ascii $cmd @(
        '@echo off'
        "cd /d $work"
        "$CommandLine > `"$work\logs\$Name.log`" 2>&1"
        # Redirection first: "echo 0> file" would redirect handle 0 instead.
        "> `"$exit`" echo %ERRORLEVEL%"
    )
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/c $cmd"
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero)
    $null = Register-ScheduledTask -Force -TaskName $Name -Action $action -Settings $settings `
        -User $account -Password $cfg.password
    Start-ScheduledTask -TaskName $Name
}
