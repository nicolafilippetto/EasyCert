#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs the EasyCert agent as a Windows service.
.EXAMPLE
    .\install-windows.ps1 -Package .\easycert-agent-win-x64.exe -ServerUrl https://easycert.example.internal:8443 `
        -CaFingerprint sha256:... -Token ect_...
.NOTES
    Afterwards define the actions in agentsettings.json next to the executable, run
    "easycert-agent.exe check-config", restart the service, then approve the server in the portal.
#>
param(
    [Parameter(Mandatory)] [string] $Package,
    [Parameter(Mandatory)] [string] $ServerUrl,
    [Parameter(Mandatory)] [string] $CaFingerprint,
    [string] $Token,
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'EasyCert Agent')
)
$ErrorActionPreference = 'Stop'
$serviceName = 'EasyCertAgent'
$exe = Join-Path $InstallDir 'easycert-agent.exe'
$config = Join-Path $InstallDir 'agentsettings.json'
$state = Join-Path $env:ProgramData 'EasyCert\Agent'

function Set-AdminOnlyAcl([string] $Path) {
    # Only SYSTEM and Administrators: the configuration decides which commands run.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    Set-Acl -Path $Path -AclObject $acl
}

$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne 'Stopped') { Stop-Service $serviceName }

New-Item -ItemType Directory -Force -Path $InstallDir, $state | Out-Null
Set-AdminOnlyAcl $InstallDir
Set-AdminOnlyAcl $state
Copy-Item -Force $Package $exe

if (-not (Test-Path $config)) {
    [ordered]@{ Agent = [ordered]@{ ServerUrl = $ServerUrl; CaFingerprint = $CaFingerprint; AllowedPaths = @(); Actions = @{} } } |
        ConvertTo-Json -Depth 5 | Set-Content -Path $config -Encoding utf8
    Write-Host "Created $config: add the actions this server allows (see docs/agent.md)."
}

if ($Token) {
    & $exe enroll --token $Token --config $config
    if ($LASTEXITCODE -ne 0) { throw "Enrollment failed." }
}

if (-not $existing) {
    New-Service -Name $serviceName -BinaryPathName "`"$exe`" run" -DisplayName 'EasyCert Agent' `
        -Description 'Installs TLS certificates managed by EasyCert.' -StartupType Automatic | Out-Null
}
# Restart after failures and after a self-update (the agent exits so the new version starts).
& sc.exe failure $serviceName reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
& sc.exe failureflag $serviceName 1 | Out-Null
Start-Service $serviceName
Write-Host 'EasyCert agent installed and started. Approve it in the portal (Servers).'
