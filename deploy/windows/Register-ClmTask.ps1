<#
.SYNOPSIS
    Registers a Windows Scheduled Task that runs CLM twice daily.

.DESCRIPTION
    The Windows equivalent of the systemd timer. Runs as SYSTEM so it can write
    to the machine certificate store and protected paths. Point -ConfigPath at
    your clm-config.yaml. Assumes Python and the `clm` package are installed
    (e.g. `pip install clm-automation`).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Register-ClmTask.ps1 `
        -ConfigPath 'C:\clm\clm-config.yaml'
#>
param(
    [string]$ConfigPath = 'C:\clm\clm-config.yaml',
    [string]$PythonExe  = 'python',
    [string]$TaskName   = 'CLM Certificate Automation'
)

$ErrorActionPreference = 'Stop'

# Randomize start within an hour so a fleet doesn't hammer the CA at once.
$action = New-ScheduledTaskAction -Execute $PythonExe `
    -Argument "-m clm --config `"$ConfigPath`" run"

$triggerMorning = New-ScheduledTaskTrigger -Daily -At 3:00AM
$triggerEvening = New-ScheduledTaskTrigger -Daily -At 3:00PM
$triggerMorning.RandomDelay = 'PT1H'
$triggerEvening.RandomDelay = 'PT1H'

$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopOnIdleEnd `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 10)

Register-ScheduledTask -TaskName $TaskName -Action $action `
    -Trigger $triggerMorning, $triggerEvening -Principal $principal `
    -Settings $settings -Force

Write-Host "Registered scheduled task '$TaskName'."
