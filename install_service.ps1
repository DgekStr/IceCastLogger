$ErrorActionPreference = 'Stop'
$dir = 'E:\_Project\discovery-fm\icecast'
$py = 'C:\Users\DgekStr\AppData\Local\Python\bin\python.exe'
if (-not (Test-Path $py)) { $py = 'python' }

$action = New-ScheduledTaskAction -Execute $py -Argument 'web.py' -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName 'DiscoveryFM-IcecastStats' -Action $action -Trigger $trigger -Settings $settings -Description 'Статистика слушателей Icecast (DiscoveryFM)' -Force | Out-Null
Start-ScheduledTask -TaskName 'DiscoveryFM-IcecastStats'
Write-Output ('registered and started: ' + (Get-ScheduledTask -TaskName 'DiscoveryFM-IcecastStats').State)