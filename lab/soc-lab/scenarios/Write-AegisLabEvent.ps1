# Run from an elevated PowerShell session on a disposable Windows lab endpoint.
# This creates a benign custom Application log event only. It does not perform a logon attempt.
$source = 'AegisSOC-Lab'
$log = 'Application'
if (-not [System.Diagnostics.EventLog]::SourceExists($source)) {
    New-EventLog -LogName $log -Source $source
}
Write-EventLog -LogName $log -Source $source -EventId 9001 -EntryType Warning -Message 'Aegis-SOC controlled lab simulation event. No malicious action was executed.'
Write-Host 'Synthetic Aegis-SOC event 9001 written to the Application log.'
