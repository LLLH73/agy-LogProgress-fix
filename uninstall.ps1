param(
    [string]$BinaryPath = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Patcher = Join-Path $ScriptDir "agy_logprogress_fix.py"

$PyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PyCmd) { $PyCmd = Get-Command python3 -ErrorAction SilentlyContinue }
if (-not $PyCmd) {
    Write-Error "Python 3 is required to run the patcher."
    exit 1
}

$ArgsList = @($Patcher, "restore")
if ($BinaryPath -ne "") {
    $ArgsList += $BinaryPath
}
if ($DryRun) {
    $ArgsList += "--dry-run"
}

& $PyCmd.Source @ArgsList
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
