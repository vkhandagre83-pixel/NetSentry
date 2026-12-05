$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
& "$root\.venv\Scripts\python.exe" "$root\tools_verify_prevention.py" *>&1 |
    Tee-Object -FilePath "$root\logs\prevention_verify_run.log"
exit $LASTEXITCODE
