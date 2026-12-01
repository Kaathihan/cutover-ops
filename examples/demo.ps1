$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoDir = Split-Path -Parent $ScriptDir
$Cli = Join-Path $RepoDir ".venv\Scripts\cutover-ops.exe"
if (-not (Test-Path $Cli)) {
    $Cli = "cutover-ops"
}

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cutover-ops-demo-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

try {
    Write-Host "Running cutover-ops demo in $WorkDir..."
    $PlanJson = Join-Path $WorkDir "plan.json"
    $BaselineJson = Join-Path $WorkDir "baseline.json"
    & $Cli init-plan --out $PlanJson --client "Acme Corp" --ticket "CHG-2026-0412"
    & $Cli record --plan $PlanJson --out $BaselineJson
    & $Cli verify `
        --plan $PlanJson `
        --baseline $BaselineJson `
        --md (Join-Path $WorkDir "signoff.md") `
        --json (Join-Path $WorkDir "result.json")

    Write-Host ""
    Write-Host "Generated files in ${WorkDir}:"
    Get-ChildItem $WorkDir | Format-Table Name, Length
} finally {
    Remove-Item -Path $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}
