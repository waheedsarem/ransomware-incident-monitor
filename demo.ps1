param(
    [string]$Watch = 'demo-sandbox',
    [string]$Rules
)

$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
if (!(Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'Set up the project virtual environment before running the walkthrough.'
}
$watchPath = (Resolve-Path -LiteralPath $Watch).Path
$options = @('--watch', $watchPath)
if ($Rules) {
    $options += @('--rules', (Resolve-Path -LiteralPath $Rules).Path)
}
$scenarios = [ordered]@{
    'normal' = 'Watch Event history for the note. Expect Normal risk and no new incident.'
    'backup' = 'Open the Suspicious incident. Look for rapid writes and staged renames.'
    'rename-burst' = 'Open the High incident. Expand a file to see its rewrite and rename in one timeline.'
    'entropy-burst' = 'Open the High incident. Look for rapid writes and increased sample entropy.'
}

Push-Location $PSScriptRoot
try {
    Write-Host 'Open the dashboard in your browser. These examples assume the default scoring rules.'
    foreach ($scenario in $scenarios.Keys) {
        Write-Host $scenarios[$scenario]
        [void](Read-Host 'Wait for Current risk to return to Normal and any incident to close, then press Enter')
        & $python -m detector.demo $scenario @options
        if ($LASTEXITCODE -ne 0) {
            throw "The $scenario scenario exited with code $LASTEXITCODE."
        }
    }
    [void](Read-Host 'Inspect the final incident, then press Enter to finish')
} finally {
    Pop-Location
}
