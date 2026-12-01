$ErrorActionPreference = "Stop"

$OutDir = Join-Path $env:TEMP "blue-kql-hunt-demo"
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Path $OutDir | Out-Null

& .venv\Scripts\blue-kql-hunt.exe init-sample --out-dir (Join-Path $OutDir "sample")
& .venv\Scripts\blue-kql-hunt.exe hunt `
  --logs (Join-Path $OutDir "sample\logs.json") `
  --md (Join-Path $OutDir "sample-hunt-report.md") `
  --json (Join-Path $OutDir "sample-hunt-report.json")

Write-Host ""
Write-Host "Demo outputs written to: $OutDir"
