$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$outputDir = Join-Path $root "tests\fixtures\golden-decision-corpus"
$output = Join-Path $outputDir "decisions.jsonl"
$pgTemp = Join-Path ([System.IO.Path]::GetTempPath()) "axis-golden-pg.jsonl"
$mysqlTemp = Join-Path ([System.IO.Path]::GetTempPath()) "axis-golden-mysql.jsonl"
$pgAdditionsTemp = Join-Path ([System.IO.Path]::GetTempPath()) "axis-golden-pg-additions.jsonl"
$mysqlAdditionsTemp = Join-Path ([System.IO.Path]::GetTempPath()) "axis-golden-mysql-additions.jsonl"

New-Item -ItemType Directory -Force -Path $outputDir | Out-Null
Push-Location $root
try {
    cargo run --quiet --bin axis-generate-golden-pg 1> $pgTemp
    if ($LASTEXITCODE -ne 0) { throw "PG corpus generator failed with exit code $LASTEXITCODE" }
    cargo run --quiet -p protocol-mysql --bin mysql-generate-golden-corpus 1> $mysqlTemp
    if ($LASTEXITCODE -ne 0) { throw "MySQL corpus generator failed with exit code $LASTEXITCODE" }
    cargo run --quiet --bin axis-generate-golden-pg -- --additions-only 1> $pgAdditionsTemp
    if ($LASTEXITCODE -ne 0) { throw "PG corpus additions generator failed with exit code $LASTEXITCODE" }
    cargo run --quiet -p protocol-mysql --bin mysql-generate-golden-corpus -- --additions-only 1> $mysqlAdditionsTemp
    if ($LASTEXITCODE -ne 0) { throw "MySQL corpus additions generator failed with exit code $LASTEXITCODE" }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $content = (Get-Content -LiteralPath $pgTemp -Raw) +
        (Get-Content -LiteralPath $mysqlTemp -Raw) +
        (Get-Content -LiteralPath $pgAdditionsTemp -Raw) +
        (Get-Content -LiteralPath $mysqlAdditionsTemp -Raw)
    [System.IO.File]::WriteAllText($output, $content, $utf8NoBom)
} finally {
    Pop-Location
    Remove-Item -LiteralPath $pgTemp, $mysqlTemp, $pgAdditionsTemp, $mysqlAdditionsTemp -ErrorAction SilentlyContinue
}

Write-Output $output
