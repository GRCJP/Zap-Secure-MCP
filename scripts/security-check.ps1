# Security gate for every change (Windows PowerShell 5.1+ / pwsh). Exit code 0 = clean.
#   .\scripts\security-check.ps1 [-Out security-out]
# Needs on PATH: python (a venv built only from requirements-dev.lock then requirements.lock:
# pytest ruff mypy bandit pip-audit cyclonedx-bom), gitleaks. Semgrep runs from its own venv
# (requirements-semgrep.lock; Sentinel R5-M2): set $env:SEMGREP to its semgrep.exe.
# Behind Zscaler: point pip/semgrep at the exported Zscaler root CA (REQUESTS_CA_BUNDLE /
# SSL_CERT_FILE); do not disable TLS verification.
param([string]$Out = "security-out")
$ErrorActionPreference = "Continue"
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$summary = Join-Path $Out "summary.txt"
Set-Content -Path $summary -Value ""
$script:fail = $false
function Step([string]$Name, [string[]]$Cmd) {
    $log = Join-Path $Out "$Name.log"
    Add-Content $summary "`n== $Name ==`n> $($Cmd -join ' ')"
    $exe = $Cmd[0]; $rest = @(); if ($Cmd.Length -gt 1) { $rest = $Cmd[1..($Cmd.Length - 1)] }
    & $exe @rest *> $log
    if ($LASTEXITCODE -eq 0) { $r = "PASS $Name" } else { $r = "FAIL $Name (see $log)"; $script:fail = $true }
    Add-Content $summary $r; Write-Host $r
    Get-Content $log -Tail 5 | ForEach-Object { Add-Content $summary "    $_" }
}
$semgrep = if ($env:SEMGREP) { $env:SEMGREP } else { "semgrep" }
$env:SEMGREP = $semgrep   # round 6g4: the .semgrepignore tests in the pytest step use it
Step "terms"     @("python", "tools/public_terms.py", ".", "--counts")
Step "locks"     @("python", "tools/lock_agree.py", "--installed")
Step "pip-check" @("python", "-m", "pip", "check")
Step "pytest"    @("python", "-m", "pytest", "-q", "-p", "no:cacheprovider")
Step "ruff"      @("ruff", "check", ".")
Step "mypy"      @("mypy", "zap_mcp")
Step "bandit"    @("bandit", "-q", "-r", "zap_mcp", "tools", "scripts", "-c", "pyproject.toml")
Step "semgrep"   @($semgrep, "scan", "--error", "--metrics=off", "--disable-version-check", "--config", "p/python", "--config", "p/secrets", "--config", "p/owasp-top-ten", ".")  # skip list: .semgrepignore (round 6g4)
Step "gitleaks"  @("gitleaks", "dir", ".", "--no-banner", "--redact", "--config", ".gitleaks.toml")
Step "pip-audit" @("pip-audit", "--require-hashes", "--disable-pip", "--strict", "-r", "requirements.lock")
Step "pip-audit-dev" @("pip-audit", "--require-hashes", "--disable-pip", "--strict", "-r", "requirements-dev.lock")
# Semgrep tool venv only (never shipped): advisories semgrep 1.188.0 cannot take a fix for (R5-M2).
Step "pip-audit-semgrep" @("pip-audit", "--require-hashes", "--disable-pip", "--strict", "-r", "requirements-semgrep.lock", "--ignore-vuln", "GHSA-84m7-p3x7-pcfv", "--ignore-vuln", "GHSA-w4fh-qvv9-3v23", "--ignore-vuln", "GHSA-5h93-6whr-6q8j", "--ignore-vuln", "GHSA-rwrf-2pqf-9j8j", "--ignore-vuln", "GHSA-qx49-fqc8-xw99", "--ignore-vuln", "GHSA-53pm-wgxf-c6qf")
Step "sbom"      @("cyclonedx-py", "requirements", "requirements.lock", "--of", "JSON", "-o", (Join-Path $Out "sbom.cdx.json"))
Step "sbom-zap"  @("python", "tools/zap_sbom.py", "--sbom", (Join-Path $Out "sbom.cdx.json"), "--zap-version", (Get-Content ZAP_VERSION -First 1).Trim(), "-o", (Join-Path $Out "sbom.cdx.json"))
Step "docs"      @("python", "scripts/check_docs.py")
if ($script:fail) { Add-Content $summary "SECURITY CHECK: FAILED"; Write-Host "SECURITY CHECK: FAILED"; exit 1 }
Add-Content $summary "SECURITY CHECK: CLEAN"; Write-Host "SECURITY CHECK: CLEAN"; exit 0
