# Cross-platform local launcher for Windows PowerShell (auto-detects Docker Desktop or Podman Desktop).
$ErrorActionPreference = "Stop"
$ComposeFile = Join-Path $PSScriptRoot "compose.local.yml"

if (Get-Command docker -ErrorAction SilentlyContinue) {
  Write-Host "Starting MCP Gateway via docker compose on http://127.0.0.1:8080 ..."
  docker compose -f $ComposeFile up --build @args
} elseif (Get-Command podman -ErrorAction SilentlyContinue) {
  Write-Host "Starting MCP Gateway via podman compose on http://127.0.0.1:8080 ..."
  podman compose -f $ComposeFile up --build @args
} else {
  Write-Error "Neither Docker nor Podman was found on PATH. Install Docker Desktop or Podman Desktop."
  exit 1
}
