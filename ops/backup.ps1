param([string]$BackupDirectory = (Join-Path (Split-Path $PSScriptRoot -Parent) "backups"))
$ErrorActionPreference = "Stop"
$repoRoot = Split-Path $PSScriptRoot -Parent
Push-Location $repoRoot
try {
  New-Item -ItemType Directory -Force -Path $BackupDirectory | Out-Null
  $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
  $dbFile = Join-Path $BackupDirectory "ascentintegrity-db-$stamp.dump"
  $evidenceFile = "ascentintegrity-evidence-$stamp.tar.gz"
  $dbCommand = "docker compose exec -T db pg_dump -U ascent -d ascentintegrity -Fc > `"$dbFile`""
  cmd.exe /c $dbCommand
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path $dbFile) -or (Get-Item $dbFile).Length -eq 0) { throw "Database backup failed." }
  $apiContainer = (docker compose ps -q api).Trim()
  if (-not $apiContainer) { throw "API container is not running; evidence volume cannot be backed up." }
  $backupPath = (Resolve-Path $BackupDirectory).Path
  docker run --rm --volumes-from $apiContainer --mount "type=bind,source=$backupPath,target=/backup" alpine:3.20 sh -c "tar -czf /backup/$evidenceFile -C /app/private_storage ."
  if ($LASTEXITCODE -ne 0) { throw "Evidence backup failed." }
  Write-Host "Database: $dbFile"
  Write-Host "Evidence: $(Join-Path $BackupDirectory $evidenceFile)"
  Write-Host "Copy both files to a separate encrypted drive and test restoration periodically."
} finally { Pop-Location }
