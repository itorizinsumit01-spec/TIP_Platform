$ErrorActionPreference = "Continue"
$RepoDir = "c:\Users\rkous\Desktop\tip-platform"
$LogFile = Join-Path $RepoDir "data\auto_update.log"
$env:GIT_TERMINAL_PROMPT = "0"

function Write-Log($msg) {
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path $LogFile -Value "[$ts] $msg"
}

Set-Location $RepoDir

git fetch origin main --quiet
if ($LASTEXITCODE -ne 0) {
    Write-Log "ERROR: git fetch origin main failed."
    exit 1
}

$local = (git rev-parse HEAD).Trim()
$remote = (git rev-parse origin/main).Trim()

if ($local -eq $remote) {
    exit 0
}

Write-Log "Update detected: $local -> $remote"
$changed = git diff --name-only $local $remote

git pull --ff-only origin main 2>&1 | Out-File -Append -FilePath $LogFile
if ($LASTEXITCODE -ne 0) {
    Write-Log "ERROR: git pull --ff-only failed (local uncommitted changes or diverged history)."
    exit 1
}

if ($changed -match "^requirements\.txt$") {
    Write-Log "Updating Python dependencies..."
    & "$RepoDir\.venv\Scripts\python.exe" -m pip install -r requirements.txt 2>&1 | Out-File -Append -FilePath $LogFile
}

if ($changed -match "^frontend/") {
    if ($changed -match "^frontend/package(-lock)?\.json$") {
        Write-Log "Installing frontend dependencies..."
        Push-Location "$RepoDir\frontend"
        npm install 2>&1 | Out-File -Append -FilePath $LogFile
        Pop-Location
    }
    Write-Log "Rebuilding frontend static assets..."
    Push-Location "$RepoDir\frontend"
    Remove-Item -Recurse -Force "$RepoDir\tip\static" -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path "$RepoDir\tip\static\assets" | Out-Null
    & ".\node_modules\.bin\esbuild.cmd" src/main.jsx --bundle --minify --sourcemap --jsx=automatic --target=es2020 --loader:.js=jsx --define:process.env.NODE_ENV='\"production\"' --outfile="$RepoDir\tip\static\assets\main.js" --log-level=warning 2>&1 | Out-File -Append -FilePath $LogFile
    Copy-Item index.html "$RepoDir\tip\static\index.html" -Force
    Pop-Location
}

Write-Log "Restarting TIP-Platform-Server..."
Stop-ScheduledTask -TaskName "TIP-Platform-Server" -ErrorAction SilentlyContinue
Get-NetTCPConnection -LocalPort 8004 -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Seconds 2
Start-ScheduledTask -TaskName "TIP-Platform-Server"
Write-Log "Update applied and server restarted at $remote."
