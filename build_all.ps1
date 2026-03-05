$Version = "1.0.0" # <--- Change this for every release

# The build flags (Strip debug info and inject version)
$LdFlags = "-s -w -X main.appVersion=$Version"

# Create output directory if it doesn't exist
New-Item -ItemType Directory -Force -Path "builds" | Out-Null

Write-Host "Building v$Version for Windows..."
$env:GOOS = "windows"; $env:GOARCH = "amd64"
# CHANGE: Added quotes around "$LdFlags" so PowerShell passes it as one string
go build -trimpath -ldflags "$LdFlags" -o builds/gmail-quarantine.exe .

Write-Host "Building v$Version for Linux..."
$env:GOOS = "linux"; $env:GOARCH = "amd64"
go build -trimpath -ldflags "$LdFlags" -o builds/gmail-quarantine-linux .

Write-Host "Building v$Version for Mac (M1/M2)..."
$env:GOOS = "darwin"; $env:GOARCH = "arm64"
go build -trimpath -ldflags "$LdFlags" -o builds/gmail-quarantine-mac-arm64 .

Write-Host "Building v$Version for Mac (Intel)..."
$env:GOOS = "darwin"; $env:GOARCH = "amd64"
go build -trimpath -ldflags "$LdFlags" -o builds/gmail-quarantine-mac-intel .

Write-Host "Done! All builds are in the 'builds' folder."