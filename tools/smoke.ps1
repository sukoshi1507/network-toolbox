# Starts the built executable, checks it stays alive and screenshots the desktop.
param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
New-Item -ItemType Directory -Force $Out | Out-Null

# The renderer starts, with Direct3D 12.
$report = Join-Path $Out "doctor.txt"
$doctor = Start-Process -FilePath $Exe -ArgumentList "--doctor" -PassThru -Wait -RedirectStandardOutput $report
Get-Content $report
if ($doctor.ExitCode -ne 0 -or -not (Select-String -Path $report -Pattern "adapter: Direct3D 12" -Quiet)) {
    throw "doctor: exit code $($doctor.ExitCode), expected a Direct3D 12 adapter"
}

foreach ($case in @(@{ name = "mock"; args = @("--mock") }, @{ name = "live"; args = @() })) {
    $params = @{ FilePath = $Exe; PassThru = $true }
    if ($case.args.Count) { $params.ArgumentList = $case.args }
    $process = Start-Process @params
    Start-Sleep -Seconds 20
    if ($process.HasExited) {
        throw "$($case.name): the application exited with code $($process.ExitCode)"
    }
    $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bitmap = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
    $bitmap.Save((Join-Path $Out "$($case.name).png"))
    $graphics.Dispose(); $bitmap.Dispose()
    Write-Host "$($case.name): still running, window title '$((Get-Process -Id $process.Id).MainWindowTitle)'"
    Stop-Process -Id $process.Id -Force
    Start-Sleep -Seconds 2
}
