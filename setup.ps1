# malnex setup, step 1: find a suitable Python (64-bit 3.11 - 3.13) or put a private one in runtime\python,
# then start engine\install\installer.py. Nothing is installed system-wide; no administrator rights needed.
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$own = Join-Path $here "runtime\python\python.exe"

function Find-Python([string]$exe, [string[]]$pre) {
    try {
        $code = "import sys,venv,ensurepip;print(sys.executable if (3,11)<=sys.version_info[:2]<=(3,13) and sys.maxsize>2**32 else '')"
        $found = @(& $exe @pre -I -c $code 2>$null)[0]   # not "Select-Object -First": it stops the program and loses its exit code
        if ($LASTEXITCODE -eq 0 -and $found) { return [string]$found }
    } catch { }
    return ""
}

# --offline and --local decide which Python is right (the offline packages are for the bundled 3.12)
$offline = ""
for ($i = 0; $i -lt $args.Count - 1; $i++) { if ($args[$i] -eq "--offline") { $offline = [string]$args[$i + 1] } }
$python = ""
if (Test-Path $own) { $python = Find-Python $own @() }
if (-not $python -and -not $offline -and -not ($args -contains "--local")) {
    if (Get-Command py.exe -ErrorAction SilentlyContinue) {
        foreach ($version in "-3.12", "-3.13", "-3.11") {
            $python = Find-Python "py.exe" @($version)
            if ($python) { break }
        }
    }
    if (-not $python) {
        foreach ($item in @(Get-Command python.exe -All -ErrorAction SilentlyContinue)) {
            if ($item.Source -like "*\WindowsApps\*") { continue }   # the Store placeholder
            $python = Find-Python $item.Source @()
            if ($python) { break }
        }
    }
}
if (-not $python) {
    $spec = (Get-Content (Join-Path $here "engine\install\components.json") -Raw -Encoding UTF8 | ConvertFrom-Json).python
    $folder = Join-Path $here "runtime"
    New-Item -ItemType Directory -Force $folder | Out-Null
    $zip = Join-Path $folder $spec.file
    if ($offline) {
        $source = Join-Path $offline $spec.file
        if (-not (Test-Path $source)) { Write-Output "ERROR: $source is missing."; exit 1 }
        Copy-Item $source $zip -Force
    } else {
        Write-Output "Python: downloading $($spec.version) into runtime\python ($($spec.mb) MB)"
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        try { Invoke-WebRequest $spec.url -OutFile $zip -UseBasicParsing -UserAgent "malnex-setup" }
        catch { Write-Output "ERROR: Python could not be downloaded: $($_.Exception.Message)"; exit 1 }
    }
    $wanted = -join ([Convert]::FromBase64String($spec.sha512_base64) | ForEach-Object { $_.ToString("x2") })
    if ((Get-FileHash $zip -Algorithm SHA512).Hash -ne $wanted) {
        Remove-Item $zip -Force
        Write-Output "ERROR: the Python download does not match its published hash. Nothing was installed."
        exit 1
    }
    $new = Join-Path $folder "python.new"
    $target = Join-Path $folder "python"
    foreach ($old in $new, $target) { if (Test-Path $old) { Remove-Item $old -Recurse -Force } }
    Expand-Archive $zip $new -Force
    Move-Item (Join-Path $new "tools") $target
    Remove-Item $new -Recurse -Force
    Remove-Item $zip -Force
    $python = Find-Python $own @()
    if (-not $python) { Write-Output "ERROR: the private Python does not start on this PC."; exit 1 }
}
& $python -I (Join-Path $here "engine\install\installer.py") @args
exit $LASTEXITCODE
