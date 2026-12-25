# Builds malnex's read-only .NET decompiler CLI into ..\..\bin\ildecomp (no NuGet packages needed).
#   powershell -File tools\ildecomp\build.ps1 [-ILSpyDir <folder with ICSharpCode.Decompiler.dll>]
param([string]$ILSpyDir = "$env:LOCALAPPDATA\Programs\ILSpy")
$ErrorActionPreference = "Stop"
if (-not (Test-Path (Join-Path $ILSpyDir "ICSharpCode.Decompiler.dll"))) {
    throw "ICSharpCode.Decompiler.dll not found in $ILSpyDir (install ILSpy or pass -ILSpyDir)"
}
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"; $env:DOTNET_NOLOGO = "1"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $here "..\..\bin\ildecomp"
dotnet build (Join-Path $here "ildecomp.csproj") -c Release -o $out "-p:ILSpyDir=$ILSpyDir"
if ($LASTEXITCODE -ne 0) { throw "build failed" }
Write-Output "built: $(Resolve-Path (Join-Path $out 'ildecomp.dll'))"
