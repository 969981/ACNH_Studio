param(
    [Parameter(Mandatory=$true)][string]$Output,
    [string]$Root = (Split-Path -Parent $PSScriptRoot),
    [string]$Wimgt,
    [string]$Cache,
    [switch]$SkipImages
)
$ErrorActionPreference = 'Stop'
$arguments = @((Join-Path $PSScriptRoot 'convert_studio_resources.py'), '--root', $Root, '--out', $Output)
if ($SkipImages) { $arguments += '--skip-images' }
else {
    if (!$Wimgt -or !$Cache) { throw 'Wimgt and Cache are required for complete conversion' }
    $arguments += @('--wimgt', $Wimgt, '--cache', $Cache)
}
& python @arguments
if ($LASTEXITCODE -ne 0) { throw "Resource conversion failed: $LASTEXITCODE" }
