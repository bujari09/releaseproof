<#
.SYNOPSIS
  Install a release only if ReleaseProof verifies it.
.EXAMPLE
  .\install-gate\Verify-Install.ps1 -File .\payroll-2.5.0.zip -Expect payroll-vendor.example -Install { Expand-Archive $args[0] C:\Apps\Payroll -Force }
.NOTES
  The -Install script block runs only when the verdict is VERIFIED; it receives the file path as $args[0].
  Otherwise nothing is installed and the script exits with the verify code:
  2 revoked, 3 modified or unknown, 4 tampered record, 5 untrusted publisher.
#>
param(
  [Parameter(Mandatory = $true)] [string] $File,
  [Parameter(Mandatory = $true)] [scriptblock] $Install,
  [string] $Expect
)

$cli = Join-Path $PSScriptRoot '..\src\cli.js'
$verifyArgs = @($cli, 'verify', $File)
if ($Expect) { $verifyArgs += @('--expect', $Expect) }

& node @verifyArgs
$code = $LASTEXITCODE
if ($code -ne 0) {
  Write-Host "ReleaseProof: $File was NOT installed (verify exit code $code)." -ForegroundColor Red
  exit $code
}
Write-Host "ReleaseProof: $File is verified, installing." -ForegroundColor Green
& $Install $File
exit $LASTEXITCODE
