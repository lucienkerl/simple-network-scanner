# Builds app and setup for both processor types into dist\.
param([string[]]$Arch = @('x64', 'arm64'))
$ErrorActionPreference = 'Stop'; Set-Location $PSScriptRoot
$version = ([xml](Get-Content App\NetworkScanner.csproj)).SelectSingleNode('//Version').InnerText
New-Item -ItemType Directory -Force dist | Out-Null
function Run { & dotnet @args; if ($LASTEXITCODE) { throw "dotnet $($args[0]) failed" } }
Run build Setup -c Release -v q --nologo "-p:Version=$version" -o dist\remover
foreach ($a in $Arch) {
    $out = "dist\app-$a"; $zip = "dist\SimpleNetworkScanner-$version-$a.zip"
    if (Test-Path $out) { Remove-Item $out -Recurse }
    Run publish App -c Release -r "win-$a" "-p:Platform=$a" -v q --nologo -o $out
    if (Test-Path $zip) { Remove-Item $zip }
    Compress-Archive "$out\*" $zip
    # The setup additionally contains the uninstaller.
    $payload = "dist\payload-$a.zip"; Copy-Item $zip $payload -Force; Compress-Archive dist\remover\Uninstall.exe $payload -Update
    Run build Setup -c Release -v q --nologo "-p:Version=$version" "-p:Payload=$PSScriptRoot\$payload" "-p:IntermediateOutputPath=obj\$a\" -o "dist\setup-$a"
    Move-Item "dist\setup-$a\SimpleNetworkScanner-Setup.exe" "dist\SimpleNetworkScanner-Setup-$a.exe" -Force
    Remove-Item $payload, "dist\setup-$a" -Recurse
}
Remove-Item dist\remover -Recurse
Get-ChildItem dist -File | Format-Table Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
