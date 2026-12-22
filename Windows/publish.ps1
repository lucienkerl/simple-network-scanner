# Baut App und Setup für beide Prozessorarten nach dist\.
param([string[]]$Arch = @('x64', 'arm64'))
$ErrorActionPreference = 'Stop'; Set-Location $PSScriptRoot
$version = ([xml](Get-Content App\Netzwerkscanner.csproj)).SelectSingleNode('//Version').InnerText
New-Item -ItemType Directory -Force dist | Out-Null
function Run { & dotnet @args; if ($LASTEXITCODE) { throw "dotnet $($args[0]) ist fehlgeschlagen" } }
Run build Setup -c Release -v q --nologo -o dist\remover
foreach ($a in $Arch) {
    $out = "dist\app-$a"; $zip = "dist\Netzwerkscanner-$version-$a.zip"
    if (Test-Path $out) { Remove-Item $out -Recurse }
    Run publish App -c Release -r "win-$a" "-p:Platform=$a" -v q --nologo -o $out
    if (Test-Path $zip) { Remove-Item $zip }
    Compress-Archive "$out\*" $zip
    # Das Setup enthält zusätzlich das Deinstallationsprogramm.
    $payload = "dist\payload-$a.zip"; Copy-Item $zip $payload -Force; Compress-Archive dist\remover\Deinstallieren.exe $payload -Update
    Run build Setup -c Release -v q --nologo "-p:Payload=$PSScriptRoot\$payload" "-p:IntermediateOutputPath=obj\$a\" -o "dist\setup-$a"
    Move-Item "dist\setup-$a\Netzwerkscanner-Setup.exe" "dist\Netzwerkscanner-Setup-$version-$a.exe" -Force
    Remove-Item $payload, "dist\setup-$a" -Recurse
}
Remove-Item dist\remover -Recurse
Get-ChildItem dist -File | Format-Table Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
