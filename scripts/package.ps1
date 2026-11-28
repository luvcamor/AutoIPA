#requires -Version 7.0
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$artifacts = Join-Path $root 'artifacts'
$out = Join-Path $artifacts 'AutoIPA-Windows-x64'
$zip = "$out.zip"
$projectDir = Join-Path $root 'src/AutoIPA'
$engine = Join-Path $root 'tools/zsign.exe'
if ((Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash -ne 'ABC1087DA5A410C42FDBB8E90049802C2CC6C03FCD0EBB6D5C315B17F6D26A87') { throw 'Unexpected zsign checksum' }
dotnet publish (Join-Path $projectDir 'AutoIPA.csproj') -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false -o $out
if ($LASTEXITCODE -ne 0) { throw 'dotnet publish failed' }
Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination (Join-Path $out '使用说明.md')
$notices = Join-Path $out 'licenses'
New-Item -ItemType Directory -Path $notices -Force | Out-Null
$rc = Join-Path $projectDir 'bin/Release/net10.0-windows/win-x64/AutoIPA.runtimeconfig.json'
$runtimes = (Get-Content -LiteralPath $rc -Raw | ConvertFrom-Json).runtimeOptions.includedFrameworks
$assets = Get-Content -LiteralPath (Join-Path $projectDir 'obj/project.assets.json') -Raw | ConvertFrom-Json
foreach ($runtime in $runtimes) {
    $package = "$($runtime.name.ToLowerInvariant()).runtime.win-x64/$($runtime.version)"
    $folder = $assets.packageFolders.PSObject.Properties.Name | ForEach-Object { Join-Path $_ $package } | Where-Object {Test-Path -LiteralPath $_ -PathType Container} | Select-Object -First 1
    if (!$folder) { throw "Runtime package is not available: $package" }
    foreach ($license in (Get-ChildItem -LiteralPath $folder -File | Where-Object Name -Match '^(LICENSE|THIRD-PARTY-NOTICES)(\.TXT)?$')) {
        Copy-Item -LiteralPath $license.FullName -Destination (Join-Path $notices "$($runtime.name)-$($license.Name).txt")
    }
}
$tmp = Join-Path $artifacts ("AutoIPA-" + [Guid]::NewGuid().ToString('N') + '.zip')
try {
    [IO.Compression.ZipFile]::CreateFromDirectory($out, $tmp, [IO.Compression.CompressionLevel]::Optimal, $true)
    Move-Item -LiteralPath $tmp -Destination $zip -Force
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp }
}
$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $([IO.Path]::GetFileName($zip))" | Set-Content -LiteralPath "$zip.sha256" -Encoding ascii
Get-Item -LiteralPath $zip | Select-Object FullName, Length
