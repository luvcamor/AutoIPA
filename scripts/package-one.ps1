#requires -Version 7.0
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$project = Join-Path $root 'src/AutoIPA/AutoIPA.csproj'
$cache = Join-Path ([System.IO.Path]::GetTempPath()) 'autoipa-ipaside-v1217'
$artifacts = Join-Path $root 'artifacts'
$out = Join-Path $artifacts 'AutoIPA-OneClick'
New-Item -ItemType Directory -Path $cache,$out -Force | Out-Null
function FetchChecked($URL, $Path, $Hash) {
    if ((Test-Path -LiteralPath $Path) -and (Get-FileHash -LiteralPath $Path).Hash -eq $Hash) { return }
    $pending = $Path + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
    try {
        curl.exe -fsSL --retry 2 --max-time 240 $URL -o $pending
        if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $pending).Hash -ne $Hash) { throw "Download integrity check failed: $URL" }
        Move-Item -LiteralPath $pending -Destination $Path -Force
    }
    finally { if (Test-Path -LiteralPath $pending) { Remove-Item -LiteralPath $pending -Force } }
}
$installer = Join-Path $cache 'setup.exe'
FetchChecked 'https://github.com/pwnapplehat/iPASide/releases/download/v1.2.17/iPASide-Setup-1.2.17-x64.exe' $installer 'ceace445e0aacc2f10e5daf05d57e21a1acb63c1d6c78a9f0037fc5630bd2331'
$unpacker = Join-Path $cache 'unpacker.zip'
FetchChecked 'https://github.com/UserUnknownFactor/innoextract_win/releases/download/670/innoextract670.zip' $unpacker '79b69b9b1fcd98f42ccd4b245efdf6a03bcfb674ba6af482f5a46891c9ed4d14'
$archive = Join-Path $cache 'AutoIPA-Engine-v1217-r2.zip'
if (!(Test-Path -LiteralPath $archive)) {
    $staging = New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) ('ap-' + [Guid]::NewGuid().ToString('N').Substring(0,8)))
    $extractorDir = Join-Path $staging.FullName 'unpacker'
    Expand-Archive -LiteralPath $unpacker -DestinationPath $extractorDir
    $extractor = Get-ChildItem $extractorDir -Recurse -File -Filter 'innoextract*.exe' | Select-Object -First 1
    $extracted = Join-Path $staging.FullName 'x'
    & $extractor.FullName --silent --output-dir $extracted $installer
    if ($LASTEXITCODE -ne 0) { throw 'Could not unpack the official iPASide installer' }
    $engine = Join-Path $extracted 'app/engine'
    $provider = Join-Path $engine 'python/Lib/site-packages/ipaside_engine/__main__.py'
    if (!(Test-Path -LiteralPath $provider)) { throw 'Unexpected engine layout in iPASide release' }
    $legal = New-Item -ItemType Directory -Path (Join-Path $engine 'Licenses')
    $sources = New-Item -ItemType Directory -Path (Join-Path $legal.FullName 'Sources')
    curl.exe -fsSL --retry 2 --max-time 45 'https://raw.githubusercontent.com/pwnapplehat/iPASide/cd27ac986a2f048a7075f3d15ab8587ae4ac8730/LICENSE' -o (Join-Path $legal.FullName 'iPASide-LICENSE.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Could not retrieve iPASide license' }
    $sourceCache = New-Item -ItemType Directory -Path (Join-Path $cache 'sources') -Force
    $packages = @('ipsw_parser/1.9.1','opack2/0.2.0','pmd_net_addr/0.0.3','pmd_net_proto/0.0.3','pmd_pytcp/0.3.9','pycrashreport/2.0.0','pygnuutils/0.1.1','pyiosbackup/0.2.4','pylzss/0.3.9','pymobiledevice3/11.55.0','remotezip2/0.0.2')
    foreach ($pkg in $packages) {
        $distribution = (Invoke-RestMethod ('https://pypi.org/pypi/' + $pkg + '/json')).urls | Where-Object packagetype -eq 'sdist' | Select-Object -First 1
        if (!$distribution) { throw "Source archive not available for $pkg" }
        $local = Join-Path $sourceCache.FullName $distribution.filename
        FetchChecked $distribution.url $local $distribution.digests.sha256
        Copy-Item -LiteralPath $local -Destination $sources.FullName
    }
    Copy-Item -Path (Join-Path $root 'tools/*-LICENSE.txt') -Destination $legal.FullName
    dotnet restore $project -r win-x64 -p:SelfContained=true
    if ($LASTEXITCODE -ne 0) { throw 'Could not obtain .NET runtime notices' }
    $assets = Get-Content -LiteralPath (Join-Path $root 'src/AutoIPA/obj/project.assets.json') -Raw | ConvertFrom-Json
    $notices = Join-Path $legal.FullName 'DotNet'
    New-Item -ItemType Directory -Path $notices -Force | Out-Null
    $downloads = $assets.project.frameworks.PSObject.Properties.Value | ForEach-Object downloadDependencies
    foreach ($package in ($downloads | Where-Object name -Match '^Microsoft\.(NETCore|WindowsDesktop)\.App\.Runtime\.win-x64$')) {
        $name = $package.name
        $version = [Regex]::Match($package.version, '\d+\.\d+\.\d+(?:-[A-Za-z0-9.\-]+)?').Value
        $folder = $assets.packageFolders.PSObject.Properties.Name | ForEach-Object { Join-Path $_ ($name.ToLowerInvariant() + '/' + $version) } | Where-Object {Test-Path -LiteralPath $_} | Select-Object -First 1
        if ($folder) {
            foreach ($notice in (Get-ChildItem -LiteralPath $folder -File | Where-Object Name -Match '^(LICENSE|THIRD-PARTY-NOTICES)(\.TXT)?$')) {
                Copy-Item -LiteralPath $notice.FullName -Destination (Join-Path $notices "$name-$($notice.Name)")
            }
        }
    }
    if (!(Get-ChildItem -LiteralPath $notices -File)) { throw 'No .NET runtime notices were found' }
    $tempArchive = Join-Path $staging.FullName 'payload.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($engine, $tempArchive, [IO.Compression.CompressionLevel]::Optimal, $false)
    Move-Item -LiteralPath $tempArchive -Destination $archive
}
if ((Get-FileHash -LiteralPath (Join-Path $root 'tools/zsign.exe')).Hash -ne 'ABC1087DA5A410C42FDBB8E90049802C2CC6C03FCD0EBB6D5C315B17F6D26A87') { throw 'Unexpected embedded zsign checksum' }
$build = Join-Path $cache ('one-' + [Guid]::NewGuid().ToString('N'))
dotnet publish $project -c Release -r win-x64 --self-contained true "-p:AutoIpaPayload=$archive" -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=None -p:DebugSymbols=false -o $build
if ($LASTEXITCODE -ne 0) { throw 'dotnet publish failed' }
$exe = Join-Path $out 'AutoIPA.exe'
Copy-Item -LiteralPath (Join-Path $build 'AutoIPA.exe') -Destination $exe -Force
$hash = (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant()
"$hash  AutoIPA.exe" | Set-Content -LiteralPath "$exe.sha256" -Encoding ascii
Get-Item -LiteralPath $exe | Select-Object FullName,Length
