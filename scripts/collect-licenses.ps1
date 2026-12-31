# Collect the licence texts of everything compiled into the library, into LICENSES/.
# Run it after every change of shim/Cargo.lock, and commit what it writes.
# Usage: pwsh scripts/collect-licenses.ps1 [-Check]   (-Check: only compare the crate list)
param([switch]$Check)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Dest = Join-Path $Root "LICENSES"
$Manifest = Join-Path $Root "shim/Cargo.toml"

# What is linked on any platform we build for: no build scripts, no proc macros.
$targets = "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-apple-darwin", "aarch64-apple-darwin"
$linked = foreach ($target in $targets) {
  cargo tree --locked --manifest-path $Manifest -e normal,no-proc-macro --target $target --prefix none -f "{p}"
  if ($LASTEXITCODE -ne 0) { throw "cargo tree failed" }
}
$linked = $linked | ForEach-Object { ($_ -split ' ')[0..1] -join ' ' } | Where-Object { $_ -notmatch '^cl-stack-vodozemac-shim ' } | Sort-Object -Unique -CaseSensitive
$metadata = cargo metadata --locked --format-version 1 --manifest-path $Manifest | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw "cargo metadata failed" }

$list = @("crate`tversion`tlicence")
$crates = foreach ($name in $linked) {
  $package = $metadata.packages | Where-Object { "$($_.name) v$($_.version)" -ceq $name }
  if (-not $package) { throw "no metadata for $name" }
  $list += "$($package.name)`t$($package.version)`t$($package.license)"
  $package
}
$listFile = Join-Path $Dest "CRATES.tsv"
$text = ($list -join "`n") + "`n"
if ($Check) {
  if (-not (Test-Path $listFile) -or [IO.File]::ReadAllText($listFile) -cne $text) { throw "LICENSES/ is out of date: run scripts/collect-licenses.ps1" }
  "LICENSES/ is up to date: $($crates.Count) crates"
  exit 0
}

if (Test-Path $Dest) { Remove-Item -Recurse -Force $Dest }
New-Item -ItemType Directory -Force (Join-Path $Dest "crates"), (Join-Path $Dest "rust") | Out-Null
[IO.File]::WriteAllText($listFile, $text)
$missing = @()
foreach ($package in $crates) {
  $files = @(Get-ChildItem -File (Split-Path $package.manifest_path) | Where-Object Name -match '^(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE|AUTHORS)')
  if (-not $files) { $missing += "$($package.name) ($($package.license))" }
  foreach ($file in $files) { Copy-Item $file.FullName (Join-Path $Dest "crates/$($package.name)-$($file.Name)") }
}
# Rust's standard library is compiled in too.
$rust = Join-Path (rustc --print sysroot) "share/doc/rust"
Copy-Item (Join-Path $rust "COPYRIGHT-library.html") (Join-Path $Dest "rust")
"$($crates.Count) crates; no licence file in: $($missing -join ', ')"
