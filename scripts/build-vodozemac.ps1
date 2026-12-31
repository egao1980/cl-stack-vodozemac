# Build the shim, vodozemac compiled in, into lib/windows-amd64/.
# Requires: Rust (the version in shim/Cargo.toml or later), MSVC Build Tools (the linker).
# Usage: pwsh scripts/build-vodozemac.ps1
# Env: DEST_DIR (optional)
#
# vodozemac and its crates come from crates.io, at the versions and hashes of
# shim/Cargo.lock (--locked). Change both build scripts together.
$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Out = if ($env:DEST_DIR) { $env:DEST_DIR } else { Join-Path $Root "lib\windows-amd64" }
$Target = "x86_64-pc-windows-msvc"
$CargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
  $env:PATH = "$(Join-Path $CargoHome 'bin');$env:PATH"
  if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw "cargo not found: https://rustup.rs" }
}

# Static C runtime: a clean Windows has no vcruntime140.dll. The remapped paths
# keep the name of the machine's user out of the library. The separator is the
# one of CARGO_ENCODED_RUSTFLAGS, which allows spaces in paths.
$flags = @(
  "-Ctarget-feature=+crt-static",
  "--remap-path-prefix=$CargoHome=/cargo",
  "--remap-path-prefix=$(rustc --print sysroot)=/rust",
  "--remap-path-prefix=$Root=/src"
)
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f

Write-Host "==> $(rustc --version)"
cargo build --release --locked --target $Target --manifest-path (Join-Path $Root "shim\Cargo.toml") --target-dir (Join-Path $Root "build\cargo")
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Dll = Join-Path $Out "vodozemac_shim.dll"
Copy-Item (Join-Path $Root "build\cargo\$Target\release\vodozemac_shim.dll") $Dll -Force

# The DLL must stand alone, and must not name the home directory it was built in.
$text = [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($Dll))
if ($text -match '(?i)(vcruntime|msvcp|ucrtbase|api-ms-win-crt)[\w-]*\.dll') { throw "the DLL needs a C runtime a clean Windows lacks: $($matches[0])" }
if ($text.Contains($env:USERPROFILE)) { throw "the DLL names $env:USERPROFILE" }

Write-Host "OK: $Dll ($((Get-Item $Dll).Length) bytes)"
