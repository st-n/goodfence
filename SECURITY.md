# Security policy

## Supported versions

<!-- gf:supported -->
| Version | Security fixes |
|---|---|
| 0.19.x | Yes |
| 0.18.x and older | No |
<!-- gf:supported end -->

## Report a vulnerability

Report it privately through [GitHub Security Advisories](https://github.com/st-n/goodfence/security/advisories). Include the version, the steps to reproduce it, and what you expected.

## Download the program without a package manager

### Windows download

You need Windows x64, in one of the [supported versions](README.md#systems). Python, the GitHub CLI and a GitHub account are not needed.

Version 0.19.2, which the block installs, also needs Microsoft's Visual C++ runtime. Many computers have it already. If yours does not, install [the runtime for x64](https://aka.ms/vc14/vc_redist.x64.exe) first, which needs administrator rights. Later versions do not need it.

Paste this into PowerShell. It downloads the program, checks it, and puts it into a folder of your own:

```powershell gf:norun=needs-published-release
& {
  $ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
  $from = 'https://github.com/st-n/goodfence/releases/download/v0.19.2'
  $zip = 'goodfence-0.19.2-win-x64.zip'
  $names = 'goodfence.exe', 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'COPYRIGHT-library.html'
  $publisher = 'CN=Austin Speelman, O=Austin Speelman, L=Monroe, S=wa, C=US'
  $temp = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
  New-Item -ItemType Directory $temp | Out-Null
  foreach ($file in $zip, 'SHA256SUMS-win.txt') { Invoke-WebRequest "$from/$file" -OutFile "$temp\$file" -UseBasicParsing }
  $sums = @{}
  foreach ($line in Get-Content "$temp\SHA256SUMS-win.txt") { $sums[$line.Substring(66)] = $line.Substring(0, 64) }
  function Test-Sum($folder, $name) {
    if ((Get-FileHash "$folder\$name" -Algorithm SHA256).Hash -ne $sums[$name]) { throw "Wrong SHA-256: $name" }
  }
  Test-Sum $temp $zip
  Expand-Archive "$temp\$zip" "$temp\files"
  $found = @(Get-ChildItem "$temp\files" -Recurse -Force | ForEach-Object { $_.Name })
  if (Compare-Object $names $found) { throw "Unexpected files in ${zip}: $found" }
  foreach ($name in $names) { Test-Sum "$temp\files" $name }
  $sig = Get-AuthenticodeSignature "$temp\files\goodfence.exe"
  if ($sig.Status -ne 'Valid') { throw "Signature: $($sig.Status)" }
  if ($sig.SignerCertificate.Subject -cne $publisher) { throw "Signed by: $($sig.SignerCertificate.Subject)" }
  if ($null -eq $sig.TimeStamperCertificate) { throw 'No timestamp' }
  $version = & "$temp\files\goodfence.exe" --version
  if ($zip -ne "$($version -replace ' ', '-')-win-x64.zip") { throw "This is another version: $version" }
  $folder = Join-Path $env:LOCALAPPDATA 'Programs\goodfence'
  New-Item -ItemType Directory -Force $folder | Out-Null
  foreach ($name in $names) { Copy-Item "$temp\files\$name" "$folder\$name" -Force }
  Remove-Item $temp -Recurse
  # Add the folder to your Path. Entries like %USERPROFILE%\bin stay as they are.
  $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
  $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
  if (($path -split ';') -notcontains $folder) {
    $key.SetValue('Path', "$path;$folder".TrimStart(';'), 'ExpandString')
    [Environment]::SetEnvironmentVariable('GOODFENCE_NOT_SET', $null, 'User')  # changes nothing, but tells Windows to read Path again
  }
  "Installed: $version in $folder"
}
```

If the block stops with `This is another version:` and names none, or Windows reports that `VCRUNTIME140.dll` was not found, the runtime named above is missing. Install it and run the block again.

The signature shows who published the program. The checksum alone shows only that the download is complete, because the list comes from the same page. [More checks](#windows).

Open a new terminal, so that it finds `goodfence`. Windows Defender can take a few seconds on the first start. To update, run the block of the new version. The folder stays the same, so a hook entry does too.

### Linux and macOS download

Uninstall a `goodfence` from `uv` or `pipx` first.

```bash gf:norun=needs-published-release
(
  set -euo pipefail
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) name=goodfence-0.19.2-linux-x64 ;;
    Linux-aarch64) name=goodfence-0.19.2-linux-arm64 ;;
    Darwin-arm64) name=goodfence-0.19.2-macos-arm64 ;;
    *) echo "There is no native program for this system"; exit 1 ;;
  esac
  from=https://github.com/st-n/goodfence/releases/download/v0.19.2
  cd "$(mktemp -d)"
  curl --proto '=https' -fsSL -O "$from/$name.tar.gz" -O "$from/SHA256SUMS-native.txt"
  if command -v sha256sum > /dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
  grep -F "  $name.tar.gz" SHA256SUMS-native.txt | "${sum[@]}" -c -
  tar -xzf "$name.tar.gz"
  "$name/goodfence" --version || { echo "There is no native program for this system"; exit 1; }
  mkdir -p "$HOME/.local/bin"
  mv -f "$name/goodfence" "$HOME/.local/bin/goodfence"
  echo "The archive is still in $PWD"
  case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "Add this line to the settings of your shell: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;; esac
)
```

This shows that the download is complete, not where it came from. For that, [check the provenance](#without-the-github-cli). The signature inside the macOS program is an ad-hoc one and names nobody.

## Verify a release

Each check below proves one thing. Use the ones that match your risk.

| Check | What it proves | What it does not prove |
|---|---|---|
| SHA-256 | The file matches the checksum list | Who made the list. A list from the same page as the file proves nothing about origin. |
| Build provenance attestation | This repository's release workflow built the file from this tag | That the source is safe |
| Authenticode (Windows) | Who signed the program, and when | How it was built |
| Signature in the macOS program | Nothing about origin: it is an ad-hoc signature | Who built it |
| Component list (SBOM) | Which Rust crates, versions and licenses went into the program | That they have no faults |
| Signed tag | A release key signed this commit | Anything about the downloaded files |

We claim no SLSA level. The component list `goodfence-<version>-native.cdx.json` is a CycloneDX file and covers the programs, in the archives and in the wheels. The packages on PyPI are published from the same workflow via Trusted Publishing with PEP 740 attestations and are the same files as listed in `SHA256SUMS.txt`: one wheel per system with the program of the archive, and a source package without a program, which only tells people on other systems that there is none.

### Linux and macOS

You need GitHub CLI 2.102 or later (`2.68` added `--source-ref`; `2.102` fixed case-insensitive ref matching, `GHSA-4mq3-hpgx-9cx8`).

```bash gf:norun=needs-published-release
(
  set -euo pipefail
  gh release download v0.19.2 --repo st-n/goodfence --dir goodfence-0.19.2
  cd goodfence-0.19.2
  for file in goodfence-0.19.2-py3-none-*.whl; do
    for predicate in https://slsa.dev/provenance/v1 https://cyclonedx.org/bom; do
      gh attestation verify "$file" --repo st-n/goodfence \
        --signer-workflow st-n/goodfence/.github/workflows/release.yml \
        --source-ref refs/tags/v0.19.2 --predicate-type "$predicate"
    done
  done
  for file in goodfence-0.19.2-linux-x64.tar.gz goodfence-0.19.2-linux-arm64.tar.gz goodfence-0.19.2-macos-arm64.tar.gz; do
    for predicate in https://slsa.dev/provenance/v1 https://cyclonedx.org/bom; do
      gh attestation verify "$file" --repo st-n/goodfence \
        --signer-workflow st-n/goodfence/.github/workflows/release.yml \
        --source-ref refs/tags/v0.19.2 --predicate-type "$predicate"
    done
  done
  for file in goodfence-0.19.2.tar.gz SHA256SUMS.txt SHA256SUMS-native.txt; do
    gh attestation verify "$file" --repo st-n/goodfence \
      --signer-workflow st-n/goodfence/.github/workflows/release.yml \
      --source-ref refs/tags/v0.19.2 --predicate-type https://slsa.dev/provenance/v1
  done
)
```

Then check the bytes (which also verifies the CycloneDX `.cdx.json` file against the attested `SHA256SUMS.txt`). On Linux:

```bash gf:norun=needs-published-release
(cd goodfence-0.19.2 && sha256sum -c --strict SHA256SUMS.txt && sha256sum -c --strict SHA256SUMS-native.txt)
```

On macOS:

```bash gf:norun=needs-published-release
(cd goodfence-0.19.2 && shasum -a 256 -c SHA256SUMS.txt && shasum -a 256 -c SHA256SUMS-native.txt)
```

If you downloaded only one file, pass `--ignore-missing` with **only** the checksum manifest that lists it (`SHA256SUMS.txt` for the packages for PyPI and the SBOM, or `SHA256SUMS-native.txt` for a Unix native archive — passing both fails because the other manifest verifies zero files). Every line must end in `OK`.

Releases up to 0.18 have no component list for the native programs. For them, leave out the second predicate in the second loop.

### Without the GitHub CLI

Each release carries its provenance as a file, `goodfence-<version>.sigstore.json`. [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later checks it, without a GitHub account. `Verified OK` proves the same as `gh attestation verify`: our release workflow built this file from this tag. You have to trust the cosign program that you use for it. Releases up to 0.18 do not carry the file; for them, use the GitHub CLI.

On Linux and macOS, this downloads the archive again, checks it, and compares the program in it with the one that you installed:

```bash gf:norun=needs-published-release
(
  set -euo pipefail
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) name=goodfence-0.19.2-linux-x64 ;;
    Linux-aarch64) name=goodfence-0.19.2-linux-arm64 ;;
    Darwin-arm64) name=goodfence-0.19.2-macos-arm64 ;;
    *) echo "There is no native program for this system"; exit 1 ;;
  esac
  from=https://github.com/st-n/goodfence/releases/download/v0.19.2
  cd "$(mktemp -d)"
  curl --proto '=https' -fsSL -O "$from/$name.tar.gz" -O "$from/goodfence-0.19.2.sigstore.json"
  cosign verify-blob-attestation --bundle goodfence-0.19.2.sigstore.json --type slsaprovenance1 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/st-n/goodfence/.github/workflows/release.yml@refs/tags/v0.19.2 \
    "$name.tar.gz"
  tar -xzf "$name.tar.gz"
  cmp "$name/goodfence" "$HOME/.local/bin/goodfence"
  echo "The installed program is the one from the checked archive"
)
```

On Windows, this checks the installed program itself. Run it in PowerShell:

```powershell gf:norun=needs-published-release
& {
  $ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
  $program = "$env:LOCALAPPDATA\Programs\goodfence\goodfence.exe"
  $bundle = Join-Path ([IO.Path]::GetTempPath()) 'goodfence-0.19.2.sigstore.json'
  Invoke-WebRequest https://github.com/st-n/goodfence/releases/download/v0.19.2/goodfence-0.19.2.sigstore.json -OutFile $bundle -UseBasicParsing
  cosign verify-blob-attestation --bundle $bundle --type slsaprovenance1 `
    --certificate-oidc-issuer https://token.actions.githubusercontent.com `
    --certificate-identity https://github.com/st-n/goodfence/.github/workflows/release.yml@refs/tags/v0.19.2 `
    $program
  if ($LASTEXITCODE -ne 0) { throw "Not verified: $program" }
}
```

### Windows

The [Windows download](#windows-download) checks the checksums and the publisher's signature. The check below also proves the build. It needs the GitHub CLI, version 2.102 or later. It downloads all Windows files into a new folder `goodfence-0.19.2` and stops at the first check that fails:

```powershell gf:norun=needs-published-release
& {
  $ErrorActionPreference = 'Stop'
  $publisher = 'CN=Austin Speelman, O=Austin Speelman, L=Monroe, S=wa, C=US'
  $zip = 'goodfence-0.19.2-win-x64.zip'
  $files = 'goodfence.exe', 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'COPYRIGHT-library.html', $zip
  $folder = Join-Path $PWD 'goodfence-0.19.2'
  New-Item -ItemType Directory $folder | Out-Null
  function Test-Build($name, $predicate) {
    gh attestation verify "$folder\$name" --repo st-n/goodfence `
      --signer-workflow st-n/goodfence/.github/workflows/release.yml `
      --source-ref refs/tags/v0.19.2 --predicate-type $predicate
    if ($LASTEXITCODE -ne 0) { throw "No valid attestation: $name" }
  }
  foreach ($name in @('SHA256SUMS-win.txt') + $files) {
    gh release download v0.19.2 --repo st-n/goodfence --dir $folder --pattern $name
    if ($LASTEXITCODE -ne 0) { throw "Not downloaded: $name" }
    Test-Build $name https://slsa.dev/provenance/v1
  }
  foreach ($name in 'goodfence.exe', $zip) { Test-Build $name https://cyclonedx.org/bom }
  $sums = @{}
  foreach ($line in Get-Content "$folder\SHA256SUMS-win.txt") { $sums[$line.Substring(66)] = $line.Substring(0, 64) }
  foreach ($name in $files) {
    if ((Get-FileHash "$folder\$name" -Algorithm SHA256).Hash -ne $sums[$name]) { throw "Wrong SHA-256: $name" }
  }
  $sig = Get-AuthenticodeSignature "$folder\goodfence.exe"
  if ($sig.Status -ne 'Valid') { throw "Signature status: $($sig.Status)" }
  if ($sig.SignerCertificate.Subject -cne $publisher) { throw "Signed by: $($sig.SignerCertificate.Subject)" }
  if ($null -eq $sig.TimeStamperCertificate) { throw 'No timestamp' }
  "All checks passed: $folder"
}
```

Releases up to 0.18 have no component list for `goodfence.exe` and the ZIP. For them, leave out the line with `cyclonedx.org`.

The signing certificate is valid for a short time only. The RFC 3161 timestamp shows that it was valid when the program was signed.

### The signed tag

This check needs Git 2.34 or later and OpenSSH (`ssh-keygen`). OpenSSH checks the cryptographic signature against the registered release key below (the principal label identifies the signer entry and need not match the tagger email). Because this file lives in the same repository as the tag, cross-check the key out of band against GitHub’s account keys (`gh api users/st-n/ssh_signing_keys --jq '.[].key'`); a key taken only from this file protects against a swapped release asset, not a compromised repository. Save it once:

```bash gf:norun=maintainer-only
mkdir -p ~/.config/goodfence
echo '66749216+st-n@users.noreply.github.com namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJz+89NH60KxnfC5F9xch0nb1+IPw6+ErTK4z6bD77OF' > ~/.config/goodfence/release-signers
```

Then, in a clone of this repository (adjusting the wheel path if you downloaded it into `goodfence-0.19.2/`):

```bash gf:norun=needs-published-release
(
  set -euo pipefail
  git fetch origin refs/tags/v0.19.2:refs/tags/v0.19.2
  git -c gpg.ssh.allowedSignersFile="$HOME/.config/goodfence/release-signers" verify-tag refs/tags/v0.19.2
  commit="$(git rev-parse 'refs/tags/v0.19.2^{commit}')"
  gh attestation verify goodfence-0.19.2-py3-none-manylinux_2_28_x86_64.whl --repo st-n/goodfence \
    --signer-workflow st-n/goodfence/.github/workflows/release.yml \
    --source-ref refs/tags/v0.19.2 \
    --source-digest "$commit"
)
```

The last command fails unless the wheel was built from the commit that the tag names. Release tags are never moved or deleted; a fix gets a new version.
