# Security policy

## Supported versions

<!-- gf:supported -->
| Version | Security fixes |
|---|---|
| 0.17.x | Yes |
| 0.16.x | Yes |
| 0.14.x and older | No |
<!-- gf:supported end -->

## Report a vulnerability

Report it privately through [GitHub Security Advisories](https://github.com/st-n/goodfence/security/advisories). Include the version, the steps to reproduce it, and what you expected.

## Verify a release

Each check below proves one thing. Use the ones that match your risk.

| Check | What it proves | What it does not prove |
|---|---|---|
| SHA-256 | The file matches the checksum list | Who made the list. A list from the same page as the file proves nothing about origin. |
| Build provenance attestation | This repository's release workflow built the file from this tag | That the source is safe |
| Authenticode (Windows) | Who signed the program, and when | How it was built |
| Signed tag | A release key signed this commit | Anything about the downloaded files |

We claim no SLSA level. The CycloneDX component list covers the wheel and the source archive only, not the native binaries (`goodfence.exe` or Unix native tarballs). PyPI distributions are published from the same workflow via Trusted Publishing with PEP 740 attestations and contain the exact same wheel and source-archive bytes listed in `SHA256SUMS.txt`.

### Linux and macOS

You need GitHub CLI 2.102 or later (`2.68` added `--source-ref`; `2.102` fixed case-insensitive ref matching, `GHSA-4mq3-hpgx-9cx8`).

```bash gf:norun=needs-published-release
(
  set -euo pipefail
  gh release download v0.17.0 --repo st-n/goodfence --dir goodfence-0.17.0
  cd goodfence-0.17.0
  for file in goodfence-0.17.0-py3-none-any.whl goodfence-0.17.0.tar.gz; do
    for predicate in https://slsa.dev/provenance/v1 https://cyclonedx.org/bom; do
      gh attestation verify "$file" --repo st-n/goodfence \
        --signer-workflow st-n/goodfence/.github/workflows/release.yml \
        --source-ref refs/tags/v0.17.0 --predicate-type "$predicate"
    done
  done
  for file in goodfence-0.17.0-linux-x64.tar.gz goodfence-0.17.0-linux-arm64.tar.gz goodfence-0.17.0-macos-arm64.tar.gz SHA256SUMS.txt SHA256SUMS-native.txt; do
    gh attestation verify "$file" --repo st-n/goodfence \
      --signer-workflow st-n/goodfence/.github/workflows/release.yml \
      --source-ref refs/tags/v0.17.0 --predicate-type https://slsa.dev/provenance/v1
  done
)
```

Then check the bytes (which also verifies the standalone CycloneDX `.cdx.json` file against the attested `SHA256SUMS.txt`). On Linux:

```bash gf:norun=needs-published-release
(cd goodfence-0.17.0 && sha256sum -c --strict SHA256SUMS.txt && sha256sum -c --strict SHA256SUMS-native.txt)
```

On macOS:

```bash gf:norun=needs-published-release
(cd goodfence-0.17.0 && shasum -a 256 -c SHA256SUMS.txt && shasum -a 256 -c SHA256SUMS-native.txt)
```

If you downloaded only one file, pass `--ignore-missing` with **only** the checksum manifest that lists it (`SHA256SUMS.txt` for the wheel/sdist/SBOM, or `SHA256SUMS-native.txt` for a Unix native archive — passing both fails because the other manifest verifies zero files). Every line must end in `OK`.

### Windows

Run this in PowerShell, in the folder that holds the downloaded Windows release files (if you downloaded only `goodfence-0.17.0-win-x64.zip`, verify the ZIP and `SHA256SUMS-win.txt` first, extract the ZIP into that folder with `Expand-Archive`, then run the full check including `Get-AuthenticodeSignature` on the extracted `goodfence.exe`). It stops at the first check that fails.

```powershell gf:norun=needs-published-release
$ErrorActionPreference = 'Stop'
$publisher = 'CN=Austin Speelman, O=Austin Speelman, L=Monroe, S=wa, C=US'
gh attestation verify .\SHA256SUMS-win.txt --repo st-n/goodfence `
  --signer-workflow st-n/goodfence/.github/workflows/release.yml `
  --source-ref refs/tags/v0.17.0
if ($LASTEXITCODE -ne 0) { throw 'No valid attestation: SHA256SUMS-win.txt' }
foreach ($file in 'goodfence.exe', 'goodfence-0.17.0-win-x64.zip', 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'COPYRIGHT-library.html') {
  gh attestation verify $file --repo st-n/goodfence `
    --signer-workflow st-n/goodfence/.github/workflows/release.yml `
    --source-ref refs/tags/v0.17.0
  if ($LASTEXITCODE -ne 0) { throw "No valid attestation: $file" }
  $line = @(Get-Content .\SHA256SUMS-win.txt | Where-Object { $_ -match "^[0-9a-f]{64}  $([regex]::Escape($file))$" })
  if ($line.Count -ne 1) { throw "Not listed exactly once: $file" }
  if ((Get-FileHash ".\$file" -Algorithm SHA256).Hash -ne $line[0].Substring(0, 64)) { throw "Wrong SHA-256: $file" }
}
$sig = Get-AuthenticodeSignature .\goodfence.exe
if ($sig.Status -ne 'Valid') { throw "Signature status: $($sig.Status)" }
if ($sig.SignerCertificate.Subject -cne $publisher) { throw "Signed by: $($sig.SignerCertificate.Subject)" }
if ($null -eq $sig.TimeStamperCertificate) { throw 'No timestamp' }
'All checks passed'
```

The signing certificate is valid for a short time only. The RFC 3161 timestamp shows that it was valid when the program was signed.

### The signed tag

This check needs Git 2.34 or later and OpenSSH (`ssh-keygen`). OpenSSH checks the cryptographic signature against the registered release key below (the principal label identifies the signer entry and need not match the tagger email). Because this file lives in the same repository as the tag, cross-check the key out of band against GitHub’s account keys (`gh api users/st-n/ssh_signing_keys --jq '.[].key'`); a key taken only from this file protects against a swapped release asset, not a compromised repository. Save it once:

```bash gf:norun=maintainer-only
mkdir -p ~/.config/goodfence
echo '66749216+st-n@users.noreply.github.com namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJz+89NH60KxnfC5F9xch0nb1+IPw6+ErTK4z6bD77OF' > ~/.config/goodfence/release-signers
```

Then, in a clone of this repository (adjusting the wheel path if you downloaded it into `goodfence-0.17.0/`):

```bash gf:norun=needs-published-release
(
  set -euo pipefail
  git fetch origin refs/tags/v0.17.0:refs/tags/v0.17.0
  git -c gpg.ssh.allowedSignersFile="$HOME/.config/goodfence/release-signers" verify-tag refs/tags/v0.17.0
  commit="$(git rev-parse 'refs/tags/v0.17.0^{commit}')"
  gh attestation verify goodfence-0.17.0-py3-none-any.whl --repo st-n/goodfence \
    --signer-workflow st-n/goodfence/.github/workflows/release.yml \
    --source-ref refs/tags/v0.17.0 \
    --source-digest "$commit"
)
```

The last command fails unless the wheel was built from the commit that the tag names. Release tags are never moved or deleted; a fix gets a new version.
