"""Deterministic release channel manifest generators (GitHub Releases ZIP, WinGet YAML, Scoop JSON)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}(?:[-+.][A-Za-z0-9.-]+)?$")
_HTTPS_URL_RE = re.compile(r"^https://[^\s\"'<>]+$")


def _validate_sha256(value: str, label: str) -> str:
    if not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{label} must be a 64-character hex SHA-256 digest, got {value!r}")
    return value.lower()


def _validate_version(version: str) -> str:
    if not _VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid release version: {version!r}")
    return version


def _validate_url(url: str, label: str) -> str:
    if not _HTTPS_URL_RE.fullmatch(url):
        raise ValueError(f"{label} must be an https:// URL, got {url!r}")
    return url


def _yaml_scalar(value: str) -> str:
    if any(ch in value for ch in (":", "#", "{", "}", "[", "]", ",", "&", "*", "!", "|", ">", "'", '"', "%", "@", "`", "\n", "\r")):
        return json.dumps(value)
    return value


@dataclass(frozen=True)
class ChannelManifestInputs:
    version: str
    target_triple: str
    binary_name: str
    binary_sha256: str
    archive_name: str
    archive_sha256: str
    archive_url: str
    publisher_id: str = "st-n.goodfence"
    publisher_name: str = "Goodfence Contributors"
    package_name: str = "Goodfence"
    homepage: str = "https://github.com/st-n/goodfence"
    license_id: str = "Apache-2.0"
    signer_subject: str | None = None
    signer_thumbprint: str | None = None
    signed: bool = False


def render_github_release_zip_manifest(spec: ChannelManifestInputs) -> str:
    """Render deterministic JSON manifest for the GitHub Releases ZIP distribution."""
    ver = _validate_version(spec.version)
    bin_sha = _validate_sha256(spec.binary_sha256, "binary_sha256")
    arc_sha = _validate_sha256(spec.archive_sha256, "archive_sha256")
    url = _validate_url(spec.archive_url, "archive_url")
    payload = {
        "schema": "goodfence-release-zip/1",
        "version": ver,
        "target": spec.target_triple,
        "archive": {
            "filename": spec.archive_name,
            "sha256": arc_sha,
            "url": url,
        },
        "binary": {
            "filename": spec.binary_name,
            "sha256": bin_sha,
            "signed": bool(spec.signed),
            "signer_subject": spec.signer_subject,
            "signer_thumbprint": spec.signer_thumbprint.lower() if spec.signer_thumbprint else None,
        },
        "license": spec.license_id,
        "homepage": _validate_url(spec.homepage, "homepage"),
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_winget_manifests(spec: ChannelManifestInputs) -> dict[str, str]:
    """Render deterministic WinGet 1.6.0 multi-file YAML manifest set pinned to exact SHA-256."""
    ver = _validate_version(spec.version)
    arc_sha = _validate_sha256(spec.archive_sha256, "archive_sha256").upper()
    _validate_sha256(spec.binary_sha256, "binary_sha256")
    url = _validate_url(spec.archive_url, "archive_url")
    homepage = _validate_url(spec.homepage, "homepage")
    pkg_id = spec.publisher_id
    arch = "arm64" if "aarch64" in spec.target_triple or "arm64" in spec.target_triple else "x64"

    version_yaml = "\n".join([
        "# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.1.6.0.schema.json",
        f"PackageIdentifier: {_yaml_scalar(pkg_id)}",
        f"PackageVersion: {_yaml_scalar(ver)}",
        "DefaultLocale: en-US",
        "ManifestType: version",
        "ManifestVersion: 1.6.0",
        "",
    ])

    installer_yaml = "\n".join([
        "# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.1.6.0.schema.json",
        f"PackageIdentifier: {_yaml_scalar(pkg_id)}",
        f"PackageVersion: {_yaml_scalar(ver)}",
        "InstallerType: zip",
        "NestedInstallerType: portable",
        "NestedInstallerFiles:",
        f"  - RelativeFilePath: {_yaml_scalar(spec.binary_name)}",
        "    PortableCommandAlias: goodfence",
        "Installers:",
        f"  - Architecture: {arch}",
        f"    InstallerUrl: {_yaml_scalar(url)}",
        f"    InstallerSha256: {arc_sha}",
        "ManifestType: installer",
        "ManifestVersion: 1.6.0",
        "",
    ])

    locale_yaml = "\n".join([
        "# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.1.6.0.schema.json",
        f"PackageIdentifier: {_yaml_scalar(pkg_id)}",
        f"PackageVersion: {_yaml_scalar(ver)}",
        "PackageLocale: en-US",
        f"Publisher: {_yaml_scalar(spec.publisher_name)}",
        f"PublisherUrl: {_yaml_scalar(homepage)}",
        f"PackageName: {_yaml_scalar(spec.package_name)}",
        f"PackageUrl: {_yaml_scalar(homepage)}",
        f"License: {_yaml_scalar(spec.license_id)}",
        "ShortDescription: Zero-dependency structural ratchets and native lease-check engine",
        "ManifestType: defaultLocale",
        "ManifestVersion: 1.6.0",
        "",
    ])

    return {
        f"{pkg_id}.yaml": version_yaml,
        f"{pkg_id}.installer.yaml": installer_yaml,
        f"{pkg_id}.locale.en-US.yaml": locale_yaml,
    }


def render_scoop_manifest(spec: ChannelManifestInputs) -> str:
    """Render deterministic Scoop bucket JSON manifest pinned to exact archive SHA-256."""
    ver = _validate_version(spec.version)
    arc_sha = _validate_sha256(spec.archive_sha256, "archive_sha256")
    _validate_sha256(spec.binary_sha256, "binary_sha256")
    url = _validate_url(spec.archive_url, "archive_url")
    homepage = _validate_url(spec.homepage, "homepage")
    arch_key = "arm64" if "aarch64" in spec.target_triple or "arm64" in spec.target_triple else "64bit"

    doc = {
        "version": ver,
        "description": "Zero-dependency structural ratchets and native lease-check engine",
        "homepage": homepage,
        "license": spec.license_id,
        "architecture": {
            arch_key: {
                "url": url,
                "hash": f"sha256:{arc_sha}",
            },
        },
        "bin": spec.binary_name,
        "checkver": "github",
        "autoupdate": {
            "architecture": {
                arch_key: {
                    "url": f"{homepage}/releases/download/v$version/goodfence-$version-{spec.target_triple}.zip",
                },
            },
        },
    }
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def write_channel_manifests(spec: ChannelManifestInputs, out_dir: Path) -> dict[str, Path]:
    """Write deterministic GitHub Releases ZIP, WinGet YAML, and Scoop JSON manifests."""
    out_abs = out_dir.resolve()
    winget_dir = out_abs / "winget"
    scoop_dir = out_abs / "scoop"
    release_dir = out_abs / "github-release"
    for d in (winget_dir, scoop_dir, release_dir):
        d.mkdir(parents=True, exist_ok=True)

    written: dict[str, Path] = {}

    gh_path = release_dir / f"goodfence-{spec.version}-{spec.target_triple}.manifest.json"
    gh_path.write_text(render_github_release_zip_manifest(spec), encoding="utf-8", newline="\n")
    written["github_release"] = gh_path

    for name, body in sorted(render_winget_manifests(spec).items()):
        p = winget_dir / name
        p.write_text(body, encoding="utf-8", newline="\n")
        written[f"winget/{name}"] = p

    scoop_path = scoop_dir / "goodfence.json"
    scoop_path.write_text(render_scoop_manifest(spec), encoding="utf-8", newline="\n")
    written["scoop"] = scoop_path

    return written
