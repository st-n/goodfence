#!/usr/bin/env python3
"""Reproducible native Rust double-build driver, PE manifest renderer, signing hook, and wheel/ZIP stager."""

from __future__ import annotations

import argparse
import base64
import csv
import datetime
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Sequence

TEMPLATE_DIR = Path(__file__).resolve().parent
DEFAULT_SOURCE_DATE_EPOCH = 1700000000
# The systems that release.yml builds for, under the names of its archives.
RELEASE_TARGETS = {
    "linux-x64": "x86_64-unknown-linux-gnu",
    "linux-arm64": "aarch64-unknown-linux-gnu",
    "macos-arm64": "aarch64-apple-darwin",
    # Linked by llvm-mingw, because Visual Studio would make the program need, or contain, Microsoft's C runtime.
    "win-x64": "x86_64-pc-windows-gnullvm",
}
# The release of github.com/mstorsjo/llvm-mingw that release.yml installs. Its MinGW-w64 and libunwind become part of goodfence.exe:
# before you take another one, compare the licenses with docs/THIRD_PARTY_NOTICES.md.
LLVM_MINGW = "20261215"
_PEP440_PRERELEASE_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)*)-([A-Za-z0-9]+)\.?([0-9]+)?$")
_SEMVER_NUMS_RE = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)(?:[^0-9]*([0-9]+))?")
_FORBIDDEN_RELEASE_FEATURES = frozenset({"failpoints", "windows-soak"})


class ReproducibilityError(RuntimeError):
    """Raised when build A and build B are not byte-for-byte identical."""


class SigningError(RuntimeError):
    """Raised when the owner-controlled signing hook fails or is missing when required."""


@dataclass(frozen=True)
class NativeBuildReceipt:
    version: str
    pep440_version: str
    target_triple: str
    binary_path: str
    binary_name: str
    sha256: str
    size_bytes: int
    build_a_sha256: str
    build_b_sha256: str
    reproducible: bool
    signed: bool
    pre_sign_sha256: str | None = None
    pe_manifest_path: str | None = None
    pe_version_rc_path: str | None = None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_cargo_version(rust_dir: Path) -> str:
    cargo_toml = rust_dir / "Cargo.toml"
    doc = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    ver = doc.get("package", {}).get("version")
    if not isinstance(ver, str) or not ver.strip():
        raise ValueError(f"missing [package].version in {cargo_toml}")
    return ver.strip()


def cargo_version_to_pep440(version: str) -> str:
    """Convert Cargo SemVer (e.g. `0.12.0-ng.1`) to a strict PEP 440 wheel version."""
    m = _PEP440_PRERELEASE_RE.fullmatch(version)
    if not m:
        return version
    base, tag, num = m.group(1), m.group(2).lower(), m.group(3) or "0"
    if tag in ("a", "alpha"):
        return f"{base}a{num}"
    if tag in ("b", "beta"):
        return f"{base}b{num}"
    if tag in ("rc",):
        return f"{base}rc{num}"
    return f"{base}.dev{num}"


def version_to_pe_quad(version: str) -> tuple[int, int, int, int]:
    m = _SEMVER_NUMS_RE.match(version)
    if not m:
        raise ValueError(f"cannot parse numeric Windows PE version from {version!r}")
    parts = [int(m.group(i) or 0) for i in range(1, 5)]
    if any(p < 0 or p > 65535 for p in parts):
        raise ValueError(f"PE version components must fit uint16: {parts}")
    return (parts[0], parts[1], parts[2], parts[3])


def host_target_triple() -> str:
    """Return the Rust host target triple via `rustc -vV`, falling back to platform heuristics."""
    proc = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=False)
    if proc.returncode == 0:
        for line in proc.stdout.splitlines():
            if line.startswith("host:"):
                return line.split(":", 1)[1].strip()
    mach = platform.machine().lower()
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "aarch64-pc-windows-msvc" if "arm" in mach or "aarch64" in mach else "x86_64-pc-windows-msvc"
    if sys_name == "darwin":
        return "aarch64-apple-darwin" if "arm" in mach or "aarch64" in mach else "x86_64-apple-darwin"
    return "aarch64-unknown-linux-gnu" if "aarch64" in mach else "x86_64-unknown-linux-gnu"


def default_platform_tag(target_triple: str) -> str:
    t = target_triple.lower()
    if "windows" in t:
        return "win_arm64" if "aarch64" in t else "win_amd64"
    if "darwin" in t:
        # MACOSX_DEPLOYMENT_TARGET of the release build.
        return "macosx_13_0_arm64" if "aarch64" in t else "macosx_13_0_x86_64"
    if "musl" in t:
        return "musllinux_1_2_aarch64" if "aarch64" in t else "musllinux_1_2_x86_64"
    # GLIBC_MAX of the release build. A lower number would install a program that cannot start.
    return "manylinux_2_28_aarch64" if "aarch64" in t else "manylinux_2_28_x86_64"


def _pe_processor_arch(target_triple: str | None) -> str:
    if target_triple and ("aarch64" in target_triple.lower() or "arm64" in target_triple.lower()):
        return "arm64"
    return "amd64"


def render_pe_templates(version: str, out_dir: Path, *, target_triple: str | None = None) -> tuple[Path, Path]:
    """Render deterministic Windows PE `asInvoker` manifest and `version.rc` from repo templates."""
    quad = version_to_pe_quad(version)
    dot4 = ".".join(str(p) for p in quad)
    comma4 = ",".join(str(p) for p in quad)
    arch = _pe_processor_arch(target_triple)
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest_tpl = (TEMPLATE_DIR / "goodfence.exe.manifest").read_text(encoding="utf-8")
    manifest_out = out_dir / "goodfence.exe.manifest"
    manifest_body = manifest_tpl.replace("@VERSION_DOT4@", dot4).replace("@PROCESSOR_ARCH@", arch)
    manifest_out.write_text(manifest_body, encoding="utf-8", newline="\n")

    rc_tpl = (TEMPLATE_DIR / "version.rc").read_text(encoding="utf-8")
    rc_out = out_dir / "version.rc"
    rc_body = (
        rc_tpl.replace("@MANIFEST_FILE@", manifest_out.name)
        .replace("@VERSION_COMMA@", comma4)
        .replace("@VERSION_STR@", version)
    )
    rc_out.write_text(rc_body, encoding="utf-8", newline="\n")
    return manifest_out, rc_out


def _toml_str_array(items: Sequence[str]) -> str:
    return "[" + ",".join(json.dumps(x) for x in items) + "]"


def _deterministic_cargo_env(source_date_epoch: int) -> dict[str, str]:
    strip_exact = {
        "RUSTFLAGS",
        "RUSTDOCFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
    }
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in strip_exact
        and not k.startswith("GOODFENCE_FAILPOINT")
        and not (k.startswith("CARGO_TARGET_") and k.endswith("_RUSTFLAGS"))
    }
    env["CARGO_INCREMENTAL"] = "0"
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    env["SOURCE_DATE_EPOCH"] = str(source_date_epoch)
    env["ZERO_AR_DATE"] = "1"
    return env


def _binary_filename(target_triple: str) -> str:
    return "goodfence.exe" if "windows" in target_triple.lower() else "goodfence"


def _mingw_linker(target_triple: str) -> str:
    """Return the path of llvm-mingw's linker from Cargo's own variable, which the workflows set too.

    It finds its other parts beside itself. So nothing of its folder, which has many programs, has to be in PATH."""
    setting = f"CARGO_TARGET_{target_triple.upper().replace('-', '_')}_LINKER"
    linker = os.environ.get(setting, "")
    if not os.path.isabs(linker) or not os.path.isfile(linker):
        raise FileNotFoundError(f"{setting}={linker or '(not set)'}: unpack llvm-mingw {LLVM_MINGW} (UCRT) from https://github.com/mstorsjo/llvm-mingw/"
                                f"releases and set this variable to the absolute path of its {target_triple.partition('-')[0]}-w64-mingw32-clang")
    return linker


def build_single_native(
    rust_src_dir: Path,
    work_root: Path,
    *,
    target_triple: str | None = None,
    release: bool = True,
    features: Sequence[str] = (),
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    offline: bool = False,
) -> Path:
    """Copy `rust/` to a clean root and compile via Cargo with `--remap-path-prefix` (never setting RUSTFLAGS)."""
    resolved_target = target_triple or host_target_triple()
    linker = _mingw_linker(resolved_target) if resolved_target.lower().endswith("-windows-gnullvm") else None
    rust_abs = rust_src_dir.resolve()
    if not (rust_abs / "Cargo.toml").is_file() or not (rust_abs / "Cargo.lock").is_file():
        raise FileNotFoundError(f"expected Cargo.toml and Cargo.lock under {rust_abs}")

    staged_rust = work_root.resolve() / "rust"
    if staged_rust.exists():
        shutil.rmtree(staged_rust)
    shutil.copytree(rust_abs, staged_rust, ignore=shutil.ignore_patterns("target", ".git"))

    cargo_home = os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))
    rustup_home = os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup"))
    target_dir = staged_rust / "target"
    # rustc uses the last matching prefix. The toolchain may live outside a hermetic HOME.
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], cwd=staged_rust, text=True).strip()
    remaps = [
        f"--remap-path-prefix={Path.home()}=/home-remapped",
        f"--remap-path-prefix={rustup_home}=/rustup-home",
        f"--remap-path-prefix={cargo_home}=/cargo-home",
        f"--remap-path-prefix={sysroot}=/rust-sysroot",
        f"--remap-path-prefix={staged_rust}=/goodfence-src",
        f"--remap-path-prefix={target_dir}=/goodfence-target",
    ]
    if "windows" in resolved_target.lower() and "msvc" in resolved_target.lower():
        remaps.extend(["-C", "link-arg=/BREPRO"])
    elif linker:
        # Without crt-static the program needs libunwind.dll; without the other flag it contains the time of the build.
        remaps.extend(["-C", "link-arg=-Wl,--no-insert-timestamp", "-C", "target-feature=+crt-static"])
    elif "darwin" in resolved_target.lower():
        remaps.extend(["-C", f"link-arg=-Wl,-oso_prefix,{staged_rust.as_posix()}/"])

    # A test feature that somebody adds to `default` must not reach a release.
    cmd = ["cargo", "build", "--locked", "--no-default-features", "--config", f"build.rustflags={_toml_str_array(remaps)}"]
    if linker:  # stronger than a linker in Cargo's settings
        cmd.extend(["--config", f"target.{resolved_target}.linker={json.dumps(linker)}"])
    if release:
        cmd.append("--release")
    if target_triple:
        cmd.extend(["--target", target_triple])
    if features:
        cmd.extend(["--features", ",".join(features)])
    if offline:
        cmd.append("--offline")

    proc = subprocess.run(
        cmd,
        cwd=str(staged_rust),
        env=_deterministic_cargo_env(source_date_epoch),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"cargo build failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")

    profile_dir = "release" if release else "debug"
    bin_name = _binary_filename(resolved_target)
    if target_triple:
        binary_path = target_dir / target_triple / profile_dir / bin_name
    else:
        binary_path = target_dir / profile_dir / bin_name
    if not binary_path.is_file():
        raise FileNotFoundError(f"expected compiled binary at {binary_path}")
    return binary_path


def compare_reproducible_binaries(path_a: Path, path_b: Path) -> tuple[str, int]:
    """Assert exact byte-for-byte identity between two compiled binaries; fail closed on any diff."""
    bytes_a = path_a.read_bytes()
    bytes_b = path_b.read_bytes()
    sha_a = sha256_bytes(bytes_a)
    sha_b = sha256_bytes(bytes_b)
    if bytes_a != bytes_b or sha_a != sha_b:
        min_len = min(len(bytes_a), len(bytes_b))
        first_diff = next((i for i in range(min_len) if bytes_a[i] != bytes_b[i]), min_len)
        raise ReproducibilityError(
            f"non-deterministic native build: "
            f"build A ({len(bytes_a)} bytes, sha256={sha_a}) != "
            f"build B ({len(bytes_b)} bytes, sha256={sha_b}); first differing byte at offset {first_diff}"
        )
    return sha_a, len(bytes_a)


def sign_artifact(
    artifact_path: Path,
    *,
    sign_cmd: Sequence[str] | None = None,
    sign_hook: Callable[[Path], None] | None = None,
    require_signed: bool = False,
) -> tuple[bool, str, str]:
    """Invoke owner-controlled Azure Artifact Signing hook (zero secrets stored in repo)."""
    pre_sha = sha256_file(artifact_path)
    if sign_cmd is None and sign_hook is None:
        if require_signed:
            raise SigningError("signing is required (--require-signed) but no --sign-cmd or sign_hook was provided")
        return False, pre_sha, pre_sha

    if sign_hook is not None:
        sign_hook(artifact_path)
    if sign_cmd is not None:
        if not sign_cmd:
            raise SigningError("--sign-cmd must not be empty")
        expanded = [arg.replace("{artifact}", str(artifact_path)) for arg in sign_cmd]
        if str(artifact_path) not in expanded:
            expanded.append(str(artifact_path))
        proc = subprocess.run(expanded, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise SigningError(
                f"signing command failed ({proc.returncode}): {' '.join(expanded)}\n{proc.stdout}\n{proc.stderr}"
            )

    if not artifact_path.is_file() or artifact_path.stat().st_size == 0:
        raise SigningError(f"signed artifact missing or empty after signing: {artifact_path}")
    post_sha = sha256_file(artifact_path)
    return True, pre_sha, post_sha


def build_reproducible_native(
    *,
    rust_dir: Path,
    out_dir: Path,
    target_triple: str | None = None,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    sign_cmd: Sequence[str] | None = None,
    sign_hook: Callable[[Path], None] | None = None,
    require_signed: bool = False,
    emit_pe_templates: bool = True,
    offline: bool = False,
    features: Sequence[str] = (),
) -> NativeBuildReceipt:
    """Build `rust/` twice in two distinct clean roots, assert exact SHA-256 identity, and optionally sign."""
    forbidden = _FORBIDDEN_RELEASE_FEATURES & {f.strip() for f in features}
    if forbidden:
        raise ValueError(f"refusing to build release artifact with forbidden features: {sorted(forbidden)}")

    rust_abs = rust_dir.resolve()
    out_abs = out_dir.resolve()
    out_abs.mkdir(parents=True, exist_ok=True)
    version = read_cargo_version(rust_abs)
    pep440_version = cargo_version_to_pep440(version)
    resolved_target = target_triple or host_target_triple()

    with tempfile.TemporaryDirectory(prefix="gf_repro_a_") as dir_a, tempfile.TemporaryDirectory(
        prefix="gf_repro_b_distinct_length_"
    ) as dir_b:
        root_a = Path(dir_a) / "alpha"
        root_b = Path(dir_b) / "beta_reproducibility_check"
        bin_a = build_single_native(
            rust_abs,
            root_a,
            target_triple=target_triple,
            release=True,
            features=features,
            source_date_epoch=source_date_epoch,
            offline=offline,
        )
        bin_b = build_single_native(
            rust_abs,
            root_b,
            target_triple=target_triple,
            release=True,
            features=features,
            source_date_epoch=source_date_epoch,
            offline=offline,
        )
        repro_sha, repro_size = compare_reproducible_binaries(bin_a, bin_b)
        bin_name = _binary_filename(resolved_target)
        staged_bin = out_abs / bin_name
        shutil.copyfile(bin_a, staged_bin)
        if "windows" not in resolved_target.lower():
            staged_bin.chmod(0o755)

    pe_manifest_path: str | None = None
    pe_version_rc_path: str | None = None
    if emit_pe_templates:
        m_path, rc_path = render_pe_templates(version, out_abs / "pe", target_triple=resolved_target)
        pe_manifest_path, pe_version_rc_path = str(m_path), str(rc_path)

    signed, pre_sha, final_sha = sign_artifact(
        staged_bin,
        sign_cmd=sign_cmd,
        sign_hook=sign_hook,
        require_signed=require_signed,
    )
    final_size = staged_bin.stat().st_size
    (out_abs / f"{bin_name}.sha256").write_text(f"{final_sha}  {bin_name}\n", encoding="utf-8", newline="\n")

    return NativeBuildReceipt(
        version=version,
        pep440_version=pep440_version,
        target_triple=resolved_target,
        binary_path=str(staged_bin),
        binary_name=bin_name,
        sha256=final_sha,
        size_bytes=final_size,
        build_a_sha256=repro_sha,
        build_b_sha256=repro_sha,
        reproducible=True,
        signed=signed,
        pre_sign_sha256=pre_sha if signed else None,
        pe_manifest_path=pe_manifest_path,
        pe_version_rc_path=pe_version_rc_path,
    )


def _zip_timestamp(source_date_epoch: int) -> tuple[int, int, int, int, int, int]:
    dt = datetime.datetime.fromtimestamp(max(source_date_epoch, 315532800), tz=datetime.timezone.utc)
    return (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)


def _write_det_zip_entry(
    zf: zipfile.ZipFile,
    name: str,
    data: bytes,
    *,
    mode: int,
    timestamp: tuple[int, int, int, int, int, int],
) -> None:
    zi = zipfile.ZipInfo(filename=name, date_time=timestamp)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3  # Unix permissions preserved consistently across hosts
    zi.external_attr = (mode & 0xFFFF) << 16
    zf.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED)


def _format_wheel_record(entries: dict[str, bytes], record_path: str) -> bytes:
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    for name in sorted(entries):
        if name == record_path:
            continue
        raw = entries[name]
        b64 = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
        writer.writerow((name, f"sha256={b64}", str(len(raw))))
    writer.writerow((record_path, "", ""))
    return buf.getvalue().encode("utf-8")


def package_description(version: str, readme: str) -> str:
    """The README for PyPI, where a link to a file of the repository leads nowhere: it names the file at the tag instead."""
    parts = re.split(r"(^```.*?^```$)", readme, flags=re.M | re.S)  # code stands at the odd places and stays as it is
    parts[::2] = [re.sub(r"(?<=\]\()(?![a-z][a-z0-9+.-]*:|[#/])(?=[^)\s])", f"https://github.com/st-n/goodfence/blob/v{version}/", part) for part in parts[::2]]
    return "".join(parts)


def package_metadata(version: str, license_files: Sequence[str]) -> bytes:
    """Return the core metadata that PyPI shows, from pyproject.toml and the README."""
    root, version = TEMPLATE_DIR.parents[1], cargo_version_to_pep440(version)
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    lines = ["Metadata-Version: 2.4", "Name: goodfence", f"Version: {version}", f"Summary: {project['description']}",
             *(f"Project-URL: {name}, {url}" for name, url in project["urls"].items()), f"License-Expression: {project['license']}",
             *(f"License-File: {name}" for name in license_files), f"Keywords: {','.join(project['keywords'])}",
             *(f"Classifier: {name}" for name in project["classifiers"]), f"Requires-Python: {project['requires-python']}",
             "Description-Content-Type: text/markdown", "", package_description(version, (root / "README.md").read_text(encoding="utf-8"))]
    return "\n".join(lines).encode("utf-8")


def build_platform_wheel(
    *,
    binary_path: Path,
    version: str,
    platform_tag: str,
    license_path: Path,
    notice_paths: Sequence[Path] = (),
    out_dir: Path,
    python_tag: str = "py3",
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    binary_name: str | None = None,
) -> Path:
    """Stage a deterministic wheel: the program, its notices, and the module that starts it for `python -m goodfence`."""
    if platform_tag == "any" or not re.fullmatch(r"[a-z0-9_]+(?:\.[a-z0-9_]+)*", platform_tag):
        raise ValueError(f"invalid platform wheel tag: {platform_tag!r}")
    if not re.fullmatch(r"(?:py3|cp3[0-9]+)", python_tag):
        raise ValueError(f"invalid python tag: {python_tag!r}")

    pep_ver = cargo_version_to_pep440(version)
    bin_name = binary_name or binary_path.name
    if bin_name not in ("goodfence", "goodfence.exe"):
        raise ValueError(f"native entrypoint binary must be goodfence or goodfence.exe, got {bin_name!r}")

    dist_info = f"goodfence-{pep_ver}.dist-info"
    data_scripts = f"goodfence-{pep_ver}.data/scripts/{bin_name}"
    record_path = f"{dist_info}/RECORD"
    tag = f"{python_tag}-none-{platform_tag}"
    wheel_name = f"goodfence-{pep_ver}-{tag}.whl"
    out_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = out_dir / wheel_name

    wheel_meta = (
        "Wheel-Version: 1.0\n"
        "Generator: goodfence-native-builder\n"
        "Root-Is-Purelib: false\n"
        f"Tag: {tag}\n"
    ).encode("utf-8")

    entries: dict[str, bytes] = {
        data_scripts: binary_path.read_bytes(),
        "goodfence.py": (TEMPLATE_DIR / "wheel_module.py").read_text(encoding="utf-8").encode(),
        f"{dist_info}/METADATA": package_metadata(version, ["LICENSE", *(path.name for path in notice_paths)]),
        f"{dist_info}/WHEEL": wheel_meta,
        f"{dist_info}/licenses/LICENSE": license_path.read_bytes(),
        **{f"{dist_info}/licenses/{path.name}": path.read_bytes() for path in notice_paths},
    }
    entries[record_path] = _format_wheel_record(entries, record_path)

    ts = _zip_timestamp(source_date_epoch)
    with zipfile.ZipFile(wheel_path, "w") as zf:
        for name in sorted(entries):
            mode = 0o100755 if name == data_scripts else 0o100644
            _write_det_zip_entry(zf, name, entries[name], mode=mode, timestamp=ts)
    return wheel_path


def build_release_zip(
    *,
    binary_path: Path,
    version: str,
    target_triple: str,
    license_path: Path,
    readme_path: Path | None,
    out_dir: Path,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    binary_name: str | None = None,
) -> Path:
    """Stage a deterministic GitHub Releases / WinGet / Scoop ZIP archive."""
    bin_name = binary_name or binary_path.name
    out_dir.mkdir(parents=True, exist_ok=True)
    zip_path = out_dir / f"goodfence-{version}-{target_triple}.zip"
    entries: dict[str, tuple[bytes, int]] = {
        bin_name: (binary_path.read_bytes(), 0o100755),
        "LICENSE": (license_path.read_bytes(), 0o100644),
    }
    if readme_path is not None and readme_path.is_file():
        entries["README.md"] = (readme_path.read_bytes(), 0o100644)

    ts = _zip_timestamp(source_date_epoch)
    with zipfile.ZipFile(zip_path, "w") as zf:
        for name in sorted(entries):
            data, mode = entries[name]
            _write_det_zip_entry(zf, name, data, mode=mode, timestamp=ts)
    return zip_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Reproducible double-build driver for Goodfence native Rust binary")
    ap.add_argument("--rust-dir", type=Path, default=TEMPLATE_DIR.parent.parent / "rust")
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--target", default=None)
    ap.add_argument("--source-date-epoch", type=int, default=DEFAULT_SOURCE_DATE_EPOCH)
    ap.add_argument("--sign-cmd", nargs="+", default=None, help="Owner-controlled signing command (use {artifact})")
    ap.add_argument("--require-signed", action="store_true")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    try:
        receipt = build_reproducible_native(
            rust_dir=args.rust_dir,
            out_dir=args.out_dir,
            target_triple=args.target,
            source_date_epoch=args.source_date_epoch,
            sign_cmd=args.sign_cmd,
            require_signed=args.require_signed,
            offline=args.offline,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(asdict(receipt), indent=2, sort_keys=True))
    else:
        print(
            f"REPRODUCIBLE BUILD PASS: {receipt.binary_name} "
            f"sha256={receipt.sha256} size={receipt.size_bytes} signed={receipt.signed}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
