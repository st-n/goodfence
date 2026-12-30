"""Exercise archive membership separately from metadata and digest validation."""

import io
from pathlib import Path
import tarfile
import zipfile

import pytest

from tests.test_export_verifier import INVENTORY, _refresh_record, _run_verifier


@pytest.mark.parametrize("archive", ["wheel", "sdist"])
@pytest.mark.parametrize("issue", ["unexpected", "missing"])
def test_unexpected_and_missing_archive_members(
    tmp_path: Path, built_dist: tuple[Path, Path], archive: str, issue: str
) -> None:
    wheel, sdist = built_dist
    add = issue == "unexpected"
    member = "goodfence/unlisted.py" if add else "goodfence/terminal.py"
    if archive == "wheel":
        changed = tmp_path / wheel.name
        with zipfile.ZipFile(wheel) as src, zipfile.ZipFile(changed, "w") as dst:
            for name in src.namelist():
                if name != member:
                    dst.writestr(name, src.read(name))
            if add:
                dst.writestr(member, b"")
        _refresh_record(changed)
    else:
        changed = tmp_path / sdist.name
        path = f"{sdist.name.removesuffix('.tar.gz')}/src/{member}"
        with tarfile.open(sdist, "r:gz") as src, tarfile.open(changed, "w:gz") as dst:
            for info in src:
                if info.name != path:
                    dst.addfile(info, src.extractfile(info) if info.isfile() else None)
            if add:
                dst.addfile(tarfile.TarInfo(path), io.BytesIO())
        member = f"goodfence-<VERSION>/src/{member}"

    rc, result = _run_verifier(f"--{archive}", str(changed))
    assert rc == 1
    assert result["findings"] == [{
        "kind": f"inventory-{issue}",
        "location": changed.name,
        "detail": f"{issue} {archive} member {member!r}",
    }]


def test_replaced_inventory_entry(tmp_path: Path, built_dist: tuple[Path, Path]) -> None:
    wheel, sdist = built_dist
    manifest = tmp_path / "INVENTORY.txt"
    manifest.write_text(INVENTORY.read_text().replace("goodfence/terminal.py", "goodfence/renamed.py", 1))
    rc, result = _run_verifier("--wheel", str(wheel), "--sdist", str(sdist), "--inventory", str(manifest))
    assert rc == 1
    assert [f["detail"] for f in result["findings"]] == [
        "unexpected wheel member 'goodfence/terminal.py'",
        "missing wheel member 'goodfence/renamed.py'",
    ]
