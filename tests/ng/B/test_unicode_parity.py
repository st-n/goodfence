"""Compare all Unicode scalars in order, including normalization and expansion boundaries."""
import hashlib
import subprocess
import sys
import unicodedata
from pathlib import Path


def test_fold_key_matches_python():
    # The Rust table is pinned to the CPython 3.14 Unicode database.
    if sys.version_info[:2] != (3, 14):
        subprocess.run(["python3.14", "-I", "-S", __file__], check=True)
        return
    check_fold_key()


def check_fold_key():
    digest = hashlib.sha256()
    for n in range(0x110000):
        if 0xD800 <= n <= 0xDFFF:
            continue
        folded = unicodedata.normalize("NFKC", chr(n)).casefold().encode()
        digest.update(bytes([len(folded)]))
        digest.update(folded)
    expected = Path(__file__).with_name("fold_key.sha256").read_text().strip()
    assert digest.hexdigest() == expected


if __name__ == "__main__":
    assert sys.version_info[:2] == (3, 14)
    check_fold_key()
