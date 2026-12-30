"""Starts the program of this installation. Hook entries of older versions call `python -m goodfence`."""
import os
import subprocess
import sys
from importlib.metadata import distributions

if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    # The installer wrote down where it put the program. PATH could name another one.
    listed = [str(f.locate()) for d in distributions(name="goodfence", path=[here]) for f in d.files or ()
              if f.name in ("goodfence", "goodfence.exe")]
    if len(listed) != 1 or not os.path.isfile(listed[0]):
        print("goodfence: its program is missing; install goodfence again", file=sys.stderr)
        sys.exit(2)
    command = [os.path.abspath(listed[0]), *sys.argv[1:]]
    if os.name == "nt":  # There, exec returns to the caller before the program has an answer.
        sys.exit(subprocess.call(command))
    os.execv(command[0], command)
