#!/bin/sh
# Argument: the folder of project.godot below /work. Only shader files are copied into an empty project, so that no
# autoload, tool script or extension of the corpus can start.
set -eu
[ -f "$1/project.godot" ]
mkdir /scratch/project
cd "$1"
find . -type f \( -name '*.gdshader' -o -name '*.gdshaderinc' \) -exec cp --parents -t /scratch/project {} +
echo 'config_version=5' > /scratch/project/project.godot
/tools/godot/Godot_v4.8-stable_linux.x86_64 --headless --path /scratch/project --script /tools/godot-edges/edges.gd > /scratch/out 2> /scratch/err ||
  { cat /scratch/err >&2; exit 1; }
# Godot ends with 0 after a script error, too.
grep -qx END /scratch/out || { cat /scratch/out /scratch/err >&2; exit 1; }
sed -n 's/^EDGE //p' /scratch/out
