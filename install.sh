#!/bin/sh
set -eu
if [ "$#" -ne 2 ] || [ "$1" != "--dest" ] || [ -z "$2" ]; then
    printf '%s\n' "Usage: ./install.sh --dest NEW_DIRECTORY" >&2
    exit 3
fi
case "$2" in
    /*) dest=$2 ;;
    *) dest=./$2 ;;
esac
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
skill_src=$source_dir
if [ -f "$source_dir/skills/tarebeam/SKILL.md" ]; then
    skill_src="$source_dir/skills/tarebeam"
fi
mkdir -- "$dest"
cp -- "$skill_src/SKILL.md" "$source_dir/LICENSE" "$source_dir/VERSION" "$dest/"
cp -R -- "$source_dir/references" "$source_dir/schemas" "$dest/"
mkdir -- "$dest/examples"
cp -R -- "$source_dir/examples/paired-eval" "$dest/examples/"
mkdir -- "$dest/scripts"
for file in tarebeam tarebeam.py tarebeam_core.py tarebeam_compare.py tarebeam_evidence.py tarebeam_inspect.py tarebeam_matrix.py tarebeam_traces.py; do
    cp -- "$source_dir/scripts/$file" "$dest/scripts/"
done
printf 'Installed offline bundle: %s\n' "$dest"
