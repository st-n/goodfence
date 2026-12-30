#!/usr/bin/env bash
# Run the fuzz targets, several at a time, and say at the end whether all of them held.
#
#   ./campaign.sh [-t SECONDS] [-j JOBS] [-o OUT] [-r REPOSITORY]... [TARGET...]
#
# Default: 3600 seconds for each target, 4 at a time, everything below ./target/campaign.
# A second run with the same OUT goes on with its corpus. Needs Linux, git, python3 (3.11
# or later), cargo-fuzz and a nightly toolchain; the default toolchain does not change.
set -euo pipefail
cd "$(dirname "$0")"

seconds=3600 jobs=4 out=$PWD/target/campaign repositories=()
while getopts t:j:o:r: flag; do
    case $flag in
        t) seconds=$OPTARG ;;
        j) jobs=$OPTARG ;;
        o) out=$OPTARG ;;
        r) repositories+=("$OPTARG") ;;
        *) exit 2 ;;
    esac
done
shift $((OPTIND - 1))
mkdir -p "$out"/{log,artifacts,scratch}
out=$(cd "$out" && pwd)

finish() { echo "FUZZ CAMPAIGN: $1"; exit "$2"; }

mapfile -t all < <(sed -n '/^\[\[bin\]\]/{n;s/name = "\(.*\)"/\1/p}' Cargo.toml)
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=("${all[@]}")

python3 -I seeds.py "$out" ${repositories[@]+"${repositories[@]}"} >"$out/log/seeds.txt" || finish "NOT RUN, no seeds" 2
cargo +nightly fuzz build --sanitizer none --codegen-units 16 --target-dir "$out/build" >"$out/log/build.txt" 2>&1 \
    || finish "NOT RUN, the build failed, see $out/log/build.txt" 2
bin=$(echo "$out"/build/*/release)

one() {
    local target=$1 begin=$SECONDS end=$((SECONDS + seconds)) runs=0 log=$out/log/$1.txt dict=()
    mkdir -p "$out/corpus/$target" "$out/artifacts/$target"
    [ ! -f "$out/dict/$target.dict" ] || dict=(-dict="$out/dict/$target.dict")
    : >"$log"
    # `check` reads its files in threads with stacks of 2 MiB. Hold the main thread to the same.
    ulimit -s 2048
    # What failed the last time joins the corpus once it is repaired.
    for old in "$out/artifacts/$target"/*; do
        [ -f "$old" ] && TMPDIR=$out/scratch GOODFENCE_FUZZ_ALL=1 "$bin/$target" -timeout=60 "$old" >/dev/null 2>&1 \
            && mv "$old" "$out/corpus/$target/"
    done
    # A finding ends the process. Go on until the time is over, but not for ever.
    while [ $((end - SECONDS)) -gt 0 ] && [ $runs -lt 20 ]; do
        runs=$((runs + 1))
        if TMPDIR=$out/scratch nice -n 10 "$bin/$target" "$out/corpus/$target" ${dict[@]+"${dict[@]}"} \
            -max_total_time=$((end - SECONDS)) -max_len=6000 -timeout=60 -report_slow_units=60 -rss_limit_mb=2000 \
            -print_final_stats=1 -artifact_prefix="$out/artifacts/$target/" >>"$log" 2>&1; then
            break
        fi
    done
    row "$target" $((SECONDS - begin))
}

row() {
    local log=$out/log/$1.txt
    awk -v name="$1" -v time="$2" -v found="$(find "$out/artifacts/$1" -type f | wc -l)" '
        /number_of_executed_units/ { runs += $2 }
        / cov: / { for (i = 1; i < NF; i++) if ($i == "cov:" && $(i + 1) > cov) cov = $(i + 1) }
        END { printf "%-14s %12d inputs %7d per second %7d edges %4d findings\n", name, runs, time ? runs / time : 0, cov, found }
    ' "$log"
}

export -f one row
export out seconds bin
printf '%s\n' "${targets[@]}" | xargs -P "$jobs" -I{} bash -c 'one {}' | tee "$out/log/summary.txt"
rm -rf "$out/scratch"

ran=$(grep -c ' inputs ' "$out/log/summary.txt" || true)
idle=$(awk '$2 == 0' "$out/log/summary.txt" | wc -l)
found=$(awk '{ n += $(NF - 1) } END { print n + 0 }' "$out/log/summary.txt")
[ "$ran" -eq ${#targets[@]} ] && [ "$idle" -eq 0 ] || finish "INCOMPLETE, $ran of ${#targets[@]} targets reported, $idle without inputs" 2
[ "$found" -eq 0 ] || finish "FAIL, $found findings below $out/artifacts" 1
finish "PASS, ${#targets[@]} targets, $seconds seconds each, 0 findings" 0
