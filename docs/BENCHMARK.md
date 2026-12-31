# Benchmarks

The current suite measured a release candidate of 0.19.0 and was not repeated for later 0.19 releases. Evaluations of earlier versions stand in the archive at the end. Their engines, hosts and workloads differ, so do not compare the numbers.

## Current suite (0.19)

### What a check costs

<!-- bench:speed-now -->
Linux: AMD Ryzen 9 9950X3D 16-Core Processor, 32 processors, goodfence 0.19.0 (candidate), 11.8 MiB, SHA-256 `74552f58afd9862683037cf8eb3f12e60b032996ba11a36d671f76573a1b592c`, 2026-12-26.

Windows: 6-core / 12-thread Windows 11 Pro x86_64 workstation, 12 processors, goodfence 0.19.0 (candidate), 10.1 MiB, SHA-256 `707372ed27189e3f11ff6e6ee45dc6f82919db762eb98de9d93ec2ba791a55da`, 2026-12-26. Windows Search paused.

Median of 30 runs in milliseconds, in brackets the time that 95 of 100 runs stay within. Peak memory in MiB: the median peak of the largest process in each of the four usual kinds of run, and of these four the largest.

| System | Project | First run | Repeated run | `--ci` | Stop hook | `--ci`, two threads, four processors | Peak memory |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Linux | goodfence | 280 (284) | 130 (132) | 212 (219) | 207 (207) | 413 (415) | 97 |
| Linux | voxel-engine | 838 (850) | 467 (470) | 699 (704) | 575 (585) | 1,284 (1,288) | 293 |
| Linux | home-assistant | 2,177 (2,209) | 1,478 (1,507) | 1,849 (1,870) | 2,021 (2,052) | 3,875 (3,887) | 726 |
| Linux | generated | 1,067 (1,080) | 970 (983) | 750 (763) | 1,338 (1,350) | 976 (980) | 284 |
| Windows | goodfence | 759 (805) | 431 (475) | 689 (771) | 733 (779) | 1,120 (1,161) | 91 |
| Windows | voxel-engine | 2,288 (2,575) | 1,419 (1,456) | 2,101 (2,361) | 1,738 (1,777) | not measured | 312 |
| Windows | home-assistant | 7,227 (7,333) | 5,085 (5,176) | 6,890 (7,200) | 6,388 (6,461) | not measured | 762 |
| Windows | generated | 4,861 (5,039) | 3,977 (4,135) | 3,774 (3,848) | 4,405 (4,603) | not measured | 307 |

`voxel-engine` is our game engine and not public. `generated` is a made-up project of 50,000 small Python files. No benefit for coding agents has been proven. Mac was not measured.
<!-- bench:end -->

### How it was measured

- **Programs:** 0.18.0 as shipped against 0.19.0. The new one is the release candidate, built before its version number was raised: asked for its version, that build still says 0.18.0.
- **Projects:** Goodfence itself, our game engine (`voxel-engine`, not public), Home Assistant and a generated project of small Python files. Each was copied without its earlier history and given one change with a planted suppression that both programs have to report.
- **Runs:** the two programs take turns. A row counts only if every run ends with the expected exit code and answer and the computer is quiet. One extra row runs the new program against itself to show the noise.
- **Computers:** one Linux and one Windows workstation for the speed runs, and a second Linux workstation for the comparison with other tools. All are ours. Mac was not measured.
- **Windows search:** the Windows search service kept that computer busy, so a script paused it for the Windows run and starts it again afterwards. A run counts only on a quiet computer.
- **Second pass:** the eight Linux rows of the Stop hook and one Windows row were measured a second time, because the test had run into Goodfence's own limit of 32 stops in a row. All other rows are from the first pass.
- **Left out:** on Windows, the rows on four processors were measured only on Goodfence itself, to save time.

The sealed result files are in [`bench/results/0.19.0/`](../bench/results/0.19.0/). They hold the answers of the programs only as counts. In two of them, a general description replaced the name of the processor after the run, and the file was sealed again. The field `changed` says so. No measured row was changed. To check a seal, load the file, take out `seal`, write the rest with Python's `json.dumps(rest, sort_keys=True)` and compare the SHA-256 of that text in UTF-8. The measuring program is not part of this repository.

### Compared with the previous release

<!-- bench:speed -->
#### Linux

AMD Ryzen 9 9950X3D 16-Core Processor, 32 processors, Linux 7.0.0-48-generic, 2026-12-26. Kept busy by other programs: 0.12 processors before, 0.11 after. 25 rows come from the run that began 2026-12-26 17:49 UTC, 8 were measured again.

| Program | Version | Size | SHA-256 |
| --- | --- | --- | --- |
| old | goodfence 0.18.0 | 5.4 MiB | `9d39d3ddd4b88e5b035b6892dcbfa3bb3d20c5142ad9f07ca9663a1b54d32915` |
| new | goodfence 0.19.0 (candidate) | 11.8 MiB | `74552f58afd9862683037cf8eb3f12e60b032996ba11a36d671f76573a1b592c` |

Median of 30 runs. Times in milliseconds, in brackets the time that 95 of 100 runs stay within. Memory: the peak of the largest process in MiB, on Windows peak process memory reported by the job object. Instructions with those of the kernel. Threads: how many worked, then processors kept busy on average.

| Project | Run | Threads allowed | Old | New | Time | Instructions | Memory | Threads used | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| goodfence | first run | default | 470 (473) | 280 (284) | -40 % | +4 % | 129 → 97 | 3 → 9; 1.3 → 2.5 | valid |
| goodfence | first run | two threads, four processors | 472 (478) | 486 (489) | +3 % | +3 % | 130 → 89 | 3 → 3; 1.3 → 1.4 | valid |
| goodfence | repeated run | default | 231 (234) | 130 (132) | -44 % | -32 % | 116 → 61 | 3 → 9; 0.9 → 1.2 | valid |
| goodfence | repeated run | two threads, four processors | 232 (235) | 138 (139) | -40 % | -32 % | 116 → 61 | 3 → 3; 0.9 → 1.1 | valid |
| goodfence | `--ci` | default | 400 (403) | 212 (219) | -47 % | +5 % | 129 → 92 | 3 → 9; 1.5 → 3.3 | valid |
| goodfence | `--ci` | two threads, four processors | 402 (404) | 413 (415) | +3 % | +5 % | 129 → 83 | 3 → 3; 1.5 → 1.7 | valid |
| goodfence | Stop hook | default | 272 (273) | 207 (207) | -24 % | -19 % | 116 → 60 | 4 → 5; 0.8 → 0.9 | valid |
| goodfence | Stop hook | four processors | 272 (273) | 206 (207) | -24 % | -19 % | 116 → 61 | 4 → 5; 0.8 → 0.9 | valid |
| voxel-engine | first run | default | 1,182 (1,191) | 838 (850) | -29 % | +19 % | 310 → 293 | 3 → 9; 1.3 → 2.5 | valid |
| voxel-engine | first run | two threads, four processors | 1,191 (1,196) | 1,403 (1,407) | +18 % | +19 % | 310 → 284 | 3 → 3; 1.3 → 1.5 | valid |
| voxel-engine | repeated run | default | 611 (613) | 467 (470) | -24 % | -12 % | 265 → 195 | 3 → 9; 1.0 → 1.2 | valid |
| voxel-engine | repeated run | two threads, four processors | 611 (614) | 499 (502) | -18 % | -13 % | 265 → 194 | 3 → 3; 1.0 → 1.1 | valid |
| voxel-engine | `--ci` | default | 1,091 (1,096) | 699 (704) | -36 % | +24 % | 313 → 269 | 3 → 9; 1.4 → 3.0 | valid |
| voxel-engine | `--ci` | two threads, four processors | 1,095 (1,098) | 1,284 (1,288) | +17 % | +24 % | 314 → 259 | 3 → 3; 1.4 → 1.6 | valid |
| voxel-engine | Stop hook | default | 666 (667) | 575 (585) | -14 % | -8 % | 265 → 193 | 4 → 5; 1.0 → 1.0 | valid |
| voxel-engine | Stop hook | four processors | 666 (676) | 583 (584) | -12 % | -8 % | 265 → 193 | 4 → 5; 1.0 → 1.0 | valid |
| home-assistant | first run | default | 3,893 (3,919) | 2,177 (2,209) | -44 % | -7 % | 732 → 726 | 3 → 9; 1.5 → 2.8 | valid |
| home-assistant | first run | two threads, four processors | 3,908 (3,926) | 3,957 (3,991) | +1 % | -7 % | 734 → 712 | 3 → 3; 1.5 → 1.5 | valid |
| home-assistant | repeated run | default | 1,775 (1,788) | 1,478 (1,507) | -17 % | -1 % | 538 → 484 | 3 → 9; 1.1 → 1.3 | valid |
| home-assistant | repeated run | two threads, four processors | 1,773 (1,779) | 1,701 (1,728) | -4 % | -1 % | 539 → 468 | 3 → 3; 1.1 → 1.1 | valid |
| home-assistant | `--ci` | default | 4,016 (4,031) | 1,849 (1,870) | -54 % | -9 % | 741 → 693 | 3 → 9; 1.6 → 3.4 | valid |
| home-assistant | `--ci` | two threads, four processors | 4,036 (4,055) | 3,875 (3,887) | -4 % | -9 % | 741 → 681 | 3 → 3; 1.6 → 1.6 | valid |
| home-assistant | Stop hook | default | 1,904 (1,914) | 2,021 (2,052) | +6 % | +8 % | 538 → 467 | 4 → 5; 1.1 → 1.1 | valid |
| home-assistant | Stop hook | four processors | 1,893 (1,903) | 2,013 (2,044) | +6 % | +8 % | 539 → 468 | 4 → 5; 1.1 → 1.1 | valid |
| generated | first run | default | 1,393 (1,407) | 1,067 (1,080) | -23 % | -10 % | 218 → 284 | 3 → 9; 1.2 → 1.4 | valid |
| generated | first run | two threads, four processors | 1,397 (1,406) | 1,230 (1,234) | -12 % | -10 % | 219 → 285 | 3 → 3; 1.2 → 1.2 | valid |
| generated | repeated run | default | 1,202 (1,226) | 970 (983) | -19 % | -12 % | 217 → 278 | 3 → 9; 1.1 → 1.2 | valid |
| generated | repeated run | two threads, four processors | 1,204 (1,216) | 1,016 (1,022) | -16 % | -13 % | 218 → 279 | 3 → 3; 1.1 → 1.1 | valid |
| generated | `--ci` | default | 1,146 (1,151) | 750 (763) | -35 % | -10 % | 215 → 274 | 3 → 9; 1.3 → 1.8 | valid |
| generated | `--ci` | two threads, four processors | 1,146 (1,153) | 976 (980) | -15 % | -11 % | 215 → 275 | 3 → 3; 1.3 → 1.3 | valid |
| generated | Stop hook | default | 1,348 (1,369) | 1,338 (1,350) | -1 % | +5 % | 214 → 278 | 5 → 5; 1.0 → 1.0 | valid |
| generated | Stop hook | four processors | 1,348 (1,367) | 1,337 (1,341) | -1 % | +6 % | 214 → 279 | 4 → 5; 1.0 → 1.0 | valid |
| generated (noise: new against itself) | first run | default | 1,070 (1,078) | 1,069 (1,083) | -0 % | -0 % | 284 → 284 | 9 → 9; 1.4 → 1.4 | valid |

Plus means that the new version is slower or needs more, minus that it is faster or needs less. "generated" is a made-up project of 50,000 small Python files with one short function each.

#### Windows

6-core / 12-thread Windows 11 Pro x86_64 workstation, 12 processors, Windows 10.0.22621, 2026-12-26. Kept busy by other programs: 0.02 processors before, 0.0 after. Windows Search paused. 20 rows come from the run that began 2026-12-26 16:57 UTC, 1 was measured again, 12 were not measured.

| Program | Version | Size | SHA-256 |
| --- | --- | --- | --- |
| old | goodfence 0.18.0 | 4.9 MiB | `b93752d436cfefa9f39af8774e0562d50218a71f778885aa05b81ae30aa8117b` |
| new | goodfence 0.19.0 (candidate) | 10.1 MiB | `707372ed27189e3f11ff6e6ee45dc6f82919db762eb98de9d93ec2ba791a55da` |

Median of 30 runs. Times in milliseconds, in brackets the time that 95 of 100 runs stay within. Memory: the peak of the largest process in MiB, on Windows peak process memory reported by the job object. Instructions with those of the kernel. Threads: how many worked, then processors kept busy on average.

| Project | Run | Threads allowed | Old | New | Time | Instructions | Memory | Threads used | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| goodfence | first run | default | 1,244 (1,299) | 759 (805) | -39 % | not measured | 112 → 91 | ? → ?; 1.2 → 1.6 | valid |
| goodfence | first run | two threads, four processors | 1,267 (1,315) | 1,198 (1,237) | -5 % | not measured | 112 → 88 | ? → ?; 1.3 → 1.3 | valid |
| goodfence | repeated run | default | 689 (757) | 431 (475) | -37 % | not measured | 97 → 59 | ? → ?; 0.8 → 0.8 | valid |
| goodfence | repeated run | two threads, four processors | 706 (743) | 438 (483) | -38 % | not measured | 97 → 57 | ? → ?; 0.8 → 0.8 | valid |
| goodfence | `--ci` | default | 1,199 (1,238) | 689 (771) | -43 % | not measured | 113 → 81 | ? → ?; 1.2 → 1.7 | valid |
| goodfence | `--ci` | two threads, four processors | 1,204 (1,259) | 1,120 (1,161) | -7 % | not measured | 113 → 78 | ? → ?; 1.2 → 1.3 | valid |
| goodfence | Stop hook | default | 841 (880) | 733 (779) | -13 % | not measured | 97 → 56 | ? → ?; 0.8 → 0.8 | valid |
| goodfence | Stop hook | four processors | 815 (883) | 696 (747) | -15 % | not measured | 97 → 56 | ? → ?; 0.8 → 0.7 | valid |
| voxel-engine | first run | default | 3,014 (3,060) | 2,288 (2,575) | -24 % | not measured | 283 → 312 | ? → ?; 1.2 → 1.9 | valid |
| voxel-engine | first run | two threads, four processors | — | — | — | — | — | — | not measured: left out to save time |
| voxel-engine | repeated run | default | 1,702 (1,745) | 1,419 (1,456) | -17 % | not measured | 231 → 204 | ? → ?; 0.8 → 0.9 | valid |
| voxel-engine | repeated run | two threads, four processors | — | — | — | — | — | — | not measured: left out to save time |
| voxel-engine | `--ci` | default | 2,990 (3,052) | 2,101 (2,361) | -30 % | not measured | 290 → 273 | ? → ?; 1.1 → 2.0 | valid |
| voxel-engine | `--ci` | two threads, four processors | — | — | — | — | — | — | not measured: left out to save time |
| voxel-engine | Stop hook | default | 1,862 (1,942) | 1,738 (1,777) | -7 % | not measured | 231 → 199 | ? → ?; 0.9 → 0.9 | valid |
| voxel-engine | Stop hook | four processors | — | — | — | — | — | — | not measured: left out to save time |
| home-assistant | first run | default | 11,298 (12,196) | 7,227 (7,333) | -36 % | not measured | 696 → 762 | ? → ?; 1.2 → 1.8 | valid |
| home-assistant | first run | two threads, four processors | — | — | — | — | — | — | not measured: left out to save time |
| home-assistant | repeated run | default | 5,699 (5,825) | 5,085 (5,176) | -11 % | not measured | 513 → 494 | ? → ?; 0.7 → 0.8 | valid |
| home-assistant | repeated run | two threads, four processors | — | — | — | — | — | — | not measured: left out to save time |
| home-assistant | `--ci` | default | 12,548 (12,711) | 6,890 (7,200) | -45 % | not measured | 708 → 711 | ? → ?; 1.0 → 1.8 | valid |
| home-assistant | `--ci` | two threads, four processors | — | — | — | — | — | — | not measured: left out to save time |
| home-assistant | Stop hook | default | 6,137 (6,257) | 6,388 (6,461) | +4 % | not measured | 512 → 487 | ? → ?; 0.7 → 0.8 | valid |
| home-assistant | Stop hook | four processors | — | — | — | — | — | — | not measured: left out to save time |
| generated | first run | default | 6,145 (6,197) | 4,861 (5,039) | -21 % | not measured | 223 → 296 | ? → ?; 0.6 → 0.7 | valid |
| generated | first run | two threads, four processors | — | — | — | — | — | — | not measured: left out to save time |
| generated | repeated run | default | 3,786 (3,871) | 3,977 (4,135) | +5 % | not measured | 232 → 307 | ? → ?; 0.8 → 0.7 | valid |
| generated | repeated run | two threads, four processors | — | — | — | — | — | — | not measured: left out to save time |
| generated | `--ci` | default | 5,840 (5,934) | 3,774 (3,848) | -35 % | not measured | 221 → 293 | ? → ?; 0.5 → 0.7 | valid |
| generated | `--ci` | two threads, four processors | — | — | — | — | — | — | not measured: left out to save time |
| generated | Stop hook | default | 4,255 (4,572) | 4,405 (4,603) | +4 % | not measured | 233 → 305 | ? → ?; 0.8 → 0.8 | valid |
| generated | Stop hook | four processors | — | — | — | — | — | — | not measured: left out to save time |
| generated (noise: new against itself) | first run | default | 4,878 (4,962) | 4,910 (5,013) | +1 % | not measured | 296 → 296 | ? → ?; 0.7 → 0.7 | valid |

Plus means that the new version is slower or needs more, minus that it is faster or needs less. "generated" is a made-up project of 50,000 small Python files with one short function each.

#### Mac

not measured

No benefit for coding agents has been proven. The first check without a cache can cost more than with 0.18.0, and the first check after the update fills the cache anew.
<!-- bench:end -->

### Other tools

The project is tiny, about 50 files with fewer than 2,000 lines, so these times say little about a real one. Seven of the 15 planted faults (file size, suppressions, the cycle in Rust) are asked only of Goodfence.

<!-- bench:compete -->
16-core / 32-thread Linux x86_64 workstation, on 16 of its 32 processors, Linux 7.0.0-56-generic, 2026-12-26. Kept busy by other programs: 0.43 processors before, 0.19 after.

The makers of Goodfence made the project and planted 15 faults in it. Each tool is asked only for the faults that its settings cover. Goodfence looks at the change and compares it with the target branch, the others at the whole tree. The order says nothing about rank.

First run: median of 3 runs, each in a fresh copy. Repeated run: median of 10 repeated runs in one copy. Times in milliseconds, in brackets the slowest run. Memory: the peak of the largest process in MiB. Size in MiB as installed, without Python and Node.js. False alarms are counted on one change without a planted fault. No tool has a network.

| Tool | Found | Missed | False alarms | First run | Repeated run | Processors kept busy | Memory | Size | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| goodfence 0.19.0 (candidate) | 15 of 15 | none | 0 | 9 (10) | 8 (8) | 1.2 | 13 | 11.8 | valid |
| import-linter 2.18 | 2 of 2 | none | 0 | 69 (71) | 70 (72) | 1.0 | 30 | 15.3 | valid |
| tach 0.35.3 | 2 of 2 | none | 0 | 95 (95) | 94 (98) | 1.0 | 39 | 36.9 | valid |
| dependency-cruiser 18.9.1 | 2 of 2 | none | 0 | 136 (136) | 159 (175) | 1.3 | 98 | 38.1 | valid |
| cargo-deny 0.22.3 | 1 of 1 | none | 0 | 45 (45) | 45 (46) | 1.1 | 34 | 8.6 | valid |
| jscpd 5.4.4 | 3 of 3 | none | 0 | 23 (26) | 24 (26) | 1.3 | 52 | 51.4 | valid |

- goodfence 0.19.0 (candidate): `goodfence check --target main --json`
- import-linter 2.18: `lint-imports .importlinter`, in the first run with `--no-cache`
- tach 0.35.3: `tach check --output json`
- dependency-cruiser 18.9.1: `depcruise src --config .dependency-cruiser.cjs --output-type json`
- cargo-deny 0.22.3: `cargo-deny --format json --log-level error --offline check bans`
- jscpd 5.4.4: `jscpd --config .jscpd.json --silent .`
- SHA-256 of the goodfence program: `74552f58afd9862683037cf8eb3f12e60b032996ba11a36d671f76573a1b592c`
<!-- bench:end -->

---

## Earlier releases (archive)

<!-- gf:archive -->
This historical archive groups five empirical evaluations from earlier releases by workload and version. Each section notes why its numbers are not directly comparable to v0.13.0.

## Benchmark suite of v0.13.0 (archived)

*Not comparable to v0.19.0: measured other builds and workloads. This was the latest suite before v0.19.0 and is not one of the five evaluations named above.*

### Test machines

<!-- gf:hosts -->
| Role | OS and kernel | CPU and filesystem | Security / power setting |
|---|---|---|---|
| Linux reference host | Linux `7.0.0-48-generic` (`x86_64`) | 16-core / 32-thread x86_64 workstation, ext4 | `performance` governor, boost enabled, no background agents |
| Windows host | Windows 11 Pro `22H2` (`22621.4317`, `x86_64`; registry `ProductName` reports `Windows 10 Pro`) | NTFS | Balanced plan, Windows Defender real-time protection and cloud reporting on, no exclusions |
<!-- gf:hosts end -->

Both the Linux and Windows host runs passed all pre- and post-run checks with no void runs. In the `v0.13.0` suite below, Linux timings measured the source-built native Rust binary (prior to the `v0.14.0` Unix native archive shipments; no Python-wheel timings were published in `v0.13.0`). The baseline binary is an unreleased internal native build rather than a published release. Where v0.13.0 is slower than that internal baseline (local warm `check` on goodfence and the generated large repository), those numbers appear alongside the speedups; the Windows Mark-of-the-Web first launch (`--version`) has no baseline comparison and is reported on its own below.

<!-- gf:receipt id=bench-speed -->
Measured commit: `d105cb8f913458f2d146686adaf9d9ffecc8160a`. Status: Linux `VALID`, Windows `VALID`.

- Linux receipt digest: `68d13c2d8632aca95c2a431f1e0a29edc7b0cec3a2e720a29f5e2568a3dc70b8` (candidate source-built native binary: `5186b1fc1a022e52260f36ad9c61f3610cc8f05abf0f1c7c9ad4b00c564e6452`, unreleased v0.12.0 native baseline: `d4874fab2ccb850e3cd907e31e044ff8cd0dde9e2cfdd4e06e713914259356f1`)
- Windows receipt digest: `0ed622d36c4638769308bad1d845e4842e7e6c420955bb1ff58dbf64c5669a7c` (candidate `goodfence.exe`: `ced22aa3bf914b0294de1ea8e1ad69add46983bf2b3cb1cce8ca9727f3cb092a`, unreleased v0.12.0 native baseline: `0df38eef909b63298c70c662f129826610d8307b76546ba299233087c1750805`)

### Interleaved Linux native comparison (unreleased v0.12.0 baseline vs v0.13.0)

| Workload | Runs | v0.12.0 p50 | v0.13.0 p50 | v0.13.0 p95 (95% upper bound) | Relative delta (metric) | Gate |
|---|---:|---:|---:|---:|---:|---|
| goodfence `check --ci` (repeat run, no scan cache) | 60 | 499.76 ms | 460.62 ms | 471.96 ms (476.48 ms) | -7.8% (p50) | PASS |
| goodfence local `check` (warm) | 60 | 247.30 ms | 264.97 ms | 275.53 ms (279.06 ms) | +7.1% (p50) | PASS |
| voxel-engine `check --ci` (repeat run, no scan cache) | 60 | 845.51 ms | 702.90 ms | 721.49 ms (735.78 ms) | -16.9% (p50) | PASS |
| voxel-engine local `check` (warm) | 60 | 321.90 ms | 321.34 ms | 338.38 ms (338.78 ms) | -0.2% (p50) | PASS |
| Generated large repo `check --ci` (repeat run, no scan cache) | 60 | 2845.11 ms | 1065.36 ms | 1086.47 ms (1104.87 ms) | -62.6% (p50) | PASS |
| Generated large repo local `check` (warm) | 60 | 1385.85 ms | 1409.24 ms | 1428.52 ms (1440.52 ms) | +1.7% (p50) | PASS |
| `hook stop` (single-file fixture, warm) | 498 | 13.24 ms | 13.28 ms | 13.61 ms (13.66 ms) | +0.3% (p95) | PASS |
| `--version` startup | 198 | 0.27 ms | 0.27 ms | 0.34 ms (0.53 ms) | +2.1% (p50) | PASS |

### Linux standalone native workloads (v0.13.0)

| Workload | Runs | p50 | p95 (95% bound or CI) | p99 (95% bound or CI) | Peak RSS p50 (cold+warm pooled) |
|---|---:|---:|---:|---:|---:|
| goodfence local `check` (cold) | 60 | 462.0 ms | 472.7 ms (478.1 ms) | — | 121.9 MiB |
| goodfence local `check` (warm) | 60 | 254.3 ms | 262.9 ms (266.5 ms) | — | 121.9 MiB |
| goodfence `check --ci` (cold, no scan cache) | 60 | 459.5 ms | 471.8 ms (473.5 ms) | — | 129.3 MiB |
| voxel-engine local `check` (warm) | 60 | 300.1 ms | 317.2 ms (319.8 ms) | — | 141.9 MiB |
| voxel-engine `check --ci` (repeat run, no scan cache) | 60 | 699.5 ms | 720.1 ms (733.0 ms) | — | 177.4 MiB |
| Generated large repo local `check` (warm) | 60 | 1372.9 ms | 1390.3 ms (1400.8 ms) | — | 168.8 MiB |
| Generated large repo `check --ci` (repeat run, no scan cache) | 60 | 1066.7 ms | 1094.0 ms (1112.3 ms) | — | 150.6 MiB |
| `hook stop` (single-file fixture, warm) | 500 | 13.25 ms | 15.10 ms (15.35 ms) | 16.29 ms (16.83 ms) | — |
| Concurrent `hook stop` (all invocations; 70 rounds, round-bootstrap 95% CI) | 1120 | 22.36 ms | 23.47 ms [23.37, 23.56] ms | 23.63 ms [23.53, 23.74] ms | — |
| Concurrent `hook stop` (slowest per round, round-bootstrap 95% CI) | 70 | 22.66 ms | 23.72 ms [23.52, 23.78] ms | — | — |
| `hook pre-push` (worktree, unchanged tip) | 200 | 2.61 ms | 2.81 ms (3.07 ms) | — | — |
| `hook pre-push` (bare, unchanged tip) | 200 | 2.59 ms | 2.64 ms (2.66 ms) | — | — |
| `hook pre-push` (short-circuit unchanged tip) | 200 | 0.61 ms | 0.69 ms (0.82 ms) | — | — |
| `--version` startup | 200 | 0.28 ms | 0.37 ms (0.46 ms) | — | 30.2 MiB (startup only) |

### Per-language scanner throughput on Linux (ms/KLOC)

| Language | KLOC | Runs | Cold p50 (ms/KLOC) | Warm p50 (ms/KLOC) | Warm p95 (95% upper bound) |
|---|---:|---:|---:|---:|---:|
| C++ | 9.96 | 60 | 0.89 | 0.65 | 0.76 (0.81) |
| C# | 9.96 | 60 | 0.90 | 0.61 | 0.71 (0.73) |
| JS/TS | 9.96 | 60 | 2.65 | 0.63 | 0.73 (0.74) |
| Kotlin | 9.96 | 60 | 0.92 | 0.63 | 0.79 (0.80) |
| PowerShell | 10.00 | 60 | 3.21 | 3.17 | 3.39 (3.45) |
| Python | 9.96 | 60 | 1.21 | 0.64 | 0.76 (0.80) |
| Rust | 9.96 | 60 | 0.99 | 0.72 | 0.83 (0.93) |
| Shell | 10.00 | 60 | 1.89 | 1.84 | 1.98 (2.04) |
| Swift | 9.96 | 60 | 0.93 | 0.60 | 0.69 (0.71) |
| WGSL | 9.96 | 60 | 0.86 | 0.59 | 0.72 (0.85) |

### Linear-growth scaling checks (Linux native)

| Family | Full run | Passed | Largest-to-smallest ratio |
|---|---|---|---|
| `mixed` | `True` | `True` | 0.2986 |
| `bash_unclosed` | `False` | `False` | 1.0000 |
| `ps_unclosed` | `False` | `False` | 1.0000 |
| `ps_gates` | `True` | `True` | 0.1222 |

The two unclosed-quote stress families (`bash_unclosed` and `ps_unclosed`) did not complete full scaling checks in this run (`full=False`, `pass=False`) and remain open.

### Windows workloads (Defender real-time protection on, zero exclusions)

| Workload | Runs | p50 | p95 (95% upper bound) | p99 (95% upper bound) | Max |
|---|---:|---:|---:|---:|---:|
| Warm `check` (three-file sample repo) | 60 | 29.07 ms | 38.54 ms (42.44 ms) | — | 42.44 ms |
| `hook stop` (three-file sample repo) | 500 | 85.28 ms | 115.79 ms (118.28 ms) | 125.32 ms (128.95 ms) | 131.12 ms |
| `--version` startup | 200 | 16.24 ms | 18.51 ms (20.58 ms) | — | 22.95 ms |
| `--version` peak RSS (startup only) | 10 | 4.00 MiB | — | — | 4.01 MiB |

A single first launch (`--version`) after applying Mark-of-the-Web (Zone `3`) with Defender cloud reporting enabled took 6780.8 ms (`rc=0`); no v0.12.0 baseline exists for comparison. Windows edge-case checks: NTFS junction refused (`rc=2`, 17.9 ms), extended-length path passed (`rc=0`, 76.8 ms), `.Goodfence/` case alias refused (`rc=2`, 56.4 ms), and Git for Windows `sh.exe` pre-push hook passed (`rc=0`, 247.6 ms).
<!-- gf:receipt end -->

In the per-language Linux table above, `mobile` is measured separately as Kotlin and Swift; `hlsl` and `gdshader` were omitted in that `v0.13.0` run because the native binary then exited `2` on them (the newer native binary supports both). Both `hook pre-push` standalone fixtures passed identical old and new commit IDs (unchanged tip). Windows `check` and `hook stop` rows timed a small generated sample repository rather than the goodfence checkout.

<!-- gf:receipt id=bench-opens -->
### Structural zero-open and stack-safety gates

| Platform and gate | Source opens | `.goodfence/` opens | Git object opens | Processes | Status |
|---|---:|---:|---:|---:|---|
| Linux `strace` (5,000 files), warm local `check` | 0 | 3 | 15 | 1 | PASS |
| Linux `strace` (5,000 files), repeat `check --ci` | 0 | 0 | 112 | 1 | PASS |
| Linux `strace` (5,000 files), `hook pre-push` | 0 | 0 | 3 | 1 | PASS |
| Windows ETW (Defender on), repeated `hook stop` | 0 | 0 | — | — | PASS (0 lost events) |

Positive `strace` controls deliberately opened a source file and a `.goodfence/` file with `cat` (observed 1 source open and 1 `.goodfence/` open) to confirm trace capture. Cache invariance status: `PASS` (including recovery after damaging 88 cache files).

Windows nesting-bomb suite (shipped goodfence.exe normal 1 MiB main-thread stack; status `PASS`):

| Language | Nesting depth | Exit code | Elapsed |
|---|---:|---:|---:|
| `shell` | 10,000 | 0 | 84.8 ms |
| `shell` | 100,000 | 0 | 94.5 ms |
| `shell` | 1,000,000 | 0 | 212.9 ms |
| `powershell` | 10,000 | 1 | 76.8 ms |
| `powershell` | 100,000 | 1 | 110.0 ms |
| `powershell` | 1,000,000 | 1 | 151.8 ms |
| `python` | 10,000 | 0 | 70.5 ms |
| `python` | 100,000 | 0 | 91.7 ms |
| `python` | 1,000,000 | 0 | 155.9 ms |

Receipt file digests: `68d13c2d8632aca95c2a431f1e0a29edc7b0cec3a2e720a29f5e2568a3dc70b8`, `0ed622d36c4638769308bad1d845e4842e7e6c420955bb1ff58dbf64c5669a7c`.
<!-- gf:receipt end -->

### Script corpus evaluation

<!-- gf:receipt id=bench-corpus -->
### Public script corpus (91 pinned repositories)

- Corpus ID: `c68ed992a97fac4bbbb644e7a91dbb14bd51dcba09f3f5e820e7e86c91a56689`
- Linux native binary digest: `5186b1fc1a022e52260f36ad9c61f3610cc8f05abf0f1c7c9ad4b00c564e6452` (`goodfence.exe` was not run on the corpus)
- Rows digest: `f35f9465960ca9fe2d510e544d910deab6127ed302862b67ac6dfc8214158fc7`
- Shard receipt seals (recall and mutations): `15ee93c80c60, 61ea79b84fb1, 663658aa7fca, c08837bdcfc4`
- Verdict: `PASS` (compute spent `0.0293` compute units)

| Check | Shell | PowerShell | Combined |
|---|---:|---:|---:|
| Distinct script blobs checked | 18,243 | 16,114 | 34,357 |
| Python vs Linux native agreement | — | — | 34,357 agreed, 0 disagreed |
| Planted bypass recall (our generator, any finding) | 2,000 / 2,000 | 2,000 / 2,000 | 0 shell / 0 PowerShell missed |
| Seeded random mutations | — | — | 1,689 (0 crashes, 0 diffs) |
| Unique blobs with existing findings | 1,039 | 1,440 | — |
| Total existing findings across corpus | 1,552 | 2,201 | — |

Receipt file digests: `1667c75f2030608f82492f28ff023601d4356dc01a928ce98fedf8cbb74e981b`, `2aa6889d195e73bc04edead8725586339ab5a9ffe5cb65063b29a566e8db45e3`.
<!-- gf:receipt end -->

In the corpus container, `bash -n` and `dash -n` ran; `pwsh`, `PSScriptAnalyzer`, and `ShellCheck` were not installed (recorded as oracle abstentions in the receipt). Planted recall checks whether both engines emitted any finding on the mutated blob using our own pattern generator (Shell plants after the shebang; PowerShell appends at end of file without proving reachability).

### Discarded and incomplete runs

- **Earlier script corpus attempt:** An initial Colab corpus attempt failed on shard runtime allocation and recorded Shell bypass misses where the injection landed after terminal statements; the harness was updated to inject Shell patterns at the script entry point and rerun cleanly from scratch.
- **Superseded pre-freeze runs:** Benchmark runs on earlier release candidates were superseded after the final code fixes and are excluded from the tables above.
- **Incomplete linear-growth checks:** As shown in the Linux linear-growth table above, the two unclosed-quote stress families (`bash_unclosed` and `ps_unclosed`) did not complete full scaling checks (`full=False`, `pass=False`) and remain open.

### How to read these measurements

- **Percentiles and confidence bounds:** `p50` is the nearest-rank median. `p95` and its one-sided 95% upper confidence bound require at least `59` runs; `p99` requires at least `299` runs. Workloads with fewer runs omit those columns. <!-- gf:limit -->
- **Cold versus warm:** Cold runs start from an empty external scan cache (`--no-cache` or cleared state). Warm runs reuse the external scan cache and avoid reopening unchanged source files, verified by Linux `strace` and Windows ETW. Protected CI (`check --ci`) never trusts local cache entries from untrusted worktrees.
- **Interleaved comparisons:** Linux internal-baseline vs v0.13.0 timings alternate both native binaries in balanced blocks on the same checkout so thermal or background drift affects both equally. In that table, `hook stop` gates on `p95` while the other workloads gate on `p50`.
- **Windows Defender:** Windows runs keep Defender real-time protection and cloud reporting enabled with no path, process, extension or IP exclusions. The Mark-of-the-Web first-run measurement reflects what a user experiences the first time they run a freshly downloaded `goodfence.exe`.
- **Reproducing:** Maintainers run the internal benchmark harness (`bench_linux.py`, not included in the published source archive) against a pinned commit, binary pair and repository checkouts:

```bash gf:norun=maintainer-only
python3 bench_linux.py --candidate ./goodfence-v0130-linux --baseline ./goodfence-v0120 \
  --commit "$COMMIT" --repo goodfence=. --output bench_linux_receipt.json
```

Your numbers will depend on repository size, file layout, disk speed and active rules.

## v0.11.0 task-scope lease latency and Cargo lockfile oracle

*Not comparable to v0.13.0: measured the Python wheel only, before the native engine and script analyzers.*

Measured on the Linux reference host (16-core / 32-thread x86_64 workstation, Linux `7.0.0-48-generic`, 32 logical CPUs, Git `2.53.0`) against an isolated virtual environment (`CPython 3.14.10`) with the installed v0.11.0 wheel (SHA-256 `b794c6521e8861bf78cc65d7a4287f71d338ae7569c16292211c9de8b008a983`, built with `SOURCE_DATE_EPOCH=1797193260` and `.github/release/build-constraints.txt`).

### Fresh-process `goodfence lease-check` latency

Run via `tools/goodfence_oracle/lease_latency.py --warmups 20 --samples 200 --include-stress` (seed `110`, 20 warmups + 200 randomized fresh-process invocations per workload, separate cold sample, exit-code and JSON payload verification on every trial, and a separate `sys.modules` import-graph and Git-child probe). Both reference checkouts (`voxel-engine` at `d75d8658a62298002456627f1960268d883420a0`, 1,434 tracked files, and `astral-sh/ruff` at `93cce734297dd055b0c5892e463065ae040aaac0`, 9,530 tracked files with settled index) remained untouched on ext4; dirty workloads ran in disposable clones under `/tmp` (`tmpfs`), which accounts for the `~1.3–2.9 ms` difference between `clean_oid` and cloned dirty workloads.

Every routine immutable-OID workload — including `forbid_new_membership` (deriving base membership directly from the already-captured `untracked` and `staged` `D`/`R` evidence with zero extra `ls-tree` child) — runs strictly **`<= 4` Git children** (`git ls-files --others`, `git diff --raw --numstat`, `git diff --cached`, `git rev-parse`, launched via POSIX `os.posix_spawn` with pure-stdlib binary `.git/index` validation overlapped in parallel and trivial ASCII lease/glob fast paths avoiding `subprocess`, `tomllib`, `re`, `collections`, and `functools` on the fast path), **`0` banned imports**, and passes the **25 ms p95** gate with wide headroom (**10/10** routine workloads at `8.2–13.1 ms` p95 on `voxel-engine` and **10/10** at `8.2–18.4 ms` p95 across 3 consecutive runs on 9,530-file Ruff, even under concurrent host load averages of `14.05–18.13`).

> **Racy-index caveat:** Because `lease-check` passes `-c diff.autoRefreshIndex=false` so it never mutates `.git/index`, running `clean_oid` directly against a freshly cloned checkout whose files all share the exact mtime second of `.git/index` forces Git to re-hash every racy tracked file (~`400 ms` on all 9,530 Ruff files until `git update-index -q --refresh` or normal Git activity settles the index; dirty clones in `lease_latency.py` backdate files by 5 s and refresh once during fixture setup).

#### Reference repository 1: `voxel-engine` (`d75d8658a622`, 1,434 tracked files, peak child RSS `41,916 KiB`, host load `16.25`)

| Workload | Profile | Cold (ms) | Median (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Git children | Banned imports |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `clean_oid` | Routine | 14.722 | 12.558 | 12.985 | **13.092** | 13.329 | 13.445 | 4 | `[]` |
| `one_allowed_edit` | Routine | 11.095 | 9.644 | 9.991 | **10.142** | 10.427 | 10.535 | 4 | `[]` |
| `one_denied_edit` | Routine | 11.236 | 9.648 | 10.025 | **10.175** | 10.340 | 10.395 | 4 | `[]` |
| `ten_allowed_edits` | Routine | 12.304 | 10.618 | 10.994 | **11.149** | 11.307 | 12.078 | 4 | `[]` |
| `one_untracked` | Routine | 10.113 | 9.474 | 9.837 | **9.961** | 10.442 | 10.480 | 4 | `[]` |
| `one_staged_rename` | Routine | 10.350 | 9.640 | 9.949 | **10.073** | 10.312 | 10.405 | 4 | `[]` |
| `staged_masked_wt` | Routine | 9.851 | 9.603 | 9.999 | **10.137** | 10.461 | 10.878 | 4 | `[]` |
| `forbid_new_membership` | Routine | 9.664 | 9.474 | 9.845 | **9.986** | 10.368 | 10.540 | 4 | `[]` |
| `policy_file_edit` | Routine | 9.434 | 9.646 | 10.020 | **10.152** | 10.348 | 10.551 | 4 | `[]` |
| `invalid_lease` | Routine | 7.967 | 7.834 | 8.108 | **8.218** | 8.383 | 8.429 | 0 | `[]` |
| `symbolic_base` | Separate | 11.829 | 11.082 | 11.458 | 11.650 | 11.931 | 12.340 | 7 | `[]` |
| `large_stress` (200 files) | Separate | 9.915 | 9.666 | 9.981 | 10.084 | 10.357 | 10.524 | 4 | `[]` |

#### Reference repository 2: `astral-sh/ruff` (`93cce734297d`, 9,530 tracked files, settled index, peak child RSS `46,728–46,836 KiB`, host load `14.05–18.13`)

Full stats from Run 1 below; consecutive p95 across 3 back-to-back runs: `clean_oid` `18.211 / 18.401 / 18.360 ms`, `forbid_new_membership` `16.873 / 16.829 / 16.934 ms`, `invalid_lease` `8.171 / 8.252 / 8.215 ms` (all 10/10 routine workloads `<= 18.401 ms` p95 on every run).

| Workload | Profile | Cold (ms) | Median (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Git children | Banned imports |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `clean_oid` | Routine | 36.305 | 17.649 | 18.103 | **18.211** | 18.516 | 18.657 | 4 | `[]` |
| `one_allowed_edit` | Routine | 16.327 | 16.252 | 16.693 | **16.805** | 17.088 | 17.203 | 4 | `[]` |
| `one_denied_edit` | Routine | 15.973 | 16.413 | 16.830 | **16.924** | 17.317 | 17.402 | 4 | `[]` |
| `ten_allowed_edits` | Routine | 16.059 | 16.387 | 16.843 | **17.047** | 17.597 | 17.838 | 4 | `[]` |
| `one_untracked` | Routine | 15.652 | 16.334 | 16.777 | **16.899** | 17.094 | 17.321 | 4 | `[]` |
| `one_staged_rename` | Routine | 15.737 | 16.410 | 16.924 | **17.073** | 17.431 | 17.718 | 4 | `[]` |
| `staged_masked_wt` | Routine | 15.678 | 16.332 | 16.811 | **16.868** | 17.068 | 17.307 | 4 | `[]` |
| `forbid_new_membership` | Routine | 15.489 | 16.295 | 16.755 | **16.873** | 17.217 | 17.852 | 4 | `[]` |
| `policy_file_edit` | Routine | 15.605 | 16.329 | 16.687 | **16.829** | 17.112 | 17.194 | 4 | `[]` |
| `invalid_lease` | Routine | 7.798 | 7.920 | 8.134 | **8.171** | 8.236 | 8.376 | 0 | `[]` |
| `symbolic_base` | Separate | 16.720 | 17.790 | 18.210 | 18.372 | 18.579 | 19.230 | 7 | `[]` |
| `large_stress` (200 files) | Separate | 16.004 | 16.632 | 17.020 | 17.078 | 17.198 | 17.271 | 4 | `[]` |

### Cargo.lock v4 oracle and throughput

Run with `tools/goodfence_oracle/cargo_lock.py` under `CPython 3.14.10` and `cargo +1.99.1`:

- **Controlled offline Cargo oracle (`closed`, `revision`, `features`):** Exact active package, edge, and `patch.unused` parity against `cargo +1.99.1 metadata --format-version 1 --locked --offline` (plus all-features mode on `features`): `closed` matched 9 packages / 9 edges / 1 unused, `revision` matched 9 packages / 9 edges / 1 unused, and `features` matched 14 packages / 15 edges / 1 unused.
- **Reference lockfile (`voxel-engine/Cargo.lock`, 117,762 bytes, SHA-256 `9e5dfeb8cad108b33fabfb3e0bb354132cbcd14e76afb7632c0620b9500387af`):** Verified 473 packages, 1,325 edges, 32 multiversion names, 8 build-metadata versions, and 0 errors. Over 51 measured samples (after 5 warmups), median single-lockfile parse took **8.570 ms** (target `< 15 ms`), median comparison took **0.399 ms** (target `< 2 ms`), and full changed-pair parse + compare took **17.545 ms** (target `< 30 ms`), with `31,912 KiB` peak RSS.
- **Physical ceiling (limits-only mode):** Parsing a single 4 MiB (`4,194,304` bytes) graph at the maximum 16,384 packages and 131,072 edges completed in **374.1 ms** (`99,540 KiB` peak RSS), while `4 MiB + 1 byte` failed closed with `goodfence-lockfile-limit` (`bytes`).
- **Ruff edge canary status:** The historical `astral-sh/ruff` branch refs (`BASE`/`CLEAN`/`CAND`) required by `cargo_lock.py --ruff-refs` were not present on this host; Ruff-shaped multi-parent edge scenarios remain covered in `tests/test_0110_cargo.py`.

## v0.9.0 local checks and cold CI

*Not comparable to v0.13.0: measured the Python wheel with pinned CPU affinity on an earlier scanner set.*

On the configured Ruff tree, the first local check of a nine-file PR took **1.72 s** with the base cache restored. The corresponding cold CI check took **4.306 s**. CI always scans the prospective merge without reusing local results.

The same-host comparison used one 16-core / 32-thread Linux x86_64 workstation, CPython 3.14.10 and `taskset -c 0-7,16-23` for both versions. The timed v0.9.0 wheel (SHA-256 `315f8cc02004bbf489572563cc9d022d56996e2bc0c28a4fd62e9d6960d7d48c`) contains the runtime sources at `cdab187`. The separate wheel check below covers later scanner changes.

### What the PRs changed

Each candidate added a forbidden dependency, copied 46–54 lines from an unchanged donor and made additional benign edits. A clean control edited the same files. Django and Vue changed ten files each. Ruff changed nine because the replay driver left `Cargo.lock` unchanged. Only dependencies and clones had planted violations. The size limit was 40,000 lines.

| Repository and commit | Configured tree | Scanned / target-language files | Share | Replayed candidate / clean patch SHA-256 prefixes |
|---|---|---:|---:|---|
| Django `f608b2407eb8` | `django/**/*.py` | 909/2,943 | 30.9% | `73bf766458fb` / `51b84d27956d` |
| Vue `c38f697f1784` | `packages/*/src/**` excluding `__tests__` | 234/529 | 44.2% | `eebdcdd87d82` / `d65997dbd7ca` |
| Ruff `93cce734297d` | `crates/*/src/**/*.rs` plus workspace and crate manifests | 1,897/2,059 | 92.1% | `0a8b2799e85f` / `fb434da927c7` |

The denominators count tracked files in the target language. Tests, scripts, fixtures and other directories outside these roots were excluded. The Ruff source count excludes manifests.

### Median wall time

| Repository | v0.8.0 local | v0.9.0 local `--no-cache` | v0.9.0 warm local | Local speedup over v0.8.0 | v0.8.0 cold `--ci` | v0.9.0 cold `--ci` | CI time reduction |
|---|---:|---:|---:|---:|---:|---:|---:|
| Django | 2,014.41 ms | 1,382.08 ms | **482.39 ms** | 4.18× | 1.529 s | **1.295 s** | 15.3% |
| Vue | 817.81 ms | 567.62 ms | **211.20 ms** | 3.87× | 0.868 s | **0.652 s** | 24.8% |
| Ruff | 10,208.77 ms | 4,104.89 ms | **1,720.50 ms** | 5.93× | 9.797 s | **4.306 s** | 56.0% |

The 5.93× Ruff speedup includes improvements outside cache reuse and CPython 3.14 interpreter parallelism for cache-enabled Rust scans. That parallelism also helps on an empty cache. Within v0.9.0, the ratios of `--no-cache` to warm local time were 2.87× on Django, 2.69× on Vue and 2.39× on Ruff.

### Trial protocol and recorded samples

The driver ran `goodfence check --target base --langs LANG --json` with `python`, `jsts` or `rust`. It timed five local runs per configuration and three `--ci` runs per version. Two additional runs populated empty private state directories **on the unchanged base**. Before each warm PR run, the driver restored a copy of the second base cache. Cold CI refers to goodfence cache use. The OS page cache stayed available.

| Repository | Empty base runs (ms) | Restored PR runs (ms) | Warm peak RSS | Base records / disk |
|---|---|---|---:|---:|
| Django | 1,526.58, 1,526.18 | 482.39, 486.26, 483.07, 480.78, 480.13 | 79.2 MiB | 752 / 2.99 MiB |
| Vue | 594.86, 597.36 | 209.66, 211.20, 209.67, 212.67, 211.74 | 44.2 MiB | 234 / 0.83 MiB |
| Ruff | 2,686.92, 2,700.62 | 1,720.50, 1,732.76, 1,728.20, 1,711.69, 1,710.19 | 718.4 MiB | 1,889 / 62.68 MiB |

The timing run retained medians for the other modes. All five warm JSON outputs and the first CI output matched the first uncached output byte for byte on each candidate. The clean controls had zero hard failures.

<details>
<summary>Run the timing loop on a prepared repository</summary>

Use a clean, disposable checkout with a configured `base` branch and two committed branches named `cand_pr` and `clean_pr`. The loop switches revisions and leaves the checkout detached. Save it outside the checkout as `replay.py`. Run `taskset -c 0-7,16-23 python replay.py GF08 GF09 LANG`, supplying absolute paths to both installed commands and a language. The loop prints elapsed milliseconds, exit codes and JSON stdout digests. It measures the local and CI baselines, disabled cache, empty base and restored PR runs. The prepared patches and policies determine the results.

```python
import hashlib, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path

old, new, lang = sys.argv[1:]
env = os.environ.copy()
for key in ("CI", "GOODFENCE_NO_CACHE", "GOODFENCE_STATE_DIR"):
    env.pop(key, None)

def switch(ref):
    subprocess.run(["git", "switch", "--quiet", "--detach", ref], check=True)

def trial(label, exe, *flags):
    cmd = [exe, "check", "--target", "base", "--langs", lang, "--json", *flags]
    start = time.perf_counter()
    result = subprocess.run(cmd, env=env, stdout=subprocess.PIPE)
    ms = (time.perf_counter() - start) * 1000
    print(label, round(ms, 2), result.returncode, hashlib.sha256(result.stdout).hexdigest())
    if result.returncode != 1:
        result.check_returncode()

with tempfile.TemporaryDirectory() as tmp:
    state, primed = Path(tmp) / "state", Path(tmp) / "primed"
    env["XDG_STATE_HOME"] = str(state)
    state.mkdir(mode=0o700)
    switch("cand_pr")
    for exe, flags in [(old, []), (old, ["--ci"]), (new, ["--no-cache"]), (new, ["--ci"])]:
        for _ in range(3 if "--ci" in flags else 5):
            trial((exe, flags), exe, *flags)
    switch("base")
    for _ in range(2):
        shutil.rmtree(state)
        state.mkdir(mode=0o700)
        trial("empty", new)
    state.rename(primed)
    for ref, count in [("cand_pr", 5), ("clean_pr", 1)]:
        switch(ref)
        for _ in range(count):
            shutil.copytree(primed, state)
            trial(ref, new)
            shutil.rmtree(state)
```

</details>

### Wheel verification

The v0.9.0 wheel built with `SOURCE_DATE_EPOCH=1797132220` and the pinned release build constraints had SHA-256 `1c0bf8f4f44adaadbd8a85e7056705c9b72b9c11febe269e6481aea554b827ea`. Two builds produced byte-identical wheels and source distributions.

All 18 patch and format combinations matched. For each combination, the first local check with restored base state, `--no-cache` and `--ci` produced identical stdout, stderr and exit status. The table shows stdout SHA-256 prefixes. Each candidate exited 1 and each clean control exited 0.

| Patch | Text | JSON | SARIF |
|---|---|---|---|
| Django candidate | `56a06d601825` | `abcccba726a6` | `01b7833fb0d0` |
| Django clean | `ad9741e2a1c8` | `b6c407b46bd7` | `6a35d1bed764` |
| Vue candidate | `1f5d63dd5c99` | `659c76bef661` | `66232619c982` |
| Vue clean | `ad9741e2a1c8` | `ac40b71fefca` | `6a35d1bed764` |
| Ruff candidate | `031c027a164b` | `c10e2c64903b` | `2381da5bf889` |
| Ruff clean | `ad9741e2a1c8` | `7cf2ff4db5d8` | `6a35d1bed764` |

Django had three hard failures for two planted changes. The clone produced one finding. The import at `django/utils/termcolors.py:232` produced two forbidden edges, one to `django/contrib/humanize/__init__.py` and one to `django/contrib/humanize/apps.py`. Vue and Ruff each had two hard failures.

### Standalone polyglot fixture

The same workstation ran fixture `43fc1d5b7fe2`. The timed v0.9.0 wheel caught 15/15 planted cases and flagged none on the single clean control. Its warm median was **113.2 ms** over ten trials (maximum 116.5 ms), with a 120.3 ms median over three fresh copies and 36.6 MiB peak RSS. Only goodfence and `cargo-deny` ran. The other specialists were unavailable and the harness still expected v0.8.0, so this is a standalone measurement.

### v0.9.0 C/C++ throughput

The uncached `scan_repository` benchmark used the verified wheel above (scanner SHA-256 prefix `15b6f1440315`) on the same workstation with `taskset -c 0-7,16-23`. Each mode had one warm-up and five measured runs in fresh CPython 3.14.10 processes. Times are medians and memory is the highest peak RSS. The harness counted physical lines before timing. Each pair contains a six-line header and a source file with two includes and either 48 or 248 four-line functions. Each function returns its integer argument plus a constant, with each brace on its own line.

| Fixture | Structural only | Active layers | Active / structural time | Active peak RSS |
|---|---:|---:|---:|---:|
| 100k LOC / 1,000 files | 519.31 ms | **681.38 ms** | 1.31× | 90.1 MiB |
| 1M LOC / 2,000 files | 5,998.55 ms | **7,207.74 ms** | 1.20× | 689.1 MiB |

Statement density affects memory use. A second 1M-line fixture put the opening brace on the signature line and stored each sum in a local variable before returning it. Structural scanning alone peaked at 882.4 MiB. With layers active it took 9,067.95 ms and peaked at 885.6 MiB, above the 768 MiB target.

The standalone scanner processed 566 preloaded libstdc++ headers (12,216,603 bytes) in **641.04 ms**, best of five on the same core set. A second series gave a best time of 642.64 ms. The corpus included extensionless files and files ending in `.h` or `.tcc` under `/usr/include/c++`.

### C/C++ differential oracle

The Clang 21.1.8 oracle runs executed the final v0.9.0 scanner (`src/goodfence/langs/_cpp_scan.py`, SHA-256 prefix `15b6f1440315`). They measure preprocessor activity under the selected compilation contexts. Separate `clang -std=c++20 -c -MMD` regressions check C++20 `import` and includes that trigger `-Wunicode-whitespace`. Run `python -m tests.test_cpp_scan` with Clang at `/usr/bin/clang`.

| Corpus | Repos with ≥1 success | Repos with all contexts successful | Successful contexts | Failed contexts | Distinct Visited Files | Distinct literal sites | Active observations |
|---|---:|---:|---:|---:|---:|---:|---:|
| [Official 18](../tools/goodfence_oracle/fixtures.json) | 18/18 | 18/18 | 828/828 | 0/828 | 2,407 | 13,663 | 170,785 |
| Additional 48 | 46/48 | 29/48 | 1,212/1,426 | 214/1,426 | 4,619 | 22,883 | 192,584 |
| Combined | **64/66** | **47/66** | **2,040/2,254** | **214/2,254** | **7,026** | **36,546** | **363,369** |

Of the 2,407 tracked files visited in the official corpus, 2,316 were active importers. The official run included 370 unity contexts combining translation units and 158 contexts using stubs. The expanded run had no successful contexts for libffi or libevent and only 2/50 for libgit2. Failed contexts contribute no scored sites.

| Corpus | Computed | Ambiguous | Unresolved | Inactive extras | Closure extras | `active-missing` | `wrong_owner` | `closure_missing` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Official 18 | 2 | 0 | 0 | 15,111 | 0 | 0 | 0 | 0 |
| Additional 48 | 160 | 354 | 1,944 | 17,176 | 48 | 0 | 0 | 0 |
| Combined | **162** | **354** | **1,944** | **32,287** | **48** | **0** | **0** | **0** |

- `active-missing` counts active preprocessor sites from `clang -E -dI` with no matching scanner operation or a mismatched literal spelling. Computed operands skip spelling comparison. The scanner also visits inactive branches.
- `wrong_owner` compares the first candidate with Clang’s owner only when that candidate is a path and Clang supplied an owner. The archive lacks the eligible comparison count. The 354 ambiguous observations came from libgit2 and bdwgc. Unresolved observations contribute no ownership comparison.
- `closure_missing` counts tracked files visited in Clang’s trace but absent from its `-M -MG` dependency output. Closure extras count the reverse difference. This checks consistency between the two Clang outputs.

## Historical v0.8.0 fixture and specialist timings

*Not comparable to v0.13.0: measured v0.8.0 Python on a different host before local caching and the native engine.*

Only the following v0.8.0 fixture and specialist tables used the **AMD Ryzen 9 9950X3D** with Linux x86_64, CPython 3.14.4 and `taskset -c 0-7,16-23`. The v0.9.0 speedups above use their own same-host v0.8.0 baselines.

### Polyglot fixture

Fixture `43fc1d5b7fe2` contains 36 Python, JS/TS and Rust source files. Three oversized files account for 1,320 of 1,581 lines. Goodfence ran `check --target main --json` locally. Each tool ran ten warm trials and three trials in fresh copies with OS and global caches available. With ten warm trials the nearest-rank p95 equals the maximum.

**Both approaches caught 8/8 shared cases** across forbidden dependencies, cycles and clones. Each specialist caught every case within its own scope; seven additional fixture checks (one Rust cycle, three size limits and three suppression increases) lay outside the four specialists’ scopes. The fixture did not exercise Policy Authority, waivers or test skips. A catch required a matching category and anchor in every measured run, with both files required for clones. False alarms refer to one benign three-file PR.

| Tool | Version | Warm median (ms) | Warm p95 (ms) | Cold median (ms) | Peak RSS (KiB) | Runtime deps | Install size | Caught (in scope) | False alarms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `goodfence` | `0.8.0` | 135.5 | 138.1 | 135.7 | 32,672 | 0 | 1.0 MiB | 15/15 | 0 |
| `import-linter` | `2.17` | 61.3 | 61.9 | 61.3 | 31,820 | 6 | 13.7 MiB | 2/2 | 0 |
| `tach` | `0.35.3` | 84.8 | 86.5 | 83.2 | 43,568 | 14 | 34.3 MiB | 2/2 | 0 |
| `dependency-cruiser` | `18.9.1` | 193.6 | 195.4 | 193.3 | 155,464 | 42 | 4.7 MiB | 2/2 | 0 |
| `cargo-deny` | `0.22.3` | 32.3 | 32.7 | 32.5 | 34,976 | 0 | 8.5 MiB | 1/1 | 0 |
| `jscpd` | `5.4.3` | 18.4 | 19.4 | 18.4 | 56,184 | 1 | 46.8 MiB | 3/3 | 0 |

Each tool was timed separately (no parallel or combined stack run was timed); summing the four separate warm medians (`import-linter`, `dependency-cruiser`, `cargo-deny`, `jscpd`) gives 305.7 ms across their 8/8 shared cases, with 151.8 MiB largest-component RSS and 73.7 MiB combined installed size versus 31.9 MiB RSS and 1.0 MiB installed size for goodfence. Package counts use each ecosystem’s accounting and exclude language runtimes.

### Specialist timings on configured source trees

The historical v0.8.0 comparison used the same source roots and a committed ten-file PR per repository. Its Ruff patches also updated `Cargo.lock` (candidate `3c3d572fb369`, clean `930a8ee4a6a9`). Each trial restored a base snapshot, checked out the PR and timed the first invocation. Trials ran serially in seeded rotating order, with five warm runs and two runs with empty analysis caches. Dependency stores and the OS page cache remained warm.

Each tool found its applicable dependency or clone cases on every trial. Each clean control had zero new findings. The ratio is the specialist’s median divided by goodfence’s median. Peak RSS describes the largest individual process.

#### Configured scope

| Repository (In-Scope Files / Physical LOC) | Tool | Version | Warm median (ms) | Warm min–max (ms) | Cold runs (ms) | Peak RSS (KiB) | Canaries caught | `clean_pr` FA | Ratio vs `goodfence` |
|---|---|---|---:|---:|---|---:|---|---:|---:|
| **`django/django`** `f608b2407eb8` (909 files / 166,702 LOC) | **`goodfence`** | `0.8.0` | **1,895.1** | 1,891.0–1,901.1 | 1,899.8, 1,893.3 | **69,948** | dep ✓, clone ✓ | 0 | — |
| | `import-linter` (`.import_linter_cache`) | `2.17` | 83.8 | 83.4–84.9 | 83.3, 86.0 | 50,628 | dep ✓ | 0 | ×0.04 |
| | `tach` (Rust binary) | `0.35.3` | 126.8 | 126.4–127.8 | 126.7, 127.9 | 52,776 | dep ✓ | 0 | ×0.07 |
| | `jscpd` (committed baseline) | `5.4.3` | 92.7 | 91.0–94.6 | 91.5, 93.1 | 185,656 | clone ✓ | 0 | ×0.05 |
| **`vuejs/core`** `c38f697f1784` (234 files / 57,893 LOC) | **`goodfence`** | `0.8.0` | **729.3** | 726.3–738.8 | 733.6, 733.4 | **77,868** | dep ✓, clone ✓ | 0 | — |
| | `dependency-cruiser` (`-C` cache) | `18.9.1` | 394.9 | 391.3–397.6 | 377.0, 385.1 | 212,600 | dep ✓ | 0 | ×0.54 |
| | `jscpd` (committed baseline) | `5.4.3` | 36.2 | 33.2–37.1 | 35.1, 34.7 | 71,140 | clone ✓ | 0 | ×0.05 |
| **`astral-sh/ruff`** `93cce734297d` (1,897 files / 801,514 LOC, 56 crates) | **`goodfence`** | `0.8.0` | **8,304.2** | 8,270.9–8,343.9 | 8,289.4, 8,288.2 | **768,856** | dep ✓, clone ✓ | 0 | — |
| | `cargo-deny` (`bans`, offline) | `0.22.3` | 324.1 | 322.1–324.8 | 324.9, 324.0 | 105,828 | dep ✓ | 0 | ×0.04 |
| | `jscpd` (committed baseline) | `5.4.3` | 627.6 | 621.0–632.4 | 632.2, 637.0 | 934,916 | clone ✓ | 0 | ×0.08 |

#### Committed-PR incremental modes

| Repository | Tool & Native Flag | Warm median (ms) | Cold runs (ms) | Peak RSS (KiB) | Canaries caught | `clean_pr` FA |
|---|---|---:|---|---:|---|---:|
| `django/django` | `jscpd 5.4.3 --baseline-from-ref base` | 342.2 | 341.3, 341.6 | 301,016 | clone ✓ | 0 |
| `vuejs/core` | `dependency-cruiser 18.9.1 --affected base -C` | 409.9 | 389.5, 387.7 | 211,164 | dep ✓ | 0 |
| `vuejs/core` | `jscpd 5.4.3 --baseline-from-ref base` | 79.0 | 76.3, 78.5 | 101,180 | clone ✓ | 0 |
| `astral-sh/ruff` | `jscpd 5.4.3 --baseline-from-ref base` | 1,377.8 | 1,375.0, 1,367.5 | 1,452,176 | clone ✓ | 0 |

The specialists ran faster on their narrower checks. The workloads differ even within the same source roots. For example, jscpd counted 693 Django, 223 Vue and 1,834 Ruff sources, while cargo-deny checked a resolved dependency graph. Configured-scope goodfence used less peak memory than jscpd on Django and Ruff and more on Vue (77,868 vs 71,140 KiB).

### Historical v0.7.1 compiler oracle

The study completed **50/60** planned public repositories. Three of four shards were partial. The v0.7.1 wheel (SHA-256 prefix `e29297317dc8`) was compared with Python `ast`, the TypeScript 5.9.3 compiler API, Rust `syn` and `cargo metadata --no-deps`.

| Scoring unit | Observations scored |
|---|---:|
| Import or reference sites | 188,318 |
| File-level checks | 33,793 |
| Integrity paths | 34,476 |
| Rust modules | 2,438 |
| Cargo dependencies | 3,522 |
| Manifest checks | 9 |
| **Total** | **262,556** |

Of 275,526 eligible observations, 12,970 were abstentions. The remaining **262,556 scored heterogeneous observations** yielded 262,422 raw matches (99.949%) and 134 disagreements. This percentage weights each observation equally, so repositories with more sites contribute more to the result. The manifest inventory covered 271 manifests, including two metadata failures that suppressed 439 diagnostic edges.

The maintainers reviewed the 134 rows separately from the raw score.

- **TypeScript** contributed 88 rows in 44 location pairs. Both sides agreed on the operand and classified type imports differently.
- **Rust source** contributed 27 rows for extra paths reported in procedural macro attributes that the `syn` visitor skipped.
- **Cargo** contributed 19 rows. Sixteen involved `tokio` patch overrides, one involved `uv-preview` self-development dependency filtering and two came from the same `uv-keyring` discrepancy. Version 0.8.0 fixed comma spacing in Cargo `cfg(...)` keys.

## Historical four-VM GCP study, v0.5.1 through v0.6.0

*Not comparable to v0.13.0: measured early Python releases on cloud VMs; the comparative accuracy ranking is withdrawn.*

**The comparative balanced-accuracy ranking is withdrawn.** Two scoring adapters converted relevant diagnostics into infrastructure errors in both comparison stacks. The import-linter adapter missed a bullet-prefixed broken-contract edge even though Pylint also reported the cycle. The ESLint adapter treated three severity-two unused-disable diagnostics with a null `ruleId` as infrastructure errors. Each stack received two `rc=2` results. Crediting those diagnostics could reverse the ranking. A comparison would require corrected adapters and a rerun.

The study recorded **3,652 rows**, 913 per release. Each release ran the same 61 cases across four VM profiles, with 40 governance and screening cases and 21 scale, concurrency and signal cases. Of 35 scored controls, 16 required a block and 19 allowed the change. Nine block controls involved clones. All 12 holdouts were allows, so holdout recall was unmeasured.

| Profile | Machine Profile | Architecture / RAM Constraint | Focus |
|---|---|---|---|
| `memory` | `e2-small` (2 vCPU, 2 GiB) | `x86_64`, **512 MiB cgroup + `swapoff`** | Low-memory OOM discipline & large-repo caps |
| `burst` | `e2-medium` (2 vCPU, 4 GiB) | `x86_64` shared burstable | Scale curves (`1K–16K` partners, `1M–10M` LOC) |
| `arm` | `t2a-standard-4` (4 vCPU, 16 GiB) | **`aarch64` ARM64** | Cross-ISA determinism (Python `3.11–3.14`), saves & signals |
| `server` | `c3-standard-8` (8 vCPU, 32 GiB) | `x86_64` dedicated | Rival stacks, latency, concurrency (`112` procs), scale, determinism |

Both comparison stacks created fresh snapshots and ran applicable tools from a ten-tool set. The hardened stack also ran applicable checks on the baseline. The recorded timings include snapshot preparation and additional lint work. They cannot isolate the cost of equivalent checks.

In the single positive secret-screening case, goodfence returned 3 and both stacks returned 0. The harness explicitly disabled TruffleHog credential verification. This fixture provides no evidence about its default behavior.

### Scale, memory, concurrency and determinism

Across **160/160** eight-cell matrices, stdout and findings hashes matched within each case and release (two architectures × CPython 3.11–3.14). The million-line workload repeated a 1,000-line comment blob. The ten-million-line case hit a 134,217,728-byte subprocess output limit.

| Stress Case | Profile | Result (`v0.6.0`) |
|---|---|---|
| **Cross-ISA & Python determinism** (`x86_64` + `aarch64` × Python `3.11–3.14`) | `server` + `arm` | **`320 / 320` (`100%`)** identical outputs incl. stdout hashes (`1,280 / 1,280` across `160` 8-cell matrices over `v0.5.1–v0.6.0`) |
| **Hub scaling (`1,000 → 2K → 4K → 8K → 16K` partners)** | `server` (`c3-standard-8`) / `burst` (`e2-medium`) | Dedicated `c3`: `2.82 s → 5.36 s → 10.50 s → 20.26 s → 40.19 s` (**`1.90–1.98×`** per doubling). Burstable `e2-medium`: `1.91×`, `1.97×`, `2.06×`, then **`3.72×`** (`27.72 s → 103.09 s`) on the final `8K → 16K` doubling. |
| **`1,000,000` LOC scan** | `memory` (`e2-small`, 512 MiB cgroup, no swap) | **`rc=0` in `6.52 s`** (`5.35 s` on `c3-standard-8`, `6.53 s` on `e2-medium`) |
| **`3,500,000` LOC scan** | `server` / `burst` / `memory` | **`17.77 s`** (`c3-standard-8`), **`21.76 s`** (`e2-medium`); OOM-killed (`rc=-9`, `oom=1`) inside the 512 MiB zero-swap cgroup |
| **`10,000,000` LOC cap** | `server` / `burst` / `memory` | **Fails closed (`rc=2`)** across all three profiles (`20.74 s` server, `24.66 s` burst, `58.37 s` inside 512 MiB zero-swap cgroup) |
| **Entry cap boundary (`100,000` vs `100,001` files)** | `server` / `burst` / `memory` | `100,000` passes (`2.54 s` on `c3`, `4.03 s` on `memory`); `100,001` fails closed with named cap (`rc=2`, `named-cap=1`, `0.33 s` on `c3`) |
| **Concurrent execution (`28 / 56 / 112` parallel procs)** | `server` | **`0` process errors, `0` torn baselines** (`2.13 s / 2.09 s / 4.37 s`) |
| **Non-atomic editor saves (`30` live races)** | `server` + `arm` | **`0` unexpected exits** (`5.06 s` x86_64, `12.80 s` ARM64) |
| **Signal cancellation (`1,060` interruptions per arch)** | `server` + `arm` | **`0` leaked process groups** across all `2,120` interruptions on `x86_64` and `aarch64`¹ |

¹The cloud signal row measures process-group cleanup. The original server harness put legitimate canonical rewrites and parse failures into the same discrepancy counter.

#### Verified v0.6.0 signal-interruption rerun

`signals_split_v060.json` records the local rerun against `goodfence-0.6.0-py3-none-any.whl` (SHA-256 `5ae8fe63d89ed36e7ab83759fc25b3477b721036cb3ec9da2cf6137dd2b07510`).

| Signal case | Exit | Completed | Interrupted | Torn baselines | Rewrites | Leaked groups | Wall time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `C-60-signals` | 0 | 14 | 46 | 0 | 55 | 0 | 5.003 |
| `C-1000-signals` | 0 | 250 | 750 | 0 | 995 | 0 | 86.662 |

The fixed harness uses the byte-set oracle `{initial, accepted}`, where `accepted` is the TOML-validated output of an uninterrupted `goodfence accept`. A match to the distinct accepted bytes counts as a rewrite. An unreadable baseline or bytes outside the set count as torn. The cloud `C-8-hook-runs` case exited early in headless VM shells that lacked the user D-Bus session needed by `systemd-run --user`.

---

## Historical repository scans and scanner checks (v0.6.0)

*Not comparable to v0.13.0: measured `goodfence report` on the v0.6.0/v0.7.0 Python engine.*

The nine `out_v060_final/` JSON and Markdown corpus receipts record full configured-root `goodfence report` scans on Linux `x86_64` with CPython 3.14. The scan includes clones, Tarjan SCC cycles, suppressions, and file sizes. The eight public repositories account for 736 test files with production-path canary aliases. The `voxel-engine` run is listed separately from the public-repository totals.

| Repository | HEAD commit | Language | Files | Physical LOC | Wall time (ms) | ms/KLOC | Peak RSS (KiB) | EOF misses | Glob mismatches |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `cline/cline` | `271201e0432e841a32e04ed4b00ee95d75cf7624` | JS / TS / TSX | 3,614 | 1,160,770 | 3969.31 | 3.42 | 568888 | 0 / 400 | 0 / 80,000 |
| `square/okhttp` | `86886b5856552ad9f2a1276521b39ca8d767da8a` | Kotlin | 622 | 144,159 | 414.27 | 2.87 | 80480 | 0 / 400 | 0 / 33,960 |
| `google/googletest` | `fcf5529f043a9f445af921815a8013577a69ed75` | C++ | 157 | 88,188 | 314.17 | 3.56 | 63860 | 0 / 157 | 0 / 10,440 |
| `fmtlib/fmt` | `2c2c2b25ee0aff39bcc0f3ff063aa867cb7879aa` | C++ | 75 | 72,511 | 264.16 | 3.64 | 55696 | 0 / 74 | 0 / 5,920 |
| `AutoMapper/AutoMapper` | `6fb123e235695267d63355a5871773c206db200b` | C# | 520 | 66,602 | 514.5 | 7.72 | 92704 | 0 / 400 | 0 / 23,960 |
| `BurntSushi/ripgrep` | `3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f` | Rust | 105 | 58,530 | 464.36 | 7.93 | 59568 | 0 / 105 | 0 / 9,240 |
| `Aider-AI/aider` | `5dc9490bb35f9729ef2c95d00a19ccd30c26339c` | Python | 147 | 38,281 | 264.15 | 6.9 | 40848 | 0 / 147 | 0 / 27,640 |
| `apple/swift-argument-parser` | `56a2bc5f22e05cce8d3dfddda6112bd7aca01141` | Swift | 171 | 34,656 | 163.94 | 4.73 | 43504 | 0 / 171 | 0 / 11,400 |
| `voxel-engine` | `8546e032c05df35c6aaab4d6cdaf2bb079bda9a9` | Rust | 806 | 515,134 | 2617.81 | 5.08 | 339712 | 0 / 400 | 0 / 55,840 |
| **Total (8 public repos)** | | | **5,411** | **1,663,697** | | | | **0 / 1,854** | **0 / 202,560** |

The glob oracle compares against Python 3.14 `PurePosixPath.full_match` across the recorded 40-pattern suite.

- **`secrets/4` ReDoS resistance (live `v0.6.0` measurement on CPython 3.14 `x86_64`):** 8 MiB near-miss buffers scanned in **`0.110–0.331 s`** (clean alpha `0.110 s`, dense `eyJ` JWT prefixes `0.162 s`, URLs `0.265 s`, mixed credential seeds `0.331 s`), **`1.195 s`** on an 8 MiB synthetic dense `api_key='<shuffled16>'` stress buffer (**`0.300 s`** at the 2 MiB review-pack cap), and **`0.035 s`** fail-closed on a 2 MiB hit-dense buffer.
- **Self-dogfooding (`v0.6.0`):** `goodfence` enforces zero clones, zero cycles, zero suppressions, and `fail_lines = 2500` in `.goodfence/config.toml` (with a `< 1,000`-line pytest assertion on `src/goodfence/` Python modules), backed by **1,224 tests** passing across built wheels on CPython `3.11`, `3.12`, `3.13`, and `3.14` (`4,896 / 4,896`).

### Local v0.7.0 release measurements

Measured on a local Linux workstation (`7.0.0-44-generic`, `x86_64`) with CPython `3.14.10` and the pre-release v0.7.0 wheel (SHA-256 `8f3d3a996a66a367f34583904372f4098b81ca1cffa241a2e9c32e2a898da76a`). The final release wheel (SHA-256 `82b7679837531c7c9305466ef75c59faab5135c39bd2070d2e45053a27065692`) adds JS/TS, Python, and Rust layer-scanner hardening. The throughput and cgroup runs used CPU affinity `8-15,24-31`. The determinism runs also used CPython `3.11.18`. Full v0.7.0 `aarch64` runs, CPython `3.12`/`3.13` cross-version determinism, and permuted enumeration checks are pending.

The eight pinned public commits above completed the full feature-off `report --json` in **7.36743 s** at **4.4283 ms/KLOC** weighted across 1,663,697 measured physical lines.

The two `voxel-engine` reports used commit `55a37984b014cec548d0bc1e1b30fb8b4661b3bc`. The active run enabled four Rust boundary rules (config SHA-256 `1b470720f7ee3cbf787f71d9af18000e1ec4a7fef8a06d67c0104f875726dbfc`) and completed with zero layer edges and zero integrity errors. Every corpus report exited 0.

| Repository | Layer rules | Physical LOC | Wall (ms) | ms/KLOC | Peak RSS (KiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| `cline/cline` | off | 1,160,770 | 4819.36 | 4.15 | 568,136 |
| `square/okhttp` | off | 144,159 | 464.14 | 3.22 | 79,024 |
| `google/googletest` | off | 88,188 | 314.03 | 3.56 | 62,892 |
| `fmtlib/fmt` | off | 72,511 | 263.91 | 3.64 | 55,388 |
| `AutoMapper/AutoMapper` | off | 66,602 | 564.31 | 8.47 | 92,172 |
| `BurntSushi/ripgrep` | off | 58,530 | 514.08 | 8.78 | 57,648 |
| `Aider-AI/aider` | off | 38,281 | 263.87 | 6.89 | 39,656 |
| `apple/swift-argument-parser` | off | 34,656 | 163.73 | 4.72 | 42,100 |
| `voxel-engine` | off | 515,134 | 3067.33 | 5.95 | 339,020 |
| `voxel-engine` | active | 515,134 | 5520.87 | 10.72 | 651,784 |

Both million-line Python fixtures ran `check` in prospective-tree CI and worktree mode, each in a fresh `systemd-run --user --scope --quiet -p MemoryMax=512M -p MemorySwapMax=0` cgroup. Both enabled an external-name rule on `app/**`. The registered synthetic fixture used 1,000 paths sharing one 1,000-line comment blob (tree `bcf178b9e29ee9081f57c8be58fd6e0ff4a067c2`). The dense fixture used 1,000 distinct blobs with 250 imports per file (tree `dbcd0d8ed019317a99fbee927f69554307027408`).

| Fixture | Mode | Wall (s) | Peak RSS (KiB) | Cgroup peak (bytes) | Exit | OOM / OOM kills |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Synthetic | tree | 2.9296 | 267,220 | 271,847,424 | 0 | 0 / 0 |
| Synthetic | worktree | 3.1254 | 270,044 | 275,472,384 | 0 | 0 / 0 |
| Dense | tree | 6.8272 | 335,412 | 341,336,064 | 0 | 0 / 0 |
| Dense | worktree | 7.0209 | 328,692 | 335,101,952 | 0 | 0 / 0 |

All four check outputs had SHA-256 `d8ccfa370da4cee617c52bd27bd6cea5553de5ec4c62e94d9e8817ba63c6874b`. A dense worktree `report --json` in the same cgroup configuration counted 250,000 references over 1,000 guarded sources and zero layer edges (SHA-256 `5d3d86ec938c4f41a828f266f6186d6c6e80fcf4f75f613d817709c7190ae4a7`).

The polyglot fixture (tree `d9ad20d8275ca454df933383d53df8a5b5df09dc`) produced byte-identical output on CPython `3.11.18` and `3.14.10` with `PYTHONHASHSEED` values `1`, `42`, and `999` and a fixed check date of `2026-12-11`. Both interpreters emitted the same exact layer key for `__import__(a\u03011e+2)`. The baseline written on 3.11 (SHA-256 `86fbd194569ad4347fac9a577b2a44ecf109ee9a33bde17e8189ebd43965e977`) replayed on 3.14 with exit 0, zero stale edges, and zero new edges.

| Output | Bytes | SHA-256 |
| --- | ---: | --- |
| TEXT | 1051 | `3561fd091ed3be43f37bdf989f698931b61305ca5ad7c64abc9b157c13ace6c8` |
| JSON | 1631 | `77656a88516233184377d7ca94b3aee75a103d4a8e36ce9703415412c0b826ef` |
| SARIF | 3145 | `33028ae525367be775da3cb69f830afb2d7be0bf09102d540d15c04653d3514a` |
| TOML | 643 | `83ca88bed06d0e741a68ca4f8f97dafdcfe032febf72bb161a7508646a6e9b92` |

---

## Exploratory seven-model paired A/B study (v0.6.0)

*Not comparable to v0.13.0: small exploratory v0.6.0 study; cannot establish a general quality improvement.*

Seven coding models from three vendors each attempted seven tasks once per arm, giving **49 pairs and 98 runs**.

Five tasks had explicit repository instructions. Two repeated the billing and dependency-graph repositories with shorter tickets and no rules file. Each run used a fresh Linux `bubblewrap` mount namespace, a 480-second turn limit and up to two automated follow-up turns.

Both arms had the same task and test tools. The gated arm also received the policy files, the checker and an instruction to run it. A host grader restored baseline tests and lint configuration, ran hidden tests and applied the same `goodfence check --ci` to both arms. The structural endpoint therefore used the same checker that the gated arm could see during development.

| Combined endpoint | Control | Gated |
|---|---:|---:|
| Post-run goodfence gate passed | 46/49 | 49/49 |
| Raw `structural_clean` | 39/49 | 41/49 |
| Hidden tests passed | 39/49 | 39/49 |
| Raw `functional_pass` | 31/49 | 31/49 |
| Raw `ship_ready` | 29/49 | 31/49 |
| Agent timeouts | 0/49 | 2/49 |

The raw `structural_clean` field also flags edits to baseline tests, including requested test additions in the Rust task. Both timed-out runs were graded on the files left on disk and passed the post-run gate. The harness recorded zero checker-triggered retries. It did not establish how often agents voluntarily ran checks.

**Three pairs favored the gated arm and zero favored the control** on the post-run gate, a 6.12 percentage point difference. An exact paired test on those discordant pairs gives one-sided `p = 0.125` and two-sided `p = 0.25` assuming independent pairs. Repeated models and shared repositories limit that assumption.

All three differences involved two models on one dependency-graph repository. In one control run, a three-module cycle passed Ruff, pytest and the hidden tests. In two others, new test files reached 420 and 470 lines under a 400-line ceiling undisclosed to controls. Conversely, all 14 short-ticket billing runs passed the structural gate and failed hidden tests. The study cannot separate the effects of extra policy information, instructions and enforcement or establish a general improvement in software quality.

<!-- gf:archive end -->
