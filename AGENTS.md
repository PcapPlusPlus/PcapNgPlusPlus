# PcapNgPlusPlus Development Guide

This file is for AI coding agents (Claude Code, Codex, Copilot, etc.) and human contributors. Read it before changing anything.

## What this repo is

PcapNgPlusPlus is a C++14 rewrite of LightPcapNg, the C pcapng library that PcapPlusPlus uses today. The goal is a replacement with a modern C++14 API (no C interface) and the same behavior as LightPcapNg, except deliberate fixes, with no leaks and no memory or performance regressions. Phase 1 is feature parity with LightPcapNg; extensions come in phase 2.

The repo holds four things:

| Path | What | Rules |
| --- | --- | --- |
| `legacy/` | Copy of PcapPlusPlus's `3rdParty/LightPcapNg`, the reference implementation | **Read-only.** Only `scripts/sync-legacy.sh` changes it |
| `src/`, `include/` | The new C++14 implementation | Normal development |
| `tests/` | Unit tests of the new implementation's internal classes | Normal development; don't edit `tests/third_party/` |
| `conformance/` | Generator, corpus, goldens, test tool, pytest suite | See "Conformance rules" below |

The full plan, milestones, open questions and decision log are in [`docs/PLAN.md`](docs/PLAN.md). Read it before starting any milestone work. The architecture of the new code is in [`docs/DESIGN.md`](docs/DESIGN.md); read it before working on `src/` or `include/`.

> The repo is at the start of milestone M4, the new implementation. `src/` and `include/` have only the first classes. When you add a directory, build command or test command, update this file in the same change.

## Conformance rules

These protect the suite's ability to detect regressions. Don't break them, even to make a test pass.

- **Never edit `legacy/` by hand.** To pick up a PcapPlusPlus fix, run the sync script against a PcapPlusPlus commit. It updates `legacy/UPSTREAM_COMMIT` and regenerates goldens.
- **Never edit files in `conformance/golden/` by hand.** Regenerate them from the legacy backend with `--regen-golden`, and review the diff.
- **Any intentional behavior change needs an entry in `conformance/divergences.yaml`**: a GitHub issue, the decision, the legacy and expected behavior, the tests it covers, and (from M4) the new code's expected dump for each. The format is at the top of the file, and `tests/test_divergences.py` checks it. Don't change a golden to make the new code pass.
- **The generator must be deterministic.** No timestamps, randomness without a fixed seed, or file-system ordering in its output. Golden files depend on it.
- **Generated `.pcapng` files are not committed.** Only real-world files (license checked) and minimized regressions go in `conformance/corpus/`.
- **Legacy and new code must be able to link into one binary.** Legacy keeps its `light_*` C symbols; new code lives in the `pcpp::pcapng` namespace.
- **Only the 11 functions in `light_pcapng_ext.h` are in scope.** Don't port or test unreachable legacy code (`light_advanced.c`, `light_manipulate.c`, flow, histogram, split).

## Coding conventions

Same as PcapPlusPlus:

- **C++14 only.** No C++17/20 features.
- **Namespace:** `pcpp::pcapng`, with internals in `pcpp::pcapng::internal`.
- **Naming:** classes `PascalCase`, methods `camelCase`, members `m_PascalCase`.
- **Header guards:** `#pragma once`.
- **Formatting:** `clang-format` 19.1.6. One `.clang-format` at the top of the repo, a copy of PcapPlusPlus's, covers all our code. Never reformat `legacy/`, which `.clang-format-ignore` excludes, or the `third_party/` folders, whose own `.clang-format` turns formatting off.
- **Docs:** public API gets Doxygen `///` comments.
- **Memory:** RAII; no raw `new`/`delete` without clear ownership. Classes that own memory define or delete copy operations.
- **Python** (generator, pytest): standard library where possible; dependencies in `conformance/requirements.txt`.

## Building and testing

```bash
cmake -S . -B build                      # add -DLIGHT_PCAPNG_ZSTD=ON for zstd support (needs zstd >= 1.4.0)
cmake --build build
```

This builds four things:

- **The legacy library**, `light_pcapng_legacy`, an alias of legacy's `light_pcapng` OBJECT library. It builds with PcapPlusPlus's own `legacy/CMakeLists.txt`, so its sources and flags match what PcapPlusPlus ships.
- **The conformance tool**, `build/conformance/tool/pcapng-conformance-tool`. Its usage and the dump format are in [`conformance/README.md`](conformance/README.md).
- **The new library**, `pcapngpp`, from `src/`.
- **Its unit tests**, `build/tests/pcapngpp-unit-tests`. They use Catch2, which is in `tests/third_party/`. `-DPCAPNGPP_BUILD_TESTS=OFF` leaves them out.

CI builds with `-DPCAPNGPP_WARNINGS_AS_ERRORS=ON`, which makes warnings in the new library and its unit tests fail the build. Use it locally to catch them before CI does.

The default build type is Release, as in PcapPlusPlus. Generate goldens only from a Release build, because a Debug build lets legacy's `assert()` calls abort on some malformed inputs.

To run the unit tests (with Visual Studio, add `-C Release`):

```bash
cd build && ctest --output-on-failure
```

To run the conformance suite:

```bash
python3 -m pip install -r conformance/requirements.txt
cd conformance
python3 -m pytest --tool-path=../build/conformance/tool/pcapng-conformance-tool                 # compare with goldens
python3 -m pytest --tool-path=../build/conformance/tool/pcapng-conformance-tool --regen-golden  # rewrite goldens
```

- **The suite generates part of its corpus at startup** (`conformance/generator/`); add `--generated-dir=<dir>` to keep the files. To run the generator alone: `cd conformance && python3 -m generator --out <dir>`.
- **Write `--tool-path=<path>` with `=`.** With a space and no test path, pytest takes the tool path for a test path and doesn't find the suite.
- **Multi-config generators** (Visual Studio) put the tool in `build/conformance/tool/Release/`.
- **Regenerate goldens only from a Release build with zstd.** `--regen-golden` refuses to run otherwise. Review the golden diff before committing.

To measure coverage of legacy, as the `coverage` CI job does (GCC; with clang, add `--gcov-executable "llvm-cov gcov"`, or `"xcrun llvm-cov gcov"` on macOS):

```bash
cmake -S . -B build-cov -DPCAPNGPP_BUILD_COVERAGE=ON -DLIGHT_PCAPNG_ZSTD=ON && cmake --build build-cov
(cd conformance && python3 -m pytest --tool-path=../build-cov/conformance/tool/pcapng-conformance-tool)
pip install gcovr==8.6
gcovr --config conformance/coverage/gcovr.cfg --root . --object-directory build-cov --print-summary
```

Coverage counts the legacy code the 11 ext functions can reach. `conformance/coverage/gcovr.cfg` excludes the rest: 3 files with no reachable function, and the unreachable functions in the other files. `conformance/coverage/reachability.py` generates the config from a static analysis of the sources:

- **After a legacy sync**, regenerate it with `python3 conformance/coverage/reachability.py --write-config`; `scripts/sync-legacy.sh` does this.
- **`tests/test_coverage_config.py`** fails if the config is out of date.
- **`exclude-function` needs GCC 14 or newer.** With clang, or an older GCC, gcovr silently ignores it, so the coverage job runs `conformance/coverage/check_report.py` to fail in that case.

The job uploads the report to Codecov and fails the Codecov check if coverage drops.

To run the sanitizer job locally (ASan and UBSan on legacy; a report fails the case):

```bash
cmake -S . -B build-san -DPCAPNGPP_BUILD_SANITIZERS=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo -DLIGHT_PCAPNG_ZSTD=ON
cmake --build build-san
cd conformance
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 python3 -m pytest --sanitizer-mode --tool-path=../build-san/conformance/tool/pcapng-conformance-tool
```

If a new case fails only there, legacy hits undefined behavior on it, and its golden can't be trusted. Change the case so it doesn't, or, for a known legacy bug, add it to `conformance/sanitizer_known_issues.json` with the reason.

To run the benchmarks (see `bench/README.md`):

```bash
cmake -S . -B build-bench -DCMAKE_BUILD_TYPE=Release -DPCAPNGPP_BUILD_BENCHMARKS=ON -DLIGHT_PCAPNG_ZSTD=ON
cmake --build build-bench --target pcapng-bench
python3 bench/run_benchmarks.py --bench-path build-bench/bench/pcapng-bench
```

Format with `clang-format` 19.1.6; `pip install clang-format==19.1.6` provides it.

To sync `legacy/` with PcapPlusPlus:

```bash
scripts/sync-legacy.sh [--repo <path-or-url>] [<ref>]   # default: seladb/PcapPlusPlus master; also regenerates goldens
git add -f legacy conformance/golden                    # -f: some upstream files match .gitignore patterns
scripts/sync-legacy.sh --check                          # exit 1 if legacy/ differs from upstream
```

CI (`.github/workflows/build.yml`) builds on PcapPlusPlus's platform matrix: Linux (PcapPlusPlus Docker images, GCC and Intel icx), macOS (arm64 and x86_64), Visual Studio (Win32, x64, ARM64), MinGW-w64, FreeBSD and Android. zstd is on where the platform provides it. Every job that can run the tool also runs the conformance suite; Android and the macOS cross-compile only build. A separate job warns when `legacy/` falls behind PcapPlusPlus `master`.

## Before opening a PR

- [ ] Builds on Linux, ideally macOS and Windows too.
- [ ] Conformance suite passes; sanitizer job is clean.
- [ ] No hand edits to `legacy/` or `conformance/golden/`.
- [ ] New divergences are in `divergences.yaml` with an issue link.
- [ ] `docs/PLAN.md` updated: milestone items ticked, decisions logged.
- [ ] Code formatted with `clang-format`.
