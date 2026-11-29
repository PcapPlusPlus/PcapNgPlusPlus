# Benchmarks

Speed and peak memory of the pcapng backends, compared with legacy on each platform. The plan, tolerances and schedule are in [`docs/PLAN.md`](../docs/PLAN.md) (Memory and performance).

## Running

```bash
cmake -S . -B build-bench -DCMAKE_BUILD_TYPE=Release -DPCAPNGPP_BUILD_BENCHMARKS=ON -DLIGHT_PCAPNG_ZSTD=ON
cmake --build build-bench --target pcapng-bench
python3 bench/run_benchmarks.py --bench-path build-bench/bench/pcapng-bench
```

`PCAPNGPP_BUILD_BENCHMARKS` is off by default, because it downloads Google Benchmark (v1.9.1, pinned by commit) with `FetchContent`.

The driver, `run_benchmarks.py`, uses only the Python standard library:

1. generates the inputs;
2. times every benchmark;
3. measures peak memory;
4. prints a table and writes `benchmark-report.json`.

| Option | Meaning | Default |
| --- | --- | --- |
| `--baseline`, `--candidate` | The backends to compare | `legacy`, `legacy-b` |
| `--large-mb`, `--small-mb` | Packet data in the large and small inputs | 64, 4 |
| `--repetitions` | Timing repetitions per benchmark; the median is compared | 5 |
| `--min-throughput` | Candidate throughput, as a fraction of the baseline's | 0.95 |
| `--memory-tolerance`, `--memory-slack-mb` | Candidate peak ≤ baseline peak × (1 + tolerance) + slack | 0.10, 1 |
| `--gate` | Exit with 1 if a benchmark is outside the limits | off: report only |
| `--work-dir` | Keep the inputs here instead of a temporary directory | |

`legacy-b` is a second, identical legacy backend. Comparing it with `legacy` measures the runner's noise, which is how the tolerances get calibrated per platform. When the new backend exists, it becomes the candidate.

In CI, the `Benchmarks` workflow (`.github/workflows/benchmarks.yml`) runs on the 9 benchmark platforms:

- on demand, from the Actions tab or with `gh workflow run Benchmarks`;
- on pull requests that change `bench/`.

Each platform's report is uploaded as an artifact, and its table goes to the run summary.

## How it measures

`pcapng-bench` has four modes:

| Mode | Does |
| --- | --- |
| `generate --inputs <dir> --large-mb <n> --small-mb <n>` | Writes the inputs under `<dir>/large/` and `<dir>/small/` |
| `list` | Prints the benchmark names as JSON |
| `time --inputs <dir> [Google Benchmark flags]` | Times every benchmark × backend on the large inputs |
| `memory --inputs <dir> --benchmark <name> --backend <name> --size <large\|small>` | Runs one benchmark once and prints the process's peak memory |

- **Speed:**
  - the driver runs Google Benchmark with repetitions and `--benchmark_enable_random_interleaving`, so drift on a shared runner affects both backends alike, and compares the medians;
  - real time is measured, since reading and writing include I/O.
- **Memory:**
  - each benchmark runs once per backend and input size, in its own process;
  - that process reports the OS's peak resident memory: `getrusage()` on Linux, macOS and FreeBSD, and `GetProcessMemoryInfo()` on Windows;
  - inputs are generated in a separate process, and write benchmarks generate packets one at a time into a reused buffer, so the peak is the backend's;
  - growth is the rise in peak from the small to the large input. The candidate's must be at most the baseline's, with the same margin. That's relative to the baseline because an allocator can raise the peak with the number of allocations even without a leak, as FreeBSD's does.
- **The benchmark path is thin:** open, iterate the packets touching their lengths and data, close. The conformance tool's dump isn't used, since building it would dominate the timing.

## Benchmarks

| Benchmark | Input |
| --- | --- |
| `read_small_packets` | 64-byte packets |
| `read_jumbo_packets` | 9000-byte packets |
| `read_option_dense` | 64-byte packets with 20 options each; a quarter of the data size, since the options make the file about 5x larger |
| `open_many_interfaces` | 32 IDBs (legacy's maximum), read with `read_all_interfaces` |
| `write_small_packets`, `write_jumbo_packets` | Writes the input size in 64- or 9000-byte packets |
| `append_small_packets` | Appends a tenth of the input size onto a copy of the 64-byte-packet input |
| `read_zstd` | The 64-byte-packet input, zstd level 5 (zstd builds only) |
| `write_zstd_1`, `write_zstd_5`, `write_zstd_10` | Compressed writes (zstd builds only). Level 10 writes a 32nd of the input: legacy maps it to zstd's level 21, which is about 30 times slower and peaks at about 320 MB. |

The inputs are generated at run time and never committed.
