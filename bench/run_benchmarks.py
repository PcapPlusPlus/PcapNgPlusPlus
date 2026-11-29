#!/usr/bin/env python3
"""Runs the benchmarks for two backends and compares them against the tolerances in docs/PLAN.md.

1. Generates the inputs (a large and a small size).
2. Times every benchmark on the large inputs with Google Benchmark: several repetitions, randomly interleaved, so
   that drift on the runner affects both backends alike. The median of each is compared.
3. Runs every benchmark once per backend and input size in its own process, for the OS's peak memory.
4. Checks, per benchmark:
   - speed: the candidate's throughput is at least --min-throughput of the baseline's;
   - memory: the candidate's peak is at most the baseline's x (1 + --memory-tolerance) + --memory-slack-mb;
   - growth: the candidate's peak grows from the small to the large input by at most the baseline's growth, with the
     same margin. Relative to the baseline, because an allocator can raise the peak with the number of allocations
     even without a leak (FreeBSD's jemalloc does: legacy itself grows there).

By default it compares "legacy-b" with "legacy": two identical backends, so every difference is runner noise. That's
how the tolerances get calibrated per platform. With --gate, a failed check fails the run; without it, the run only
reports.

Usage:
  run_benchmarks.py --bench-path <pcapng-bench> [--work-dir DIR] [--large-mb 64] [--small-mb 4] [--repetitions 5]
                    [--baseline legacy] [--candidate legacy-b] [--report report.json] [--gate]
"""

import argparse
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile

MB = 1024 * 1024


def run(command):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"error: {' '.join(map(str, command))} failed:\n{result.stdout[-2000:]}{result.stderr[-2000:]}")
    return result.stdout


def time_benchmarks(bench, inputs, backends, repetitions, out_file):
    """{(benchmark, backend): median real time in ms} from Google Benchmark's JSON."""
    run(
        [
            bench, "time", "--inputs", inputs,
            # Names are <benchmark>/<backend>/real_time (Google Benchmark adds /real_time for UseRealTime())
            f"--benchmark_filter=/({'|'.join(backends)})/real_time$",
            f"--benchmark_repetitions={repetitions}",
            "--benchmark_report_aggregates_only=true",
            "--benchmark_enable_random_interleaving=true",
            f"--benchmark_out={out_file}",
            "--benchmark_out_format=json",
        ]
    )
    medians, singles = {}, {}
    for entry in json.loads(pathlib.Path(out_file).read_text())["benchmarks"]:
        name, backend = entry["run_name"].removesuffix("/real_time").rsplit("/", 1)
        if entry.get("aggregate_name") == "median":
            medians[(name, backend)] = entry["real_time"]
        elif entry.get("run_type") == "iteration":
            singles[(name, backend)] = entry["real_time"]
    # With one repetition, Google Benchmark reports no aggregates, only the run itself
    return medians or singles


def peak_memory(bench, inputs, benchmark, backend, size):
    output = run([bench, "memory", "--inputs", inputs, "--benchmark", benchmark, "--backend", backend, "--size", size])
    return json.loads(output)["peakBytes"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bench-path", required=True, type=pathlib.Path)
    parser.add_argument("--work-dir", type=pathlib.Path, help="where inputs and outputs go (default: a temp dir)")
    parser.add_argument("--large-mb", type=int, default=64, help="packet data in the large inputs (default: 64)")
    parser.add_argument("--small-mb", type=int, default=4, help="packet data in the small inputs (default: 4)")
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--baseline", default="legacy")
    parser.add_argument("--candidate", default="legacy-b")
    parser.add_argument("--min-throughput", type=float, default=0.95)
    parser.add_argument("--memory-tolerance", type=float, default=0.10)
    parser.add_argument("--memory-slack-mb", type=float, default=1.0)
    parser.add_argument("--report", type=pathlib.Path, default=pathlib.Path("benchmark-report.json"))
    parser.add_argument("--gate", action="store_true", help="fail when a check fails (default: report only)")
    args = parser.parse_args()

    work = args.work_dir or pathlib.Path(tempfile.mkdtemp(prefix="pcapng-bench-"))
    inputs = work / "inputs"
    if inputs.exists():
        shutil.rmtree(inputs)
    bench = args.bench_path.resolve()
    backends = [args.baseline, args.candidate]

    print(f"Generating inputs ({args.large_mb} MB and {args.small_mb} MB of packet data) in {inputs}", flush=True)
    run([bench, "generate", "--inputs", inputs, "--large-mb", args.large_mb, "--small-mb", args.small_mb])
    benchmarks = json.loads(run([bench, "list"]))

    print(f"Timing {len(benchmarks)} benchmarks x {len(backends)} backends, {args.repetitions} repetitions", flush=True)
    times = time_benchmarks(bench, inputs, backends, args.repetitions, work / "time.json")

    print("Measuring peak memory, one process per benchmark, backend and size", flush=True)
    memory = {}
    for benchmark in benchmarks:
        for backend in backends:
            for size in ("large", "small"):
                memory[(benchmark, backend, size)] = peak_memory(bench, inputs, benchmark, backend, size)

    slack = args.memory_slack_mb * MB
    rows = []
    for benchmark in benchmarks:
        base_time, cand_time = times[(benchmark, args.baseline)], times[(benchmark, args.candidate)]
        throughput = base_time / cand_time if cand_time else 0.0
        base_peak = memory[(benchmark, args.baseline, "large")]
        cand_peak = memory[(benchmark, args.candidate, "large")]
        cand_small = memory[(benchmark, args.candidate, "small")]
        base_small = memory[(benchmark, args.baseline, "small")]
        base_growth = max(base_peak - base_small, 0)
        cand_growth = max(cand_peak - cand_small, 0)
        rows.append(
            {
                "benchmark": benchmark,
                "baselineMs": base_time,
                "candidateMs": cand_time,
                "throughputRatio": throughput,
                "speedOk": throughput >= args.min_throughput,
                "baselinePeakBytes": base_peak,
                "candidatePeakBytes": cand_peak,
                "candidateSmallPeakBytes": cand_small,
                "baselineSmallPeakBytes": base_small,
                "baselineGrowthBytes": base_growth,
                "candidateGrowthBytes": cand_growth,
                "memoryOk": cand_peak <= base_peak * (1 + args.memory_tolerance) + slack,
                "growthOk": cand_growth <= base_growth * (1 + args.memory_tolerance) + slack,
            }
        )

    report = {
        "platform": {"system": platform.system(), "machine": platform.machine(), "platform": platform.platform()},
        "settings": {k: str(v) for k, v in vars(args).items()},
        "results": rows,
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n")

    mark = lambda ok: "ok" if ok else "FAIL"
    lines = [
        f"### Benchmarks: {args.candidate} vs {args.baseline} on {platform.system()} {platform.machine()}",
        "",
        f"Large inputs {args.large_mb} MB, small {args.small_mb} MB; {args.repetitions} repetitions, median. "
        f"Limits: throughput >= {args.min_throughput:.0%}; peak <= baseline x {1 + args.memory_tolerance:.2f} "
        f"+ {args.memory_slack_mb:g} MB; growth from the small to the large input <= baseline's growth with the "
        "same margin.",
        "",
        "| Benchmark | Baseline ms | Candidate ms | Throughput | Peak MB (base / cand) | Growth MB (base / cand) "
        "| Speed | Memory | Growth |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        lines.append(
            f"| {r['benchmark']} | {r['baselineMs']:.1f} | {r['candidateMs']:.1f} | {r['throughputRatio']:.1%} "
            f"| {r['baselinePeakBytes'] / MB:.1f} / {r['candidatePeakBytes'] / MB:.1f} "
            f"| {r['baselineGrowthBytes'] / MB:.2f} / {r['candidateGrowthBytes'] / MB:.2f} "
            f"| {mark(r['speedOk'])} | {mark(r['memoryOk'])} "
            f"| {mark(r['growthOk'])} |"
        )
    failures = sum(not (r["speedOk"] and r["memoryOk"] and r["growthOk"]) for r in rows)
    lines += ["", f"{failures} of {len(rows)} benchmarks outside the limits" + ("" if args.gate else " (report only)")]
    summary = "\n".join(lines) + "\n"
    print(summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(summary)

    if args.work_dir is None:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if args.gate and failures else 0


if __name__ == "__main__":
    sys.exit(main())
