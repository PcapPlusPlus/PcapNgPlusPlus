"""Run every write script with the backend under test and compare the dump with the golden recorded from legacy.

The dump covers whether the open succeeded, the written file's size and sha256 (uncompressed files only) and a read
of the written file with the same backend.
"""

import json
import random

import pytest

from conftest import (
    GOLDEN_DIR,
    case_timeout,
    check_no_stale_goldens,
    compare_with_golden,
    expect_failure_if_timestamps_overflow,
    script_timestamps,
    write_case_needs_zstd,
    write_cases,
)

WRITE_GOLDEN_DIR = GOLDEN_DIR / "write"


def golden_path(case_id):
    return WRITE_GOLDEN_DIR / f"{case_id}.json"


@pytest.mark.parametrize("case_id, script", [pytest.param(c, p, id=c) for c, p in write_cases()])
def test_write(case_id, script, tool, backend, regen_golden, request, tmp_path):
    if write_case_needs_zstd(script) and not tool.info["zstd"]:
        pytest.skip("tool built without zstd")

    golden = golden_path(case_id)
    expect_failure_if_timestamps_overflow(request, tool, golden, regen_golden, script_timestamps(script))
    actual, crash = tool.write(backend, script, tmp_path, case_timeout(golden, regen_golden))
    compare_with_golden(golden, actual, crash, regen_golden, request, backend)


# PcapPlusPlus's levels, which map to zstd levels 3, 11 and 21
COMPRESSION_LEVELS = [1, 5, 10]


def compressible_packets(count=300, words_per_packet=80):
    """Text-like packets, where a higher level finds more to compress: as in real text, a few words are much more
    common than the rest. The seed is fixed."""
    rng = random.Random(1)
    letters = "abcdefghijklmnopqrstuvwxyz"
    words = ["".join(rng.choice(letters) for _ in range(rng.randint(3, 10))) for _ in range(500)]
    return [" ".join(words[int(len(words) * rng.random() ** 3)] for _ in range(words_per_packet)).encode() for _ in range(count)]


def test_higher_compression_level_writes_smaller_file(tool, backend, tmp_path):
    """The dump leaves out a compressed file's size, since it depends on the zstd version, so a backend that ignored
    the level would match every golden. Like PcapPlusPlus's TestPcapNgZstdCompressionLevels."""
    if not tool.info["zstd"]:
        pytest.skip("tool built without zstd")

    steps = [{"packet": {"data": data.hex()}} for data in compressible_packets()]
    sizes = []
    for level in COMPRESSION_LEVELS:
        script = tmp_path / f"level_{level}.json"
        script.write_text(json.dumps({"compressionLevel": level, "fileName": f"{level}.pcapng.zst", "steps": steps}))
        dump, crash = tool.write(backend, script, tmp_path)
        assert crash is None, crash
        assert json.loads(dump)["reread"]["packetCount"] == len(steps)
        sizes.append((tmp_path / f"{level}.pcapng.zst").stat().st_size)
    assert sizes[0] > sizes[1] > sizes[2], f"sizes at levels {COMPRESSION_LEVELS}: {sizes}"


def test_no_stale_write_goldens(regen_golden):
    """Every write golden belongs to a write script. With --regen-golden, stale ones are deleted instead."""
    expected = {golden_path(case_id) for case_id, _ in write_cases()}
    check_no_stale_goldens(WRITE_GOLDEN_DIR, expected, regen_golden)
