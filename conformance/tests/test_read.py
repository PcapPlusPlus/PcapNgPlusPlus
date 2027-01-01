"""Read every corpus file with the backend under test and compare the dump with the golden recorded from legacy."""

import sys

import pytest

from conftest import (
    GOLDEN_DIR,
    case_timeout,
    check_no_stale_goldens,
    compare_with_golden,
    corpus_cases,
    expect_failure_if_timestamps_overflow,
    is_zstd_case,
)

# Each corpus file is read once per open mode
READ_MODES = {
    "default": [],  # what PcapPlusPlus does
    "all_interfaces": ["--all-interfaces"],
}

READ_GOLDEN_DIR = GOLDEN_DIR / "read"


def golden_path(case_id, mode):
    return READ_GOLDEN_DIR / case_id / f"{mode}.json"


def read_cases():
    return [
        pytest.param(case_id, path, mode, id=f"{case_id}/{mode}")
        for case_id, path in corpus_cases()
        for mode in READ_MODES
    ]


@pytest.mark.parametrize("case_id, path, mode", read_cases())
def test_read(case_id, path, mode, tool, backend, regen_golden, request):
    if is_zstd_case(case_id) and not tool.info["zstd"]:
        pytest.skip("tool built without zstd")

    golden = golden_path(case_id, mode)
    expect_failure_if_timestamps_overflow(request, tool, golden, regen_golden)
    actual, crash = tool.read(backend, path, READ_MODES[mode], case_timeout(golden, regen_golden))
    compare_with_golden(golden, actual, crash, regen_golden, request, backend)


# Files to keep reading after the end: complete, truncated and damaged ones. At a damaged block legacy reports the end,
# but the next call carries on after the block, so it can return more packets.
AFTER_END_CASES = [
    "generated/bitflips/epb_trailing_length_bit_00.pcapng",
    "generated/bitflips/idb_trailing_length_bit_05.pcapng",
    "generated/epb/comment.pcapng",
    "generated/truncation/at_100.pcapng",
    "generated/zstd/one_frame.pcapng.zst",
    "generated/zstd/truncated_frame.pcapng.zst",
]
READS_AFTER_END = 5


def after_end_golden_path(case_id):
    return READ_GOLDEN_DIR / "after_end" / f"{case_id}.json"


@pytest.mark.parametrize("case_id", AFTER_END_CASES)
def test_read_after_end(case_id, tool, backend, regen_golden, request):
    """Ask for more packets after the reader has reported the end."""
    if is_zstd_case(case_id) and not tool.info["zstd"]:
        pytest.skip("tool built without zstd")
    golden = after_end_golden_path(case_id)
    expect_failure_if_timestamps_overflow(request, tool, golden, regen_golden)
    args = ["--reads-after-end", str(READS_AFTER_END)]
    actual, crash = tool.read(backend, dict(corpus_cases())[case_id], args, case_timeout(golden, regen_golden))
    compare_with_golden(golden, actual, crash, regen_golden, request, backend)


MISSING_FILE_NAMES = ["missing.pcapng", "missing.pcapng.zst"]


@pytest.mark.parametrize("name", MISSING_FILE_NAMES)
def test_read_missing_file(name, tool, backend, regen_golden, tmp_path, request):
    """light_pcapng_open_read() on a file that doesn't exist; a .zst name goes through the decompressing open."""
    if is_zstd_case(name) and not tool.info["zstd"]:
        pytest.skip("tool built without zstd")
    actual, crash = tool.read(backend, tmp_path / name, [])
    compare_with_golden(READ_GOLDEN_DIR / "missing" / f"{name}.json", actual, crash, regen_golden, request, backend)


DIRECTORY_NAMES = ["directory.pcapng", "directory.pcapng.zst"]


def directory_golden_path(name, mode):
    return READ_GOLDEN_DIR / "directory" / name / f"{mode}.json"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows doesn't open a directory as a file")
@pytest.mark.parametrize("mode", READ_MODES)
@pytest.mark.parametrize("name", DIRECTORY_NAMES)
def test_read_directory(name, mode, tool, backend, regen_golden, tmp_path, request):
    """light_pcapng_open_read() on a directory, which fopen() opens, but which can't be read."""
    if is_zstd_case(name) and not tool.info["zstd"]:
        pytest.skip("tool built without zstd")
    path = tmp_path / name
    path.mkdir()
    golden = directory_golden_path(name, mode)
    actual, crash = tool.read(backend, path, READ_MODES[mode], case_timeout(golden, regen_golden))
    compare_with_golden(golden, actual, crash, regen_golden, request, backend)


def test_no_stale_read_goldens(regen_golden):
    """Every read golden belongs to a corpus case. With --regen-golden, stale ones are deleted instead."""
    expected = {golden_path(case_id, mode) for case_id, _ in corpus_cases() for mode in READ_MODES}
    expected |= {READ_GOLDEN_DIR / "missing" / f"{name}.json" for name in MISSING_FILE_NAMES}
    expected |= {directory_golden_path(name, mode) for name in DIRECTORY_NAMES for mode in READ_MODES}
    expected |= {after_end_golden_path(case_id) for case_id in AFTER_END_CASES}
    check_no_stale_goldens(READ_GOLDEN_DIR, expected, regen_golden)
