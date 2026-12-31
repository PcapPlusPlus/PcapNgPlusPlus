"""Append to every committed corpus file with every append script, and compare the dump with the golden recorded
from legacy.

light_pcapng_open_append() reads the whole file first, so appending runs the parser over the committed corpus. The
generated cases are left out: test_read already runs the parser over them, and appending to each would only multiply
goldens. The dump covers whether the open succeeded, the file info it found, the resulting file's size and sha256,
and a read of the file afterwards.
"""

import json
import shutil

import pytest

from conftest import (
    GOLDEN_DIR,
    WRITE_CASES_DIR,
    append_scripts,
    case_timeout,
    check_no_stale_goldens,
    committed_corpus_cases,
    compare_with_golden,
    expect_failure_if_timestamps_overflow,
    is_zstd_case,
    script_timestamps,
)

APPEND_GOLDEN_DIR = GOLDEN_DIR / "append"

# Write scripts whose output is then appended to, as PcapPlusPlus does with files it wrote itself
WRITTEN_FILE_CASES = [
    "comments/mixed",
    "fileinfo/all_strings",
    "fileinfo/default_no_packets",
    "packets/link_types_33",
    "packets/link_types_mixed",
]

MISSING_FILE_SCRIPT = "packets"
MISSING_FILE_GOLDEN = APPEND_GOLDEN_DIR / "missing_file.json"


def golden_path(case_id, script_name):
    return APPEND_GOLDEN_DIR / case_id / f"{script_name}.json"


def append_cases():
    return [
        pytest.param(case_id, path, name, script, id=f"{case_id}/{name}")
        for case_id, path in committed_corpus_cases()
        for name, script in append_scripts()
    ]


@pytest.mark.parametrize("case_id, path, script_name, script", append_cases())
def test_append(case_id, path, script_name, script, tool, backend, regen_golden, request, tmp_path):
    if is_zstd_case(case_id) and not tool.info["zstd"]:
        pytest.skip("tool built without zstd")

    golden = golden_path(case_id, script_name)
    expect_failure_if_timestamps_overflow(request, tool, golden, regen_golden, script_timestamps(script))
    # Append modifies the file, so work on a copy with the same name; the name decides whether it's read as zstd
    target = tmp_path / path.name
    shutil.copyfile(path, target)
    actual, crash = tool.append(backend, script, target, case_timeout(golden, regen_golden))
    compare_with_golden(golden, actual, crash, regen_golden, request, backend)


def written_golden_path(write_case, script_name):
    return golden_path(f"written/{write_case}", script_name)


def append_to_written_cases():
    return [
        pytest.param(write_case, name, script, id=f"{write_case}/{name}")
        for write_case in WRITTEN_FILE_CASES
        for name, script in append_scripts()
    ]


@pytest.mark.parametrize("write_case, script_name, script", append_to_written_cases())
def test_append_to_written_file(write_case, script_name, script, tool, backend, regen_golden, request, tmp_path):
    """Append to a file the same backend has just written."""
    write_script = WRITE_CASES_DIR / f"{write_case}.json"
    golden = written_golden_path(write_case, script_name)
    timestamps = script_timestamps(write_script) + script_timestamps(script)
    expect_failure_if_timestamps_overflow(request, tool, golden, regen_golden, timestamps)

    _, crash = tool.write(backend, write_script, tmp_path)
    assert crash is None, crash
    target = tmp_path / json.loads(write_script.read_text()).get("fileName", "out.pcapng")
    actual, crash = tool.append(backend, script, target, case_timeout(golden, regen_golden))
    compare_with_golden(golden, actual, crash, regen_golden, request, backend)


def test_flush_while_appending_reaches_disk(tool, backend, tmp_path):
    """After a flush, everything appended is on disk before the file is closed. For writing, the golden of
    flush/reaches_disk checks this."""
    _, crash = tool.write(backend, WRITE_CASES_DIR / "fileinfo" / "default_one_packet.json", tmp_path)
    assert crash is None, crash
    script = tmp_path / "script.json"
    steps = [{"packet": {"data": {"length": 60}, "timestampSec": 1700000000}}, {"flush": True}, {"recordFileSize": True}]
    script.write_text(json.dumps({"steps": steps}))
    dump, crash = tool.append(backend, script, tmp_path / "out.pcapng")
    assert crash is None, crash
    result = json.loads(dump)
    assert result["reread"]["packetCount"] == 2
    assert result["recordedFileSizes"] == [result["file"]["size"]]


def test_append_to_missing_file(tool, backend, regen_golden, tmp_path, request):
    """light_pcapng_open_append() on a file that doesn't exist."""
    script = dict(append_scripts())[MISSING_FILE_SCRIPT]
    actual, crash = tool.append(backend, script, tmp_path / "missing.pcapng")
    compare_with_golden(MISSING_FILE_GOLDEN, actual, crash, regen_golden, request, backend)


def test_no_stale_append_goldens(regen_golden):
    """Every append golden belongs to a case. With --regen-golden, stale ones are deleted instead."""
    expected = {golden_path(case_id, name) for case_id, _ in committed_corpus_cases() for name, _ in append_scripts()}
    expected |= {written_golden_path(case, name) for case in WRITTEN_FILE_CASES for name, _ in append_scripts()}
    expected.add(MISSING_FILE_GOLDEN)
    check_no_stale_goldens(APPEND_GOLDEN_DIR, expected, regen_golden)
