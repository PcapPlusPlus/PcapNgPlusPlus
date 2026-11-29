"""Checks divergences.yaml: every entry is complete, its case patterns match real tests, no test belongs to two
entries, and any expected dump it names exists. Needs no tool."""

import re
import subprocess
import sys

import pytest

from conftest import CONFORMANCE_DIR, DIVERGENCES_DIR, case_pattern_matches, load_divergences

REQUIRED = {"id", "issue", "decision", "summary", "legacy", "expected", "cases"}
ALLOWED = REQUIRED | {"expected_dumps"}
ISSUE_URL = re.compile(r"^https://github\.com/PcapPlusPlus/PcapNgPlusPlus/issues/\d+$")

ENTRIES = load_divergences()


@pytest.mark.parametrize("entry", [pytest.param(e, id=e.get("id", "?")) for e in ENTRIES])
def test_entry_is_complete(entry):
    assert REQUIRED <= set(entry), f"missing fields: {sorted(REQUIRED - set(entry))}"
    assert set(entry) <= ALLOWED, f"unknown fields: {sorted(set(entry) - ALLOWED)}"
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", entry["id"]), "id must be kebab-case"
    assert entry["decision"] in ("fix", "keep")
    assert isinstance(entry["issue"], str) and ISSUE_URL.match(entry["issue"]), "issue must link a GitHub issue"
    for field in ("summary", "legacy", "expected"):
        assert isinstance(entry[field], str) and entry[field].strip(), f"{field} must be text"
    assert isinstance(entry["cases"], list)


def test_ids_and_issues_are_unique():
    ids = [e["id"] for e in ENTRIES]
    assert len(ids) == len(set(ids)), "duplicate ids"
    issues = [e["issue"] for e in ENTRIES]
    assert len(issues) == len(set(issues)), "two entries link the same issue"


@pytest.fixture(scope="module")
def all_test_keys():
    """Every test ID in the suite, relative to tests/, whatever this run selected."""
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
        cwd=CONFORMANCE_DIR,
        capture_output=True,
        text=True,
    )
    keys = {line.split("tests/", 1)[-1] for line in result.stdout.splitlines() if "::" in line}
    assert keys, "collecting the suite failed:\n" + result.stdout[-2000:] + result.stderr[-2000:]
    return keys


def test_cases_match_tests(all_test_keys):
    """Each pattern matches at least one test of the suite."""
    for entry in ENTRIES:
        for pattern in entry["cases"]:
            assert any(case_pattern_matches(k, pattern) for k in all_test_keys), (
                f"{entry['id']}: pattern {pattern!r} matches no test"
            )


def test_entries_sharing_a_test_agree_on_its_expected_dump(all_test_keys):
    """A test can show several legacy bugs, so several entries may cover it, but they must not name different expected
    dumps for it: one dump has to reflect all of the fixes."""
    for key in all_test_keys:
        entries = [e for e in ENTRIES if any(case_pattern_matches(key, p) for p in e["cases"])]
        files = {(e.get("expected_dumps") or {}).get(key) for e in entries} - {None}
        assert len(files) <= 1, f"{key}: {', '.join(e['id'] for e in entries)} name different expected dumps"


def test_expected_dumps_exist_and_belong_to_the_entry():
    for entry in ENTRIES:
        for key, path in (entry.get("expected_dumps") or {}).items():
            assert any(case_pattern_matches(key, p) for p in entry["cases"]), f"{entry['id']}: {key} isn't in its cases"
            assert (DIVERGENCES_DIR / path).is_file(), f"{entry['id']}: {path} doesn't exist"


def test_lookup_finds_the_entry_for_a_test():
    """What a non-legacy backend's comparison uses to pick the expected dump instead of the golden."""
    from conftest import divergence_for

    assert divergence_for("test_read.py::test_read[generated/sections/two.pcapng/default]")["id"] == (
        "sections-do-not-reset-interfaces"
    )
    assert divergence_for(
        "test_read.py::test_read[real_world/pcapplusplus/Tests/Pcap++Test/PcapExamples/file_heuristics/"
        "pcapng-example.pcapng.zst/all_interfaces]"
    )["id"] == "zstd-read-all-interfaces-rewind"
    assert divergence_for("test_read.py::test_read[generated/sections/two.pcapng/default]x") is None
    assert divergence_for("test_read.py::test_read[generated/epb/jumbo.pcapng/default]") is None
