# PcapNgPlusPlus: Conformance Test Plan

This is the working plan for replacing LightPcapNg with a C++14 implementation. Update it in the same PR as the work it describes: tick milestone items, add decisions to the log, and move resolved questions out of the open list.

## Goal and scope

Build a conformance suite, before writing any new code, that proves a C++14 rewrite of LightPcapNg behaves like the current C code: no new bugs, no leaks, no extra memory, no slowdown.

**The contract.** PcapPlusPlus uses 11 functions from `light_pcapng_ext.h`: `light_pcapng_open_read`, `light_pcapng_open_write`, `light_pcapng_open_append`, `light_create_default_file_info`, `light_create_file_info`, `light_free_file_info`, `light_pcang_get_file_info`, `light_get_next_packet`, `light_write_packet`, `light_pcapng_flush`, `light_pcapng_close`. Everything is tested through this boundary.

**The new code.** A modern C++14 API in the `pcpp::pcapng` namespace, with no C interface: PcapPlusPlus moves to the C++ API. It's held to the behavior of the 11 functions above, as the conformance suite records it. The suite drives it through the tool's `Backend` interface, as it drives legacy, so the tests don't change.

**Two phases.** Phase 1 (M4 and M5) is feature parity with LightPcapNg: the same behavior, except the deliberate fixes in `divergences.yaml`, and byte-identical written files where possible, with any necessary difference recorded as a divergence. Phase 2 (M6) goes beyond LightPcapNg, for example interpreting more options.

**The input space is the whole pcapng format.** Reading or appending a file runs the generic block and option parser in `light_pcapng.c` on whatever the file contains. Coverage is therefore defined by pcapng content, not by the API.

**Out of scope.** Code that the 11 functions can't reach is neither tested nor ported. A static call-graph check found 38 such functions, about a third of the lines:

- LightPcapNg's other API, which loads a whole file into memory: `light_io.c`, `light_pcapng_cont.c`, and `light_read_from_memory`, `light_pcapng_to_memory`, `light_iterate`, `light_get_block`, `light_get_size` and `light_size`, plus their helpers in `light_internal.c`;
- analysis tools: flow (`light_ip_flow`), subcapture, histogram, `light_pcapng_validate`, `light_pcapng_to_string`, and `light_advanced.c`;
- editing helpers nobody calls: `light_update_option`, `light_alloc_option`, `light_free_option`, `light_free_block`, `light_get_option_code`, `light_get_next_option`.

LightPcapNg's own `src/tests/` is out of scope too. `light_manipulate.c` is only partly out of scope: the writer calls `light_create_option`, `light_add_option` and `light_add_block`.

**Success criteria**

- Every case matches the golden output, except cases listed in `divergences.yaml`.
- Every line and branch of the legacy code reachable from the 11 functions is covered, or listed with the reason no input reaches it, such as null-argument checks the ext functions never trigger, allocation failures, or `sizeof` comparisons that are constant on a platform. About 83% of reachable branches can be covered at most, so a percentage target would be unreachable. Coverage, in CI and on Codecov, counts only the reachable code (`conformance/coverage/gcovr.cfg`).
- Zero ASan, LSan and UBSan reports on the full corpus for the new implementation. Legacy's own memory bugs are triaged into `divergences.yaml` instead, and any of them that a sanitizer build reports is listed in `conformance/sanitizer_known_issues.json`.
- On each of the 9 benchmark platforms, the new code's peak memory is at most legacy's × 1.10 + 1 MB on every benchmark, and grows with input size by no more than legacy's does, with the same margin.
- On each of the 9 benchmark platforms, the new code's throughput is at least 95% of legacy's on every benchmark.
- These tolerances are starting values, to be revisited per platform once legacy-against-legacy runs show each runner's noise.
- Differential fuzzing runs 24 hours with no unexplained mismatch.

## Coverage strategy

Inputs are designed from two angles: the pcapng spec (everything a file can contain) and the legacy code (every branch it takes). Real-world files catch what neither angle predicts.

### Axis 1: the spec

A table-driven Python generator, built from draft-ietf-opsawg-pcapng, emits block types and option codes defined for each block. M1 covers SHB, IDB, EPB and SPB; M2 adds the variants below where they reach new legacy code or behavior (see M2). That means generic options, SHB, IDB, EPB, ISB and NRB options, and custom options 2988, 2989, 19372 and 19373. Each combination is generated in these variants:

- **Option length:** 0, 1, 2, 3, 4 (to test padding), exactly the space remaining, and the space remaining + 1.
- **Option structure:** `opt_endofopt` missing, `opt_endofopt` followed by trailing junk, option code 0 in the middle, duplicate options.
- **Byte order:** little-endian and big-endian section header.
- **Placement:** an option on a block that shouldn't carry it, such as an SPB.

The legacy parser treats options as generic type-length-value records and interprets only six: SHB comment, hardware, OS and user app; IDB `if_tsresol`; EPB comment. For every other option, a **metamorphic check** applies: inject the option into a valid base file, and the output must equal the base file's output. This needs no golden file.

### Axis 2: the code

Blocks are dispatched in `parse_by_block_type()` (`light_pcapng.c:116`). It has explicit cases for SHB, IDB, EPB, SPB and the LightPcapNg-specific custom block `0xB16B00B5`. Every other block type falls to `default`, which allocates memory and copies the body as raw bytes. Each behavior below needs targeted inputs, and each will be either kept on purpose or listed as a known divergence.

| Behavior | Where | Inputs | Status |
| --- | --- | --- | --- |
| SHB byte-order magic never checked (TODO in source) | `light_pcapng.c:129` | Big-endian files | Covered: `sections/big_endian`, `sections/little_then_big_endian` ([#18](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/18)) |
| Options parsed recursively, one stack frame each | `__parse_options` | 10k–100k tiny options; reduced `ulimit -s` | Covered: `options/many` (2000 options); a reduced `ulimit -s` is left for the sanitizer job |
| `if_tsresol`: below 128 is 10^n, 128 and above is 2^(n−128), in a `uint32_t` | `light_pcapng_ext.c:158` | 0, 6, 9, 10, 19, 20, 127, 128, 159, 160, 255, zero-length option | Covered: `idb/tsresol_*` and `timestamps/tsresol_*` (0 to 255), zero-length and 2-byte options ([#20](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/20)) |
| Timestamp seconds of 0 or above `MAXIMUM_PACKET_SECONDS_VALUE` zeroed | `light_get_next_packet` | Each boundary, at each resolution | Covered: `timestamps/boundaries_*` at five resolutions, `write/timestamps/` |
| `interface_id` ≥ interface count gives link type `0xFFFF` and timestamp 0 | `light_get_next_packet` | ID = count, `UINT32_MAX` | Covered: `interfaces/id_equals_count`, `id_max`, `epb_without_idb`, `spb_without_idb` |
| IDBs beyond `MAX_SUPPORTED_INTERFACE_BLOCKS` dropped | `__append_interface_block_to_file_info` | Max, max+1, packets referencing dropped interfaces | Covered: `interfaces/exactly_max`, `max_plus_one`, `forty`, `too_many_interfaces.pcapng` |
| IDBs after packets picked up by the read loop | `light_get_next_packet` | IDB between packets, IDB after last packet | Covered: `interfaces/idb_between_packets`, `idb_after_last_packet`, `packet_before_its_idb` |
| Second SHB does not reset the interface list (verified: a later section's packets on its interface 0 get the first section's interface 0, so the wrong link type) | `light_get_next_packet` | Two- and three-section files | Covered: `sections/two`, `three`, `second_without_idb` ([#17](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/17)) |
| EPB and SPB captured length clamped (PcapPlusPlus patches #2180, #2320) | Parse and read paths | Captured length = original length, captured length larger than the block | Covered: `blocks/epb_captured_beyond_block*`, `blocks/spb_original_beyond_block`, `SpbOverlongOriginalLength.pcapng` |
| Option length validated against remaining space | `__parse_options` | Off by one in each direction, `max_len` ≤ 0 | Covered: `options/*_length_too_long`, `*_length_0xffff`, `*_unpadded`, bit flips in option lengths |
| Raw copy of unknown blocks | `default` case | Block length 12, 13–15, not a multiple of 4, huge | Covered: `blocks/*` (lengths 0 to 15 and 64 KB); lengths far beyond the file are left out (not deterministic). Lengths that aren't a multiple of 4 are accepted ([#37](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/37)) |
| After a damaged block, reading reports the end, but the next call carries on after the block and can return more packets | `light_read_record`, `light_get_next_packet` | More reads after the end, on complete, truncated and damaged files | Covered: `test_read_after_end`; recorded in the goldens ([#36](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/36)) |
| A block too short for its type's fixed fields, or for the framing, ends reading (PcapPlusPlus patch #2414) | `__min_block_length`, `light_read_record` | Each block type 4 bytes short of its minimum; unknown blocks of length 0, 8 and 11; bit flips that shrink a length | Covered: `blocks/*_too_short`, `blocks/unknown_total_length_*`, `bitflips/*_length_*`, PcapPlusPlus's `PcapNgShort*.pcapng` |
| zstd I/O layer | `light_io.c`, zstd | Every block type compressed; frame boundary falling mid-block | Covered: `zstd/*` (raw frames, boundaries mid-record, larger than the decompression buffer, truncated) |
| `read_all_interfaces` rewinds with `fseek()` on the raw file, which doesn't reset the zstd stream, so a compressed file yields no packets (found by the tool) | `light_pcapng_open_read`, `light_set_pos` | Every `.zst` case with `--all-interfaces` | Covered; recorded in the goldens ([#12](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/12)) |
| `assert()` aborts on malformed input in Debug builds only; Release reads through | `light_read_record` | Goldens from Release; non-pcapng and truncated inputs | Covered: goldens come from Release; truncation and bit flips give the malformed inputs |
| Timestamps after January 2038 wrap negative where `timespec::tv_sec` is 32-bit, such as 32-bit MinGW (found by CI) | `light_get_next_packet` | `pcapng-example.pcapng` (year 2061); expected failures on those platforms until the new code fixes it | Covered; recorded in the goldens ([#22](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/22)) |
| Where `tv_sec` is 32-bit, the writer masks it to 32 unsigned bits, so a negative timestamp is written as a date in 2106 instead of being rejected (found by CI) | `light_write_packet` | `write/timestamps/negative`, `write/timestamps/beyond_max_writable`; expected failures on those platforms | Covered; recorded in the goldens ([#22](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/22)) |
| A timestamp under one second is read as 0: legacy treats 0 seconds as invalid, although the spec counts from 1970-01-01 (found by comparing with the spec) | `light_get_next_packet` | `timestamps/boundaries_*` and some `tsresol_*` cases | Covered; recorded in the goldens ([#28](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/28)) |
| Reading zeroes every timestamp past 2554 (`UINT64_MAX / 10^9` seconds), the range of nanoseconds, at every resolution (found by comparing with the spec) | `light_get_next_packet` | `timestamps/boundaries_seconds`, `_micros`, `_binary_2_10`, `tsresol_128` | Covered; recorded in the goldens ([#29](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/29)) |
| `if_tsoffset` is ignored, so timestamps are off by the offset (found by comparing with the spec) | `light_get_next_packet` | `timestamps/tsoffset_*`, `idb/ignored_options` | Covered; recorded in the goldens ([#30](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/30)) |
| A 65535-byte option (packet or file comment) overflows the heap: the length is padded to a multiple of 4 in a `uint16_t`, which wraps to 0, then 65535 bytes are copied into a 0-byte allocation (found by write cases) | `light_create_option` | `write/comments/length_65535`, `write/fileinfo/comment_length_65535` (recorded as crashes) | Covered; recorded in the goldens ([#13](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/13)) |
| An uncompressed file whose name contains `.zst` hangs the reader: the zstd stream never ends (found by write cases) | `read_zstd_compressed` | `write/compression/level_0_zst_name`, `write/compression/level_negative` (recorded as hangs) | Covered; recorded in the goldens ([#14](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/14)) |
| Appending to a `.zst` file writes uncompressed blocks after the zstd stream, so the file can no longer be read; the reader hangs (found by append cases) | `light_pcapng_open_append`, `light_open` | `append/.../pcapng-example.pcapng.zst/packets` and `/new_link_type` (recorded as hangs) | Covered; recorded in the goldens ([#15](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/15)) |
| Appending always writes nanosecond timestamps, even to an existing interface with another resolution, so they're read back wrong (found by reviewing the design) | `light_write_packet` | `append/*/packets` on the 17 corpus files whose first Ethernet interface uses microseconds | Covered; recorded in the goldens ([#40](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/40)) |
| With `read_all_interfaces`, every interface is listed twice after reading: once from the scan and once from the reads (found by reviewing the design) | `light_pcapng_open_read`, `light_get_next_packet` | `all_interfaces` mode: 348 of 528 goldens | Covered; recorded in the goldens ([#41](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/41)) |
| Flushing a compressed file doesn't write out the packets zstd holds, so they aren't in the file yet (found by reviewing the design) | `light_pcapng_flush`, `light_flush` | None: compressed sizes depend on the zstd version, so the tool doesn't record them | To be tested on the new code in M4 ([#42](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/42)) |
| Opening a directory succeeds on Linux, macOS and similar systems, and reads as an empty file; if its name contains `.zst`, the reader hangs (found while writing `FileSource`) | `light_pcapng_open_read`, `read_zstd_compressed` | `read/directory` | Covered; recorded in the goldens ([#45](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/45)) |
| The writer calls `memcpy(dst, NULL, 0)` for a block or option list with nothing to copy: undefined behavior, harmless in practice since nothing is copied. GCC's UBSan reports it through glibc's `__nonnull` declarations (found by the sanitizer job) | `__get_option_size`, `light_pcapng_to_file_stream` | Every write and append case; the legacy sanitizer job turns off the `nonnull-attribute` check for it | Triaged |
| Legacy doesn't check `calloc()` for a block body. A garbage length (for example after a damaged block) asks for nearly 4 GB, and on 32-bit MSVC the failed allocation's null pointer goes to `fread()`, which aborts the process; elsewhere the read fails cleanly (found by CI) | `light_read_record` | Lengths far larger than the file; left out of the corpus because the result differs between platforms (see `generator/legacy_model.py`), for the sanitizer job. Lengths too short for the block type no longer reach it | Excluded ([#16](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/16)) |
| With `read_all_interfaces`, a `.zst` file larger than the decompression buffer hangs instead of returning no packets: the same rewind bug (found by the generator) | `light_pcapng_open_read`, `read_zstd_compressed` | `generated/zstd/large.pcapng.zst` in `all_interfaces` mode (recorded as a hang) | Covered; recorded in the goldens ([#12](https://github.com/PcapPlusPlus/PcapNgPlusPlus/issues/12)) |

Measure branch coverage on both implementations. On legacy, it shows the corpus is complete. On the new code, it flags branches the rewrite added that the spec-driven cases don't reach yet.

Coverage of the reachable legacy functions, from the CI coverage job (GCC, zstd on) with legacy at PcapPlusPlus `a0b65578`: 94.4% of lines (623 of 660) and 76.7% of branches (283 of 369). Without zstd it's 88.0% of lines (507 of 576) and 72.4% of branches (234 of 323), and that build covers no line the zstd build misses. The 37 lines left:

- **5 lines** in `light_pcapng_open_write()`'s loop over interfaces already in the file info, which PcapPlusPlus never fills (see the decision log);
- **23 lines that no input reaches:**
  - 8 for failed allocations and missing block bodies in `light_pcapng_to_file_stream()`, 7 of them added upstream since the first sync;
  - 8 in `light_get_block_info()`, for arguments no caller passes;
  - 3 in `light_add_option()`: copying the option, a block that isn't a section header, and a known section length, which the writer never sets;
  - 3 for `light_open()`'s `"wb"` mode, and 1 for writing to a handle with no open file;
- **9 lines the optimized build misreports:** 6 belong to unreachable functions that `gcovr.cfg` excludes, and 3 do run.

The branches left are mostly null-argument and failed-allocation checks, null checks in context cleanup, function pointers that are always set in a zstd build, and `switch` cases no caller uses.

### Axis 3: real-world corpus

PcapPlusPlus's 26 `.pcapng`/`.zst` test files are in `corpus/real_world/pcapplusplus/` (Unlicense). Still to import, checking each license before committing:

- Wireshark's test captures
- libpcap's pcapng test files
- hadrielk's pcapng-test-generator output (believed to ship expected decodes; to confirm)

These files are also seeds for the fuzzer.

### Write and append

Write and append cases are JSON scripts; the format is in `conformance/README.md`.

- **Write (58 cases in `cases/write/`):**
  - every `light_create_file_info` field: null, empty, long, non-ASCII, an embedded NUL, and lengths up to 70000;
  - packet data lengths, packet comments, link types (including more than 32), timestamps (including beyond year 2554, and negative), flushes and each compression level;
  - an open failure.
- **Flush:** the file's size on disk is recorded right after a flush, before closing, for write and append.
- **Compression level:** a test that higher levels write smaller files, since the dump leaves out compressed sizes.
- **Append (94 cases):** 3 scripts in `cases/append/` run against a copy of every corpus file and against 5 files the backend has just written, plus a missing file. Opening a file for append parses it first, so this also runs the parser over the whole read corpus.

Each case's dump covers whether the open succeeded, the output's size and sha256 (uncompressed files only), and a read of the result.

## Test infrastructure

A small C++ tool reduces any backend's behavior on a file to canonical JSON. pytest drives the tool over the corpus and compares the output with committed golden files, which are produced from the legacy backend.

```mermaid
flowchart TB
    gen["Spec generator<br/><small>spec tables, deterministic</small>"] --> corpus
    real["Real-world files<br/><small>Wireshark and libpcap captures</small>"] --> corpus
    fuzz["Fuzzer findings<br/><small>minimized and committed</small>"] --> corpus
    corpus["Corpus: .pcapng and .zst files, one case ID each"] --> tool
    scripts["Write and append scripts<br/><small>JSON, committed</small>"] --> tool
    subgraph tool["pcapng-conformance-tool: read, write, append, one subprocess per case"]
        new["NewBackend<br/><small>wraps the pcpp::pcapng C++ rewrite</small>"]
        legacy["LegacyBackend<br/><small>wraps the light_* C API</small>"]
    end
    tool --> dump["Canonical JSON dump<br/><small>per case and backend</small>"]
    legacy -. "--regen-golden" .-> golden["Goldens and divergences.yaml<br/><small>legacy output, committed; fixes overridden</small>"]
    dump --> pytest["pytest compares each case<br/><small>pass, fail, crash or hang per case</small>"]
    golden --> pytest
```

Legacy runs only to record goldens; every normal run checks the new backend against them.

### Repository layout

```
legacy/                     # read-only copy of PcapPlusPlus's 3rdParty/LightPcapNg
│   └── UPSTREAM_COMMIT     # PcapPlusPlus commit it was synced from
src/, include/              # the new implementation (M4)
conformance/
├── README.md               # running the suite, tool usage, dump and script formats
├── requirements.txt        # pytest
├── pytest.ini
├── generator/              # Python: spec tables -> deterministic corpus + manifest
│   ├── pcapng_spec.py      # block types and option codes
│   ├── builder.py          # block/option writer: byte order, padding, length overrides
│   ├── cases/              # case families: shb, idb, epb, spb, interfaces, sections, timestamps, options,
│   │                       #   blocks, zstd, truncation, bitflips
│   └── metamorphic.py      # base and variant files for test_metamorphic
├── corpus/
│   ├── real_world/
│   │   └── pcapplusplus/   # PcapPlusPlus's 26 test files, at their PcapPlusPlus paths
│   └── regressions/        # (planned) from fuzzing and GitHub issues, committed
├── cases/
│   ├── write/              # 58 write scripts
│   └── append/             # 3 append scripts, each run on every corpus file
├── golden/                 # legacy dumps, committed, regenerated with --regen-golden
│   ├── read/               # <case ID>/<mode>.json
│   ├── write/              # <case ID>.json
│   └── append/             # <corpus case ID>/<script>.json
├── divergences.yaml        # intentional old != new, each with an issue link
├── divergences/            # (M4) expected dumps of the new code, for the cases divergences.yaml covers
├── sanitizer_known_issues.json  # legacy bugs a sanitizer build reports, expected to fail with --sanitizer-mode
├── tool/                   # pcapng-conformance-tool (C++14)
│   ├── Backend.h/.cpp      # result and script types, the Backend interface
│   ├── LegacyBackend.cpp   # the 11 ext functions, called the way PcapPlusPlus calls them
│   ├── NewBackend.cpp      # (M4)
│   ├── Dump.cpp            # canonical JSON
│   ├── Script.cpp          # write and append script parser
│   ├── Sha256.cpp
│   └── main.cpp            # read, write, append, info
├── third_party/nlohmann/   # json.hpp 3.11.3, vendored
├── coverage/               # reachability.py (static analysis) -> gcovr.cfg exclusions; check_report.py
└── tests/                  # pytest: test_read, test_write, test_append, test_metamorphic, test_generator
bench/                      # pcapng-bench (Google Benchmark) and run_benchmarks.py: speed and peak memory, 9 platforms
fuzz/                       # (planned) FuzzPcapNgDiff.cpp
scripts/sync-legacy.sh      # copy legacy from a PcapPlusPlus commit, then regen goldens
codecov.yml                 # coverage must not drop
.gitattributes              # keeps goldens and corpus files byte-exact
```

If the new code moves into PcapPlusPlus, `src/` and `include/` go there, `conformance/` becomes `Tests/PcapNgConformance`, `fuzz/` merges into `Tests/Fuzzers`, and `legacy/` is deleted.

### Backend interface

```cpp
class Backend {
public:
    virtual ReadResult   read(const std::string& path, bool readAllInterfaces) = 0;
    virtual WriteResult  write(const std::string& path, const WriteScript& script) = 0;
    virtual AppendResult append(const std::string& path, const AppendScript& script) = 0;
};
```

The types are in `conformance/tool/Backend.h`.

- **`ReadResult`:** whether the open succeeded, the file info after open, every packet (interface ID, lengths, link type, timestamp, comment, data), and the interface table after the last packet.
- **`WriteScript` and `AppendScript`:** parsed from JSON files, so write and append cases are data, not code.
- **`WriteResult` and `AppendResult`:** whether the open succeeded; append also returns the file info it found.

The tool, not the backend, examines the written file and reads it back with the same backend.

### Canonical dump

The format is specified in `conformance/README.md`. Its main properties:

- **Byte-stable on every platform:** stable field order, one compact line per packet and interface, `\n` line endings.
- **Packet bytes** appear as hex up to 256 bytes and as sha256 above that.
- **Raw-byte strings** (comments, SHB strings) are written one code point per byte, U+0000 to U+00FF, so the exact bytes survive.
- **Unwritten header fields are visible:** before each read, the packet header is filled with `0xA5`, so a field a backend doesn't write shows up as that pattern instead of as stack garbage.
- **Write and append** report the output's size and sha256, uncompressed files only, and a re-read dump of the file.
- Legacy and new code never share a symbol: legacy keeps its `light_*` C names, new code lives in `pcpp::pcapng`.

### Goldens and divergences

- Goldens are generated once from the legacy backend with `--regen-golden` and committed. Regenerating needs a Release build with zstd and a 64-bit `timespec::tv_sec`; `scripts/sync-legacy.sh` does it after each sync.
- A case where legacy crashed is recorded as `{"crash": true}`, and one where it hung as `{"hang": true}`. For those cases, the new backend must return a clean error.
- `divergences.yaml` overrides the golden for intentional bug fixes. Each entry has an ID, an issue, a decision (`fix` or `keep`), the legacy and expected behavior, and the tests it covers, as patterns. For a backend other than legacy, a covered test is compared with the entry's expected dump under `divergences/` instead of the golden; until that dump is recorded in M4, the test fails with the expected behavior. `test_divergences.py` checks the file. It also serves as the migration changelog.
- After legacy is deleted, the goldens become the spec and the rest of the suite runs unchanged.

### pytest layer

- At startup, pytest runs the generator into a temporary directory (or `--generated-dir`), and `test_read` reads its files with the committed corpus. Generated `.pcapng` files are not committed; their goldens are.
- One subprocess per case and operation, so crashes and hangs are reported per case.
- Test IDs look like `test_read[real_world/pcapplusplus/.../igmp.pcapng/default]`, `test_write[comments/length_255]` and `test_append[real_world/.../igmp.pcapng/packets]`.
- Modules:
  - existing: `test_read`, `test_write`, `test_append`, each with a stale-golden check; `test_metamorphic`; `test_generator` (determinism, python-pcapng cross-check, exact bytes); `test_divergences`; and `test_coverage_config`;
  - planned: `test_differential` (skipped when legacy isn't built).
- Options:
  - `--tool-path`, `--backend`, `--regen-golden`, `--case-timeout` (default 10 seconds, 3 when the golden is a hang), `--generated-dir`, `--sanitizer-mode`.
- Platform rules:
  - cases that need zstd are skipped on builds without it;
  - where `tv_sec` is 32-bit, cases whose timestamps can't be represented are strict expected failures.

## Memory and performance

Memory and speed are compared with legacy in the same run, on the same machine, per platform. Leaks are a hard zero; peak memory and speed have tolerances.

### Memory

- **Corpus hygiene (legacy, ASan and UBSan):** a golden is only valid if legacy's result doesn't depend on undefined behavior. A sanitizer build of the tool runs the full suite with `--sanitizer-mode`, and a report aborts the tool, so the case no longer matches its golden. The exceptions are known legacy bugs, listed in `sanitizer_known_issues.json` as strict expected failures. Leak detection is off for legacy: leaks don't change a dump, and legacy's are triaged once into `divergences.yaml`.
- **Leaks and memory errors (new backend, ASan, LSan and UBSan):** full corpus; any sanitizer report fails the run.
- **Peak memory (the 9 benchmark platforms):** each benchmark runs in its own process, which reports the OS's peak resident memory at exit: `getrusage()`'s `ru_maxrss` on Linux, macOS and FreeBSD (KB on Linux and FreeBSD, bytes on macOS), and `GetProcessMemoryInfo()`'s `PeakWorkingSetSize` on Windows. It's measured in a separate run from timing. There's no allocation counting: a peak catches the regressions that matter (memory that grows with the file, buffering a whole file), works on every platform, and includes zstd's own buffers.
- **Gates, per platform and benchmark:**
  - the new code's peak ≤ legacy's peak × 1.10 + 1 MB. Both backends run from the same binary, so the fixed process overhead is the same; the 1 MB absorbs page rounding and allocator chunking;
  - growth with input size no larger than legacy's: the new code's peak rises from the small to the large input by at most legacy's rise × 1.10 + 1 MB. It's relative to legacy because an allocator can raise the peak with the number of allocations even without a leak: on FreeBSD, legacy's own peak rises by up to 4.75 MB.
- **Stack:** the many-options cases run under a reduced `ulimit -s`, because the legacy option parser recurses once per option.

### Performance

The benchmarks in `bench/` use Google Benchmark (pulled in with `FetchContent` only when the option is on). Each backend gets a thin benchmark path: open, iterate the packets touching only their lengths and data, close; and the same for write and append. The conformance dump isn't used, since building it would dominate the timing.

| Benchmark | Input |
| --- | --- |
| Read, small packets | 100–200 MB, 64-byte packets |
| Read, jumbo packets | 100–200 MB, 9000-byte packets |
| Write, small and jumbo | Same as above |
| zstd read and write | Same as above, compression levels 1, 5, 10 |
| Append | Onto the read input |
| Open, many interfaces | Interface count at `MAX_SUPPORTED_INTERFACE_BLOCKS` |
| Option-dense read | 20 options per EPB |

Each read benchmark also runs on a small input, for the memory growth check. Inputs are generated at run time, never committed; they're smaller than a full capture so 9 platforms can run them in a reasonable time.

**Platforms (9):** Linux x64 and arm64, macOS arm64 and x64, Visual Studio x64, Win32 and ARM64, MinGW64, and FreeBSD. One job per OS and architecture covers the platform differences that matter; Android is cross-compiled only.

**Gate:** the new/legacy time ratio measured in the same run, per platform, as the median of several repetitions: new throughput ≥ 95% of legacy's. Absolute times aren't committed: GitHub's shared runners vary too much between runs for them to mean anything.

**Noise calibration:** before the gates matter, legacy runs against legacy (two identical backends) on each platform, on several days. The spread of that ratio is pure runner noise, so it shows whether 95% and 1 MB are reasonable for each platform, and the tolerances are adjusted per platform from it.

**First noise run** ([run 46206269199](https://github.com/PcapPlusPlus/PcapNgPlusPlus/actions/runs/46206269199), 2026-11-28, `legacy-b` against `legacy`, 64 MB inputs, 5 repetitions):

| Platform | Throughput, worst / best | Benchmarks below 95% | Largest peak difference | Legacy's largest growth, small to large input |
| --- | --- | --- | --- | --- |
| Linux x64 | 97.9% / 102.4% | 0 of 11 | 0.08 MB | 0 MB |
| Linux arm64 | 98.7% / 101.5% | 0 of 11 | 0.12 MB | 0 MB |
| macOS arm64 | 84.9% / 158.9% | 4 of 11 | 0.06 MB | 0.03 MB |
| macOS x64 | 95.3% / 113.4% | 0 of 11 | 0.02 MB | 0.05 MB |
| Visual Studio x64 | 97.8% / 102.7% | 0 of 11 | 0.03 MB | 0.07 MB |
| Visual Studio Win32 | 84.8% / 107.2% | 2 of 7 | 0.02 MB | 0.07 MB |
| Visual Studio ARM64 | 80.9% / 102.8% | 1 of 7 | 0.01 MB | 0.38 MB |
| MinGW64 | 99.2% / 101.3% | 0 of 11 | 0.05 MB | 0.08 MB |
| FreeBSD | 98.4% / 101.3% | 0 of 11 | 0.01 MB | 4.75 MB |

**Second noise run** ([run 46207384337](https://github.com/PcapPlusPlus/PcapNgPlusPlus/actions/runs/46207384337), same settings), throughput worst / best and benchmarks below 95%:

| Platform | Run 2 throughput | Below 95% |
| --- | --- | --- |
| Linux x64 | 99.2% / 102.1% | 0 of 11 |
| Linux arm64 | 96.6% / 101.2% | 0 of 11 |
| macOS arm64 | 88.4% / 111.7% | 2 of 11 |
| macOS x64 | 81.3% / 106.2% | 2 of 11 |
| Visual Studio x64 | 96.9% / 100.4% | 0 of 11 |
| Visual Studio Win32 | 92.7% / 141.3% | 1 of 7 |
| Visual Studio ARM64 | 98.7% / 100.8% | 0 of 7 |
| MinGW64 | 98.1% / 121.6% | 0 of 11 |
| FreeBSD | 94.4% / 102.2% | 1 of 11 |

Memory differences stayed within the slack everywhere, except FreeBSD's `read_zstd`, whose growth varied by more than 1 MB between the two identical backends. So FreeBSD's allocator is noisy between runs too, and its memory slack may need loosening.

From the first run:

- **Speed:** 95% fits Linux, MinGW, FreeBSD and Visual Studio x64, which stay within about ±3%. macOS arm64 and Visual Studio Win32 and ARM64 vary by 15–20% or more, so they'll need looser limits. More runs on other days will tell how much.
- **Memory:** identical backends differ by at most 0.12 MB, well within the 1 MB slack.
- **Growth:** FreeBSD shows why the check is relative to legacy.
- Visual Studio Win32 and ARM64 run 7 benchmarks, since they're built without zstd.

**When:** the harness and the noise runs come first (M3), but the benchmarks don't run on every PR. They run on demand, and nightly once the new implementation is nearing completion (M4), when the gates start to matter.

## Fuzzing

A differential libFuzzer target finds the inputs nobody thought to generate, and each finding becomes a permanent regression case.

- `fuzz/FuzzPcapNgDiff.cpp` reads each input with both backends and calls `abort()` when the canonical dumps differ. It applies the same divergence rules as `divergences.yaml`.
- Seeds: the generated corpus, the real-world files, and PcapPlusPlus's existing OSS-Fuzz pcapng corpus (used by `Tests/Fuzzers/FuzzTarget.cpp`).
- Each crash or mismatch is minimized and added to `conformance/corpus/regressions/` with a golden dump.
- After legacy is deleted, a single-backend target replaces it in OSS-Fuzz.

## Build and CI

The suite builds behind its own CMake options and runs on every PR, with coverage. Fuzzing and benchmarks will run nightly.

- CMake options:
  - existing: `PCAPNGPP_BUILD_CONFORMANCE` (the tool, on by default), `PCAPNGPP_BUILD_COVERAGE`, `PCAPNGPP_BUILD_SANITIZERS`, and legacy's `LIGHT_PCAPNG_ZSTD`;
  - `PCAPNGPP_BUILD_BENCHMARKS` (off by default; downloads Google Benchmark);
  - planned: an option for the fuzz target.
- The default build type is Release, as in PcapPlusPlus.
- `legacy/` builds as its own target, `light_pcapng_legacy`, until it is deleted.

| When | Job | Platforms | Status |
| --- | --- | --- | --- |
| Every PR | Build, plus the pytest conformance suite | Linux (9 images, GCC and Intel icx), macOS, Visual Studio (Win32, x64, ARM64), MinGW, FreeBSD; Android and the macOS cross-compile build only | Running, legacy backend; the new backend in M4 |
| Every PR | gcovr line and branch coverage of the legacy code reachable from the 11 ext functions, with and without zstd, uploaded to Codecov (must not drop) and as an HTML artifact | Linux | Running |
| Every PR | `legacy/` matches PcapPlusPlus `master` (warns when a sync is needed) | Linux | Running |
| Every PR | ASan and UBSan over the full suite on legacy, as corpus hygiene | Linux | Running |
| Every PR | ASan, LSan and UBSan over the full corpus on the new backend, as a gate | Linux | Planned (M4) |
| Every PR, during migration | Differential tests, legacy vs new | Linux | Planned (M4) |
| Nightly | Differential fuzzing, 30 minutes | Linux | Planned (M4) |
| On demand, and on PRs that change `bench/`; nightly from late M4 | Benchmarks: speed ratio and peak memory against legacy (`.github/workflows/benchmarks.yml`) | The 9 benchmark platforms | Harness running; comparing `legacy-b` with `legacy` until the new backend exists |

## Milestones

The suite is built and green against legacy (M1–M3) before any new code is written (M4). The new implementation then has a fixed target to meet.

### M1: Skeleton, end to end

- [x] `legacy/` copied from PcapPlusPlus, `UPSTREAM_COMMIT` recorded, `scripts/sync-legacy.sh`
- [x] Generator: `builder.py` and spec tables for SHB, IDB, EPB, SPB, with generated files fed through `test_read` (54 valid cases; determinism, python-pcapng cross-check and exact-byte tests)
- [x] Tool with `LegacyBackend` and canonical JSON dump (read only)
- [x] pytest runner with per-case subprocess, golden compare, `--regen-golden`
- [x] PcapPlusPlus's existing 23 `.pcapng`/`.zst` fixtures pass through the loop, on every CI platform that can run the tool
- [x] Top-level CMake and a first CI workflow (build only; tests get added as they land)

### M2: Full corpus

- [x] Coverage upload from a build without zstd, for the `light_compression.c` fallbacks (+5 reachable lines)
- [x] One case family per row of the Axis 2 table, with variants for the six options legacy interprets and a metamorphic test for options it ignores
- [x] Truncation at every byte of a small base file, and bit flips in length fields (together with the families: +44 reachable lines)
- [x] Write operation with `WriteScript` cases (56 cases: file info, packets, comments, timestamps, flush, compression, open failure)
- [x] Append operation: 3 append scripts × every corpus file, plus a missing file (70 cases)

Moved out of M2: every spec block type and option code in every variant, and the real-world corpus. Legacy parses most blocks and options through the same generic code, so they add almost no coverage. The differential fuzzer (M4) covers their behavioral risk more cheaply, with Wireshark, libpcap and pcapng-test-generator files as its seeds.

### M3: Measure the baseline

- [x] Coverage job: gcovr over the reachable legacy code, uploaded to Codecov on every PR
- [x] Second coverage upload from a build without zstd, for the `light_compression.c` fallbacks
- [x] Every reachable line and branch covered or listed with a reason: 94.4% of lines and 76.7% of branches after the sync to `a0b65578`; the remaining gap, listed under Axis 2, is accepted
- [x] Inputs where legacy crashes or hangs are recorded as `crash` and `hang` goldens
- [x] ASan and UBSan job on legacy, as corpus hygiene (`PCAPNGPP_BUILD_SANITIZERS`, `--sanitizer-mode`)
- [x] One-time triage of legacy's sanitizer reports: ASan and UBSan report nothing beyond the triaged `memcpy(dst, NULL, 0)` pattern, which has no visible behavior. Leaks don't change a dump, so they aren't divergences; the M4 LSan gate covers them.
- [x] Benchmark harness (speed and peak memory) building and running on the 9 platforms (`bench/`, the `Benchmarks` workflow)
- [ ] Legacy-against-legacy noise runs on each platform, and per-platform tolerances set from them (continuing during M4; doesn't block it)
- [x] Known legacy bugs triaged into `divergences.yaml`: all 20 to fix, each with an issue (#12 to #22, #28 to #30, #36, #37, #40, #41, #42, #45). #22, the 32-bit `tv_sec` limit, was first a `keep`; it became a fix when the new code dropped the C API. #28 to #30 came from comparing legacy's timestamp handling with the spec.

### M4: New implementation (phase 1)

- [x] Architecture agreed in [`DESIGN.md`](DESIGN.md)
- [ ] The C++14 API in `include/` and `src/` (`pcpp::pcapng` namespace), covering what the 11 ext functions do: read, write, append, file info
- [ ] `NewBackend` wired into the tool
- [ ] ASan, LSan and UBSan as a hard gate on the new backend
- [ ] Differential fuzz target running nightly, seeded with the corpus plus Wireshark, libpcap and pcapng-test-generator files (licenses checked)
- [ ] All goldens and divergences pass, memory and performance gates pass
- [ ] Coverage of new code reviewed for untested branches

### M5: Switch over (phase 1)

- [ ] Decide: standalone library or merged into PcapPlusPlus
- [ ] PcapPlusPlus defaults to the new code; legacy still selectable for one release
- [ ] 24 hours of differential fuzzing with no unexplained mismatch
- [ ] Delete legacy; drop the differential jobs; move the single-backend fuzzer to OSS-Fuzz

### M6: Beyond LightPcapNg (phase 2)

- [ ] Interpret more options (for example `epb_flags`), each a divergence from legacy's behavior. `if_tsoffset` is already a phase-1 fix (#30).
- [ ] Other features PcapPlusPlus needs that LightPcapNg doesn't have

## Open questions

- [ ] Memory and performance tolerances: are legacy × 1.10 + 1 MB peak memory and 95% throughput right on every platform? Starting values; the noise runs will tell.
- [ ] Are the external corpora's licenses compatible with committing their files? (PcapPlusPlus's are: Unlicense.)
- [ ] Final home of the new implementation: its own library, or inside PcapPlusPlus?

## Decision log

| Date | Decision | Why |
| --- | --- | --- |
| 2026-11-27 | Separate repo holding the suite, a pinned copy of legacy, and the new code | The comparison needs both implementations side by side; neither needs PcapPlusPlus to build |
| 2026-11-27 | Test only through the 11 ext functions, with inputs covering the whole pcapng format | That is all PcapPlusPlus uses, but any file reaches the full parser |
| 2026-11-27 | Goldens are generated from legacy and committed | The suite must outlive the legacy code |
| 2026-11-27 | Per-case subprocess driven by pytest | Legacy crashes on some inputs; one crash mustn't kill the run |
| 2026-11-27 | Don't port code that PcapPlusPlus can't reach | It's out of scope and only adds risk |
| 2026-11-27 | `legacy/` is a verbatim copy of all of `3rdParty/LightPcapNg`, including out-of-scope files, built with its own upstream `CMakeLists.txt` | The sync check stays a plain directory diff, and legacy builds exactly as PcapPlusPlus builds it |
| 2026-11-27 | CI builds on PcapPlusPlus's platform matrix (Linux distros, macOS, Visual Studio, MinGW, FreeBSD, Android), with zstd on where available | The rewrite has to work everywhere PcapPlusPlus ships LightPcapNg today |
| 2026-11-28 | Default build type is Release, and goldens come from a Release build | That is what PcapPlusPlus ships; in Debug, legacy's `assert()` calls abort on inputs that Release reads through |
| 2026-11-28 | The read dump has no `end` (`Eof`/`Error`) field | `light_get_next_packet()` returns 0 in both cases, so the API can't tell them apart |
| 2026-11-28 | The tool fills the packet header with `0xA5` before each read | Fields a backend leaves unwritten become deterministic and visible instead of stack garbage |
| 2026-11-28 | The dump records the interface table both after open and after the last packet | Interface blocks between packets are picked up by the read loop, and only the second snapshot shows it |
| 2026-11-28 | The tool uses nlohmann/json 3.11.3, vendored as a single header in `conformance/third_party/` (the copy PcapPlusPlus bundles) | Write cases will be JSON files the tool must parse, and a library gets escaping right; vendoring needs no network at configure time |
| 2026-11-28 | Dumps put each packet and interface on one compact line | A golden diff points at the packet that changed |
| 2026-11-28 | The tool has its own small SHA-256 | PcapPlusPlus's bundled hash library has only MD5, and a crypto dependency for one hash isn't worth it |
| 2026-11-28 | All 23 PcapPlusPlus `.pcapng`/`.zst` files go in the corpus, at their PcapPlusPlus paths under `corpus/real_world/pcapplusplus/` | They are small (about 156 KB), Unlicense-licensed, and each can be traced to the PcapPlusPlus test that uses it |
| 2026-11-28 | A case ID is the file's path under `corpus/`, and its goldens are `golden/read/<case ID>/<mode>.json`, one per open mode | `pcapng-example.pcapng` and `pcapng-example.pcapng.zst` share a directory, so the extension has to be part of the ID |
| 2026-11-28 | A crash is recorded as `{"crash": true}`, without exit code or signal | Exit codes and signals differ between platforms; the failure message still shows them |
| 2026-11-28 | `pcapng-conformance-tool info` reports the backends and whether zstd is built in; pytest skips `.zst` cases without it, and `--regen-golden` refuses to run without it | Builds without zstd can't read `.zst` files, and goldens must never be recorded from one |
| 2026-11-28 | `.gitattributes` keeps goldens and corpus files byte-exact | A Windows checkout with `core.autocrlf` would otherwise turn goldens into CRLF |
| 2026-11-28 | Where `tv_sec` is 32-bit, a case is a strict expected failure only if its golden has a timestamp outside that range; goldens keep the correct 64-bit value and can't be regenerated on such a platform | Every other case still has to pass on 32-bit MinGW, the new code can fix the wraparound without a divergence entry, and a strict mark fails the run once a case starts passing |
| 2026-11-28 | Coverage is measured with GCC `--coverage` and gcovr, and uploaded to Codecov | The same tools as PcapPlusPlus; Codecov collects, summarizes and visualizes the data |
| 2026-11-28 | Coverage counts every compiled `legacy/LightPcapNg` file in full, with no exclusions (superseded below: unreachable code is now excluded) | The number shown is the real one; about a third of the lines (in functions the 11 ext functions never call) can't be covered, so the reachable maximum is about 66% of lines and 71% of branches |
| 2026-11-28 | One Linux coverage job (zstd on), not one per platform | Legacy has no platform-specific code paths, only min/max macro workarounds; platform differences in behavior are caught by the goldens on every platform |
| 2026-11-28 | Write cases are JSON scripts in `conformance/cases/write/`, run by a `write` tool operation that fills the packet header as PcapPlusPlus does | Write cases are data, not code; filling the header the same way reaches the same legacy paths PcapPlusPlus does |
| 2026-11-28 | A write dump records the written file's size and sha256 only when uncompressed, plus a read of the file back | Compressed bytes depend on the zstd version, which differs across platforms; the read checks the content either way. Recording the sha256 separately leaves the open byte-identical-writer question open |
| 2026-11-28 | A hang is recorded as `{"hang": true}`, like a crash, with a 10-second default timeout and 3 seconds when the golden is a hang | Legacy hangs on some inputs; recording it documents the bug and gives the new code a target, without slowing every run |
| 2026-11-28 | Append cases run every append script against a copy of every corpus file, and the tool reads the result back | `light_pcapng_open_append()` parses the whole file first, so this runs the parser over the whole read corpus, as the plan requires |
| 2026-11-28 | Plan updated after M1 and the write and append paths: status columns, the actual layout and interfaces, and the reachable-code list | Keep the plan describing what exists, and mark what is still planned |
| 2026-11-28 | The generator's builder is our own (`struct`-based), and python-pcapng is a test-only dependency that cross-checks valid generated files | No library writes the malformed files M2 needs; an independent parser catches builder bugs that would otherwise go into goldens unnoticed |
| 2026-11-28 | Append runs over the committed corpus only, not the generated cases | `test_read` already parses the generated files; appending to each would multiply goldens without reaching new code |
| 2026-11-28 | M2 trimmed to the Axis 2 families (with interpreted-option variants and a metamorphic test), truncation and bit flips, and a zstd-off coverage upload; full spec tables and the real-world corpus move to M4's fuzzing | They add almost no coverage; the differential fuzzer covers their behavioral risk more cheaply |
| 2026-11-28 | Success criterion: every reachable line and branch covered or explained, instead of "over 95% of reachable branches" | About 67 reachable branches can't be reached by any input, which caps branch coverage near 83% |
| 2026-11-28 | Generated zstd files use raw (stored) zstd blocks, framed by the generator | No compression library is needed, the bytes don't depend on a zstd version, and frame and block boundaries can be placed anywhere |
| 2026-11-28 | Malformed inputs whose legacy result isn't deterministic aren't generated: known block types too short for their fixed fields, and block lengths below 12 or far beyond the file | Legacy reads past its buffer, or makes a near-4 GB allocation whose success depends on the platform; a golden can't pin either down, so they're left for the sanitizer job |
| 2026-11-28 | The metamorphic test adds every uninterpreted option code, before and after the interpreted ones, and needs no goldens | It checks the one behavior that matters for ignored options, that they change nothing, without a golden per code and variant |
| 2026-11-28 | Cases that make legacy allocate a block body of 1 GB or more are excluded, using a model of legacy's record framing that a generator test applies to every case | Whether the allocation succeeds differs between platforms (32-bit MSVC aborts), so a golden can only hold on some of them; CI found two such bit flips |
| 2026-11-28 | Coverage excludes the legacy code the 11 ext functions can't reach: 3 whole files, and 28 functions in the others, with gcovr's `exclude` and `exclude-function`. This replaces the earlier decision to count all of LightPcapNg. | A third of LightPcapNg can't be reached through the API PcapPlusPlus uses, so the full total topped out near 60% and said little about the suite. The list comes from a static reachability analysis, and a test keeps it in sync with the sources, so reachable code is never excluded. |
| 2026-11-28 | Legacy runs under ASan and UBSan as corpus hygiene, failing only on reports outside `sanitizer_known_issues.json`; no LSan for legacy. Zero reports from all three sanitizers is a gate for the new backend only. | Legacy has known memory bugs and won't be fixed, so "zero reports" can't hold for it; what matters for legacy is that no golden depends on undefined behavior. Leaks don't change a dump. |
| 2026-11-28 | The legacy sanitizer job turns off UBSan's `nonnull-attribute` check | Legacy's writer calls `memcpy(dst, NULL, 0)` on every write; it copies nothing, so it can't change a dump. Listing the 99 affected cases as known failures instead would hide any other report in them. |
| 2026-11-28 | Big-endian sections are read correctly, a divergence from legacy's misparse (#18) | Decided in the divergence triage; see `conformance/divergences.yaml` |
| 2026-11-28 | Each SHB starts a new interface list, as the spec says, a divergence (#17) | Decided in the divergence triage; see `conformance/divergences.yaml` |
| 2026-11-28 | The new code fixes 10 of the 11 legacy bugs found so far; it keeps the 32-bit `tv_sec` limit, which the C API's `struct timespec` imposes (#12 to #22) | Decided in the divergence triage; see `conformance/divergences.yaml` |
| 2026-11-28 | Divergence entries list the tests they cover as patterns, and expected dumps are recorded in M4 | The expected behavior is decided now and tracked in an issue; its dump can only come from the new code |
| 2026-11-28 | Memory is measured as the OS's peak resident memory per benchmark process, not by counting allocations; no `LD_PRELOAD` shim and no average | A peak works on every platform without changing the build, includes zstd's buffers, and catches the regressions that matter; allocation counting and averages would add precision the gates don't need |
| 2026-11-28 | Benchmarks run on 9 platforms (Linux x64 and arm64, macOS arm64 and x64, Visual Studio x64, Win32 and ARM64, MinGW64, FreeBSD), each gated on its own new/legacy ratio | A slowdown or memory increase on one platform must not hide behind good numbers on the others |
| 2026-11-28 | Starting tolerances: peak memory ≤ legacy × 1.10 + 1 MB, throughput ≥ 95% of legacy, both per platform; revisited from legacy-against-legacy noise runs | Shared runners are noisy, by different amounts per platform; measured noise, not a guess, should set the final numbers |
| 2026-11-28 | Benchmarks run on demand, and nightly from late M4; not on every PR | They only gate the new implementation, so there's nothing to compare until it's nearly complete |
| 2026-11-28 | Noise is measured by benchmarking `legacy-b`, a second identical legacy backend, against `legacy` | Two identical backends make every difference runner noise; once the new backend exists, it takes `legacy-b`'s place |
| 2026-11-28 | Benchmark inputs default to 64 MB of packet data (4 MB for the small inputs); the option-dense input holds a quarter of that, and the level-10 zstd write a 32nd | Large enough for stable medians, small enough for 9 hosted runners; legacy maps level 10 to zstd's level 21, about 30 times slower |
| 2026-11-28 | The `Benchmarks` workflow runs on demand and on PRs that change `bench/` | GitHub only dispatches workflows on the default branch, and a harness change should be checked on every platform before merging |
| 2026-11-28 | The growth check compares the new code's growth with legacy's, instead of with an absolute limit | In the first noise run, legacy's own peak on FreeBSD rose 4.75 MB from the small to the large input (jemalloc holds freed memory), so an absolute check would fail legacy against itself |
| 2026-11-28 | The new code is a modern C++14 API in `pcpp::`, with no C interface; PcapPlusPlus moves to it | A compatibility shim isn't needed; the C API is what limits timestamps to `struct timespec` |
| 2026-11-28 | The new writer aims for byte-identical files; each necessary difference becomes a divergence entry | The write and append goldens already compare the output byte for byte, so differences show up case by case |
| 2026-11-28 | Two phases: feature parity with LightPcapNg first (M4, M5), extensions after (M6) | The suite can hold the rewrite to legacy's behavior only while that behavior is the target |
| 2026-11-28 | #22 (the 32-bit `tv_sec` limit) is a fix, not a keep, and the 32-bit expected-failure rule applies to legacy only | With no C API, the new code can use 64-bit seconds on every platform |
| 2026-11-28 | Write scripts don't put interfaces in the file info; the 8 lines of `light_pcapng_open_write()` that would cover are an accepted coverage gap | PcapPlusPlus never does it, and the new C++ API has no C `file_info` to fill |
| 2026-11-28 | The noise runs continue during M4 and don't block it | The tolerances only matter when the gates switch on, near the end of M4 |
| 2026-11-28 | Reading's sub-second zeroing (#28), its 2554 limit at every resolution (#29) and ignoring `if_tsoffset` (#30) are fixes in phase 1; `if_tsoffset` moves out of M6 | The pcapng spec counts unsigned units from 1970 at the interface's resolution, plus a signed `if_tsoffset`; legacy's handling isn't backed by it |
| 2026-11-28 | Several divergence entries may cover one test, sharing its expected dump | One case can show several legacy bugs, for example the timestamp boundary files |
| 2026-11-29 | The new code has no limit on interfaces per file; the divergence entry and issue come when it first runs the suite | Legacy's 32 comes from fixed C arrays; the spec allows 32-bit interface IDs |
| 2026-11-29 | The new API reports errors with codes (null or `false`, plus `Error`), not exceptions | Malformed input is expected for a file reader; it matches PcapPlusPlus's file devices and works without exceptions |
| 2026-11-29 | SHB strings are an `OptionalString` of our own, `std::optional` after a move past C++14 | Legacy and the dump distinguish a missing option from an empty one |
| 2026-11-29 | The public classes are `PcapNgReader` and `PcapNgWriter` | Close to PcapPlusPlus's device names, without device semantics |
| 2026-11-29 | Packet comments are a `StringView` of our own, `std::string_view` after a move past C++14 | No allocation per commented packet, without a dependency |
| 2026-11-29 | Unit tests use Catch2 v3, with its amalgamated files kept in `tests/third_party/catch2/` | Simpler than GoogleTest, and still C++14; vendored like nlohmann/json |
| 2026-11-29 | File paths are UTF-8 in phase 1, falling back to the ANSI code page on Windows when a path isn't valid UTF-8 | Small and local to the file I/O, and nothing that works with legacy breaks |
| 2026-12-31 | Blocks too short for their type's fixed fields, and lengths below 12, are now generated; only lengths far beyond the file are still left out | PcapPlusPlus patch #2414, synced from `a0b65578`, makes legacy reject them, so its result is the same on every platform |
| 2026-12-31 | In the new code a read error is final: reading doesn't resume after a damaged block (#36) | Legacy reports the end, then returns more packets if asked again, which a caller can't expect |
| 2026-12-31 | The new code rejects a block whose length isn't a multiple of 4 (#37) | The spec requires it, and accepting one makes legacy read past its buffer; open PcapPlusPlus PRs #2502 and #2415 do the same |
| 2026-12-31 | The block classes' `parse()` returns the block by value and can't fail: the reader checks the minimum body size first | A reused `out` object could carry a field over from the previous block; with the size checked first, there's no failure to report |
| 2026-12-31 | SHB strings are plain `std::string`s, empty when missing. This replaces the `OptionalString` decision of 2026-11-29 | Legacy reads an empty option as missing and never writes one, so there's nothing to tell apart, and no need for an optional type of our own |
| 2026-12-31 | When appending, the new code reuses an interface only if it has nanosecond resolution and no offset, and writes a new IDB otherwise (#40) | Converting to the existing resolution would lose precision; a new IDB keeps it, and the writer always writes the same units |
| 2026-12-31 | `Timestamp` holds `std::chrono::seconds` and `std::chrono::nanoseconds` separately, instead of plain integers | The units are part of the types, and the range stays 64-bit seconds; a single `time_point` in nanoseconds ends in 2262 |
| 2026-12-31 | Opening a file throws `PcapNgError`, from the constructors and `openForAppend()`; `next()`, `write()` and `flush()` still return false, with the reason as text in `lastError()`. This replaces the error-codes decision of 2026-11-29, and removes the `Error` type | No null or unopened objects, and no `Error*` parameter; PcapPlusPlus already uses exceptions when opening files. Damaged input while reading stays an ordinary result, and nothing needs an error code yet |
| 2026-12-31 | `interfaces()` lists every interface of the file once, from all sections (#41). `InterfaceInfo` has its `section` and `id`, and `PacketView` its `section` | Interface IDs start again in each section, so an ID alone doesn't identify an interface |
| 2026-12-31 | The writer takes the compression level in `PcapNgWriter::Options`, as `zstdCompressionLevel`; in a build without zstd, a level above 0 throws. This differs from legacy, which ignores it there, but no golden shows it, since compression cases are skipped without zstd; a unit test will cover it | The name says what the number does, and callers don't silently get an uncompressed file |
| 2026-12-31 | `PcapNgWriter` has an optional `close()` that returns false on an error | The last packets may still be buffered, and a destructor can't report that writing them failed |
| 2026-12-31 | `openForAppend()` refuses a file whose last section isn't in the host's byte order | The writer always writes the host's byte order, so its blocks would be unreadable in that section |
| 2026-12-31 | No option to set the write buffer's size, unlike PcapPlusPlus #2195 | The writer already batches 64 KB at a time; to be revisited if the benchmarks show a need |
| 2026-12-31 | The new code's namespace is `pcpp::pcapng`, with internals in `pcpp::pcapng::internal`, instead of `pcpp` directly | It's meant to be used inside PcapPlusPlus, where generic names such as `Timestamp`, or internal class names, could clash |
| 2026-12-31 | `flush()` on a compressed file also writes out what zstd holds (#42) | Otherwise flushed packets aren't in the file, which is what flushing is for; the cost is slightly worse compression |
| 2027-01-01 | `FileSource` uses `std::ifstream` with its default buffer, not unbuffered as first designed, and detects failed reads with `bad()` only | Unbuffered, libc++ reads one byte at a time. libc++ also doesn't set `bad()`, but `errno` isn't a reliable substitute, since the standard doesn't say that streams set it |
| 2027-01-01 | `ByteSource::read()` throws on a failed read, after returning the bytes read before it; `PcapNgReader::next()` catches it and returns false | Internal callers can't mistake a failure for the end of the file, and the public API doesn't change |
| 2027-01-01 | Opening a directory fails (#45), but pipes and other special files can still be opened | A directory can't hold a capture, while a pipe can, for example `/dev/stdin` |
