# PcapNgPlusPlus: Design

Status: **agreed** (2026-12-31). This describes the architecture of the new C++14 implementation (milestone M4). Each decision is described where it applies, and also recorded in the decision log in [`PLAN.md`](PLAN.md). If the code ends up differing from it, update this document in the same change.

## Goals and constraints

From [`PLAN.md`](PLAN.md):

- **Feature parity with LightPcapNg first (phase 1).** The new code does what the 11 ext functions do: read, write, append and file info. Its behavior is held to legacy's goldens, except the deliberate fixes in [`divergences.yaml`](../conformance/divergences.yaml). Extensions come in phase 2 (M6).
- **A modern C++14 API in `pcpp::pcapng`, with no C interface.** PcapPlusPlus moves to it.
- **Byte-identical written files** where possible. Each necessary difference becomes a divergence.
- **No leaks or sanitizer reports.** Memory within legacy's × 1.10 + 1 MB, no more growth with input size than legacy's, and throughput at least 95% of legacy's, on each of 9 platforms.
- **C++14 only:** no `std::optional`, `std::string_view`, `std::variant` or `std::filesystem`.
- **Builds everywhere PcapPlusPlus does:** GCC, Clang, MSVC, MinGW, Intel icx, FreeBSD and Android, 32- and 64-bit.

## pcapng in brief

The rest of this document uses two terms from the pcapng format, *block* and *section*. The format is specified in draft-ietf-opsawg-pcapng.

**Blocks.** A pcapng file is a sequence of blocks, one after another. Every block has the same frame:

```
| block type (4 bytes) | total length (4 bytes) | body (varies, padded to 4 bytes) | total length again (4 bytes) |
```

The type decides what the body holds:

| Block | Holds |
| --- | --- |
| Section Header Block (SHB) | Starts a section: byte-order magic, version, and options such as the hardware, OS and capturing application |
| Interface Description Block (IDB) | A capture interface: link type, snap length, and options such as the timestamp resolution (`if_tsresol`) and offset (`if_tsoffset`) |
| Enhanced Packet Block (EPB) | A packet: interface ID, timestamp, captured and original lengths, the data, and options such as a comment |
| Simple Packet Block (SPB) | A packet without a timestamp or options, on interface 0 |
| Others | Name resolution (NRB), interface statistics (ISB), decryption secrets, custom blocks |

Many blocks end with **options**: code, length and value records, padded to 4 bytes and ended by `opt_endofopt`.

**Sections.** A section is an SHB plus every block after it, up to the next SHB or the end of the file:

```
file:    [SHB] [IDB] [IDB] [EPB] [EPB] [EPB] ... [SHB] [IDB] [EPB] [EPB] ...
          └──────────── section 1 ───────────┘   └──────── section 2 ───────┘
```

Each section is self-contained:

- **Byte order:** the SHB's byte-order magic sets it for that section only, so one file can mix little- and big-endian sections.
- **Header:** the SHB's version and options.
- **Interfaces:** IDBs are numbered from 0 within their section, and a packet's interface ID refers to the IDBs of its own section.

Most files have one section. Several usually appear when captures are concatenated: `cat a.pcapng b.pcapng` gives a valid file with two.

**Legacy and sections.** Legacy treats the whole file as one section. It never resets the interface list (#17), so in a later section interface 0 still means the first section's, and packets get the wrong link type and resolution. It also reads every field in the host's byte order, ignoring each SHB's magic (#18). The new design follows the spec: `BlockReader` takes the byte order from each SHB, and section state starts an empty interface list at each one. `fileInfo()` keeps reporting the first section's header, as legacy does, since the API has one file info per file.

## What legacy does that the new code doesn't need

Legacy builds its file access out of an in-memory block library: every record is a `calloc`ed linked-list node, with a linked list of options, and is copied twice. Most of that is the in-memory API PcapPlusPlus never calls, the 38 unreachable functions in PLAN.md. The new code is designed for what PcapPlusPlus actually does, streaming records one at a time, so:

- **No per-block allocation** when reading. A reader owns one reusable buffer, grown to the largest block it has seen. Packets are views into it.
- **No linked lists of options.** Options are parsed in place by an iterator, without recursion. Legacy recurses once per option.
- **No global function pointers for compression.** I/O is an interface chosen when a file is opened.

## Layers

```mermaid
flowchart TB
    api["Public API<br/><small>PcapNgReader, PcapNgWriter, FileInfo, Packet</small>"]
    section["Section state<br/><small>byte order, interfaces, timestamps, file info</small>"]
    parse["Block classes<br/><small>one per block type: SHB, IDB, EPB, SPB; option iterator</small>"]
    frame["Block framing<br/><small>BlockReader, BlockWriter: lengths, byte order, padding, validation</small>"]
    io["I/O<br/><small>ByteSource, ByteSink: file, zstd</small>"]
    api --> section --> parse --> frame --> io
```

Each layer is a small set of classes with no knowledge of the layers above it. That keeps the block classes testable on byte buffers, and the I/O swappable, for example reading from memory in phase 2. The classes are listed under "Class structure" below.

**Framing compared with block classes.** These two layers are easy to mix up:

- **Framing (layer 2) is what every pcapng block has in common.** It turns the byte stream into blocks: type, total length, body, trailing length. It checks those lengths and keeps the body in the reader's buffer, but never looks inside a body. So unknown blocks, truncation and bad lengths are all handled in one place, the same way for every block type.
- **Block classes (layer 3) are what differs per block type.** Each turns one body into typed fields, and writes them back. Parsing is a pure function from a body span to a value, with no I/O and no state.

Keeping them apart makes the block classes easy to unit-test on byte spans, keeps malformed-input handling out of the per-type logic, and gives writing the same shape: one `BlockWriter` for lengths and padding, and one `serialize()` per block class.

### 1. I/O: `ByteSource` and `ByteSink`

```cpp
class ByteSource {                 // reading
public:
    virtual ~ByteSource() = default;
    // Reads up to `size` bytes and returns how many; 0 is the end of the input. Throws PcapNgError if reading failed,
    // after returning any bytes read before the failure.
    virtual size_t read(uint8_t* buffer, size_t size) = 0;
};

class ByteSink {                   // writing and appending
public:
    virtual ~ByteSink() = default;
    virtual bool write(const uint8_t* data, size_t size) = 0;
    virtual bool flush() = 0;
};
```

- **Files:** `FileSource` and `FileSink` use `std::ifstream` and `std::ofstream` in binary mode (`std::ios::app` for append), with the stream's default buffer. Turning it off is not an option: libc++ then reads one byte at a time (4 MB/s, against 2.9 GB/s with the default buffer, measured on macOS). A 64 KB stream buffer doubles that speed, but it would be a second buffer of that size next to the reader's own; the benchmarks will tell if it's worth it. A failed read is detected with the stream's `bad()`. libc++ doesn't set it, so there a failed read looks like the end of the file. `BlockReader` still reports it if it cuts a block in the middle; only a failure exactly between two blocks goes unnoticed, as it does in legacy. They read and write in large chunks, 64 KB to start with the benchmarks deciding, into the reader's or writer's own buffer (see "Efficiency"). That keeps iostreams' per-call overhead out of the per-packet path, and parsing never goes through the stream. A failed open throws `PcapNgError`, and so does opening a directory, which legacy reads as an empty file on Linux and macOS (#45); so does a failed read, which `PcapNgReader::next()` catches: it returns false, with the reason in `lastError()`. Throwing means `BlockReader` can't miss a failed read and take it for the end of the file. A failed write makes the call return false.
- **Paths are UTF-8.** On Linux, macOS, FreeBSD and Android that needs no code, since paths are bytes. On Windows, one function converts the path to UTF-16 with `MultiByteToWideChar` and opens the stream's `filebuf` with the `wchar_t` path, an extension MSVC and MinGW's `libstdc++` both provide. A path that isn't valid UTF-8 is opened as a narrow path in the ANSI code page, as legacy's `fopen` does, so every path that works today keeps working. It's about 20 lines in one place, and one conversion per open, so it's part of phase 1.
- **zstd:** `ZstdSource` and `ZstdSink` wrap a `FileSource`/`FileSink` with zstd's streaming API. `ZstdSource` decompresses straight into the caller's buffer. They're built only with `PCAPNGPP_ZSTD`, and keep legacy's level mapping: 1–10 → zstd `level * 2 + 1`, 0 = uncompressed.
- **Errors in `ZstdSource`** follow `ByteSource`'s rule: what was decompressed before the failure is returned first, and then `read()` throws. Unlike a file stream, zstd needs help with that:
  - **It decompresses in small pieces,** at most 64 KB of input at a time, and returns as soon as it has some output. When one zstd call produces good data and then reaches damaged data, it reports only the error, and that data is lost. Measured on a file damaged at about 70%: one large call gave 0 good bytes, and 64 KB pieces gave 655,360.
  - **It remembers that it failed,** and throws on every later call. After an error, zstd's next call can report success.
  - **A file that ends in the middle of a zstd frame is an error,** not the end of the input.
- **Choosing compression keeps legacy's rule:** a file name containing `.zst` is read as zstd, and `Options::zstdCompressionLevel > 0` writes zstd. Unlike legacy:
  - in a build without zstd, asking for compression throws `PcapNgError`; legacy ignores the level and writes an uncompressed file. The option exists in every build, so the API doesn't depend on build flags;
  - data that isn't zstd fails cleanly instead of hanging (#14);
  - a zstd file can't be opened for append (#15);
  - `scanInterfacesFirst` reopens the source instead of seeking in a compressed stream (#12).

### 2. Framing: `BlockReader` and `BlockWriter`

`BlockReader::next()` returns a `BlockView`: the block's type, its body as a `ByteSpan` over the reader's buffer (valid until the next call), and the section's byte order. It validates before touching the body:

- the total length is at least 12 and a multiple of 4. Legacy only asserts this, and only in Debug (#37);
- the total length fits in what's left of the input, so a garbage length is a clean error and not a 4 GB allocation (#16);
- the trailing length matches the leading one.

A block that fails these checks, or is cut off, makes `next()` throw `PcapNgError`, as a failed read does; it returns false only at the end of the input.

**The first version is smaller than this design.** `BlockView` has a pointer and a size instead of a `ByteSpan`, and each block is read separately, without the 64 KB buffer. `ByteSpan` comes with the code that needs it, and the buffer if the benchmarks show it's worth it.

**Byte order is detected here, not in the SHB class.** An SHB's total length comes *before* the byte-order magic that says how to read it. So `BlockReader` reads the type and the raw length, and when the type is an SHB it peeks at the magic. Only then does it interpret the length. That order then applies to every block of the section, and goes to the block classes in each `BlockView` (#18). The SHB's type, `0x0A0D0D0A`, reads the same in both byte orders, which is what makes this work. A magic that's wrong in both byte orders is taken as little-endian, since legacy never checks it and reads such files.

`BlockWriter` writes a block from its type and body, computing the total length, padding and trailing length. The writer always writes the host's byte order, as legacy does.

### 3. Block classes and `OptionIterator`

There's one value class per block type the code interprets. Each holds the block's fields, and parses and serializes itself, so a block's layout lives in one place:

```cpp
namespace pcpp { namespace pcapng { namespace internal {

class SectionHeaderBlock {
public:
    static constexpr uint32_t Type = 0x0A0D0D0A;
    static constexpr size_t MinBodySize = 16;                    // the fixed fields
    uint16_t majorVersion = 1, minorVersion = 0;
    int64_t sectionLength = -1;
    std::string comment, hardware, os, userApplication;         // empty: none

    static SectionHeaderBlock parse(const BlockView& block);
    void serialize(BlockWriter& writer) const;                   // legacy's exact layout
};

class InterfaceDescriptionBlock {
public:
    static constexpr uint32_t Type = 1;
    static constexpr size_t MinBodySize = 8;
    uint16_t linkType = 0;
    uint32_t snapLength = 0;
    uint8_t tsresol = 6;           // the default when absent
    int64_t tsoffset = 0;          // #30

    static InterfaceDescriptionBlock parse(const BlockView& block);
    void serialize(BlockWriter& writer) const;
    uint64_t ticksPerSecond() const;                            // 64-bit, #20
};

class EnhancedPacketBlock {
public:
    static constexpr uint32_t Type = 6;
    static constexpr size_t MinBodySize = 20;
    uint32_t interfaceId = 0;
    uint64_t timestamp = 0;        // in the interface's units
    uint32_t capturedLength = 0, originalLength = 0;
    ByteSpan data, comment;        // views into the reader's buffer

    static EnhancedPacketBlock parse(const BlockView& block);    // clamps capturedLength
    void serialize(BlockWriter& writer) const;
};

class SimplePacketBlock {
public:
    static constexpr uint32_t Type = 3;
    static constexpr size_t MinBodySize = 4;
    uint32_t originalLength = 0;
    ByteSpan data;

    static SimplePacketBlock parse(const BlockView& block);      // clamps to the block
};

}}}  // namespace pcpp::pcapng::internal
```

- **Value types, not a hierarchy.** The reader picks the class with a `switch` on `BlockView::type`. A polymorphic `Block` base with a virtual `parse()` would bring back a heap object, or at least a virtual call, per block. Avoiding that is the point of the design, and it buys nothing, since the reader handles each type differently anyway.
- **Parsing:**
  - **`parse()` returns the block by value, and can't fail.** `PcapNgReader` first checks that the body holds at least the class's `MinBodySize` bytes, the fixed fields; a shorter one is a read error, as in legacy since PcapPlusPlus #2414. Everything after the fixed fields is clamped or ignored if it's malformed, so there's no failure for `parse()` to report.
  - **By value rather than through an `out` parameter,** so that no field can carry over from the previous block, such as one packet's comment to the next. It's cheap: a packet block is a few numbers and views, with no allocation.
  - **It reads in the `BlockView`'s byte order,** and copies nothing: `data` and `comment` are views into the reader's buffer.
  - **It interprets the options legacy does, plus `if_tsoffset` (#30):** SHB comment, hardware, OS and user app; IDB `if_tsresol` and `if_tsoffset`; EPB comment.
- **`serialize()` writes exactly what legacy writes** (see "Byte-identical writing"), so byte-identical output is a property of one method per class. A round trip, parsing what `serialize()` wrote, can be unit-tested per block.
- **The captured-length clamps stay.** An EPB's captured length is clamped to the block (PcapPlusPlus #2180), and an SPB's to its data (#2320).
- **`OptionIterator`** walks a body's options iteratively, giving `(code, value)` pairs as `ByteSpan`s. It stops at `opt_endofopt`, or at an option whose length doesn't fit, as legacy's length check does. Unlike legacy, a zero-length option doesn't end the list (#19). There's no class per option: a block reads only a handful, and each is just a code and a value.
- **Only interpreted block types get classes in phase 1:** SHB, IDB and EPB, and SPB for reading. NRB, ISB, decryption secrets, custom and unknown blocks are skipped by framing, without copying; legacy copies their bodies, then discards them. Phase 2 adds a class per type as one becomes useful, for example an `InterfaceStatisticsBlock`.

### 4. Section state

A block class sees only its own block, but turning a packet block into a packet needs earlier blocks. An EPB's parsed fields are an interface ID and a timestamp in units. Its link type, and its time in seconds, come from the IDB that interface ID refers to, read earlier in the same section. `SectionState` keeps that context:

- **The current section's interfaces:** for each IDB so far, its link type, ticks per second (from `if_tsresol`) and offset (from `if_tsoffset`). There's no limit on their number. Legacy keeps at most 32 per file (`MAX_SUPPORTED_INTERFACE_BLOCKS`), and packets on later interfaces get link type 0xFFFF and timestamp 0. That's a leftover of its fixed C arrays: the spec has 32-bit interface IDs, and a `std::vector` needs no limit. Memory isn't a concern either: an IDB is at least 20 bytes in the file, and an interface takes about 56 in memory: 24 in `SectionState` and 32 in `interfaces()`, so the lists stay within a few times the size of the file's IDBs.
- **Turning a packet block into a packet:** look up its interface, take the link type, and convert the timestamp.
- **Finding an interface to write to:** the writer has a link type and needs an interface ID, the reverse of reading. `findInterface(linkType)` returns the first interface with that link type, nanosecond resolution and no offset, since the writer always writes nanoseconds. Legacy compares only the link type, so packets appended to a microsecond interface get the wrong timestamp (#40).
- **Starting over at each SHB:** a new section gets an empty interface list (#17). The file info stays the first section's, as legacy reports it.

How it relates to the other two parts of reading:

| Part | Does | Knows about |
| --- | --- | --- |
| `OptionIterator` | Walks one block's options as (code, value) pairs | The bytes of one block |
| Block classes | Turn one block into typed fields, using `OptionIterator` inside `parse()` | Their own block |
| `SectionState` | Combines parsed blocks: an IDB becomes an interface, and an EPB or SPB plus its interface becomes a packet | Parsed values only, never bytes or options |

So it never reads bytes or options, and doesn't need the byte order, which stays in `BlockReader`. Following two blocks:

1. **An IDB:** `InterfaceDescriptionBlock::parse()` reads the link type, and `if_tsresol` and `if_tsoffset` through `OptionIterator`. `SectionState::addInterface(idb)` stores an `Interface`: its link type, ticks per second and offset. Its ID is its position in the list. The reader also adds an `InterfaceInfo` to `interfaces()`, unless a scan has already listed it.
2. **An EPB:** `EnhancedPacketBlock::parse()` reads the fields, and the comment through `OptionIterator`. `SectionState::toPacket(epb, view)` looks up the interface and fills the `PacketView`, including its link type and timestamp.

The rules it applies:

- **Timestamps:** units × resolution → 64-bit seconds plus nanoseconds, with no overflow at any resolution that fits in 64 bits (#20), plus `if_tsoffset` (#30). The nanoseconds are `remainder * 10^9 / ticksPerSecond`, and above about 1.8 × 10^10 ticks per second that product can exceed 64 bits. Those rare resolutions, such as picoseconds, use a small helper with a wider intermediate result, since C++14 has no standard 128-bit integer. No zeroing of sub-second times (#28). A limit only where the resolution reaches it (#29). A resolution that doesn't fit in 64 bits is treated as unknown, giving timestamps of 0.
- **A packet's interface ID** out of range gives link type 0xFFFF and timestamp 0, as legacy does. An SPB in a section without an IDB gets 0xFFFF too (#21).

It's its own class, not part of `PcapNgReader`, because it holds all the interface and timestamp logic, where 6 of the fixes are (#17, #20, #21, #28 to #30). That logic can then be unit-tested with plain values, without building pcapng bytes.

### 5. Public API

```cpp
namespace pcpp { namespace pcapng {

struct Timestamp {                        // since 1970-01-01 UTC
    std::chrono::seconds seconds{0};
    std::chrono::nanoseconds nanoseconds{0};   // the part below a second: 0 to 999,999,999
};

struct FileInfo {
    uint16_t majorVersion = 1, minorVersion = 0;
    std::string comment, hardware, os, userApplication;      // empty: none
};

class PcapNgReader {
public:
    struct Options { bool scanInterfacesFirst = false; };

    struct InterfaceInfo {
        uint32_t section;                 // 0 for the file's first section
        uint32_t id;                      // the interface's ID within that section
        uint16_t linkType; uint64_t ticksPerSecond; std::chrono::seconds offset;
    };

    struct PacketView {                   // valid until the next read
        const uint8_t* data; uint32_t capturedLength, originalLength;
        uint32_t section, interfaceId;    // which interface: see InterfaceInfo
        uint16_t linkType; Timestamp timestamp;
        StringView comment;               // empty: none
    };

    explicit PcapNgReader(const std::string& path);           // throws PcapNgError
    PcapNgReader(const std::string& path, Options options);   // throws PcapNgError
    const FileInfo& fileInfo() const;
    const std::vector<InterfaceInfo>& interfaces() const;     // all sections read so far, in file order
    bool next(PacketView& packet);                            // false at end of file or on error; an error is final
    const std::string& lastError() const;                     // why reading stopped; empty at a normal end of file
};

class PcapNgWriter {
public:
    struct Options {
        int zstdCompressionLevel = 0;     // 0: no compression; 1 to 10: zstd
    };

    struct PacketToWrite {
        const uint8_t* data; uint32_t capturedLength, originalLength;
        uint16_t linkType; Timestamp timestamp;
        StringView comment;               // empty: none
    };

    PcapNgWriter(const std::string& path, const FileInfo& fileInfo);                    // throws PcapNgError
    PcapNgWriter(const std::string& path, const FileInfo& fileInfo, Options options);   // throws PcapNgError
    static PcapNgWriter openForAppend(const std::string& path);                         // throws PcapNgError
    bool write(const PacketToWrite& packet);
    bool flush();
    bool close();                                             // optional: the destructor closes too, but can't report errors
    const std::string& lastError() const;                     // why a write, flush or close failed; empty if none has
};

}}  // namespace pcpp::pcapng
```

How it maps to the 11 functions PcapPlusPlus uses today:

| Legacy | New |
| --- | --- |
| `light_pcapng_open_read(path, read_all_interfaces)` | `PcapNgReader(path, {scanInterfacesFirst})` |
| `light_pcapng_open_write(path, info, level)` | `PcapNgWriter(path, fileInfo, {level})` |
| `light_pcapng_open_append(path)` | `PcapNgWriter::openForAppend(path)` |
| `light_create_default_file_info()`, `light_create_file_info(...)`, `light_free_file_info()` | `FileInfo{}`, a value type |
| `light_pcang_get_file_info(handle)` | `reader.fileInfo()`, `reader.interfaces()` |
| `light_get_next_packet(handle, &header, &data)` | `reader.next(packet)` |
| `light_write_packet(handle, &header, data)` | `writer.write(packet)` |
| `light_pcapng_flush(handle)` | `writer.flush()` |
| `light_pcapng_close(handle)` | destroying the reader or writer, or `writer.close()` |

Choices behind this shape:

- **The names `PcapNgReader` and `PcapNgWriter`** are close to PcapPlusPlus's `PcapNgFileReaderDevice` and `PcapNgFileWriterDevice`, without the device semantics.
- **Types only one class uses are nested in it:** `PcapNgReader::Options`, `PcapNgReader::InterfaceInfo` and `PcapNgReader::PacketView`, and `PcapNgWriter::Options` and `PcapNgWriter::PacketToWrite`. `FileInfo` and `Timestamp` are shared, so they stay in the namespace. `SectionState`, which the writer uses too, has its own internal `Interface` struct and doesn't depend on the reader's types for it. Each `Options` is a second constructor and not a default argument, because C++ doesn't allow `Options options = {}` inside the class when `Options` has default member values.
- **Views, not copies.** `next()` hands out the packet in the reader's buffer, as legacy does; PcapPlusPlus copies it into its `RawPacket` anyway. No allocation per packet in steady state.
- **`next()` fills the caller's `PacketView` and returns whether there was one,** like `std::getline`, so the end of the file needs no "empty packet" value. It builds a fresh `PacketView` and assigns the whole object, so no field can carry over from the previous packet.
- **`Timestamp` holds seconds and nanoseconds separately,** each as a `std::chrono` duration, so the units are part of the types. A single `std::chrono::time_point` in nanoseconds is a 64-bit count, which ends in 2262, and files can hold later timestamps (#29). `timespec` has a 32-bit `tv_sec` on some platforms (#22). The standard only promises 35 bits for `std::chrono::seconds`, so a `static_assert` checks it's 64. Adding the two durations gives nanoseconds and can overflow, so the library never does.
- **Packet comments are `StringView`s,** a minimal view of our own, since C++14 has no `std::string_view` and a backport library would be a dependency for about 30 lines: a pointer and a length, with `data()`, `size()`, `empty()`, comparison and `toString()`. A read comment points into the reader's buffer like the packet data, so commented packets don't allocate either. A written one points to the caller's string. It becomes `std::string_view` if the project moves past C++14.
- **Opening throws, reading and writing don't:**
  - **The constructors and `openForAppend()` throw `PcapNgError`,** which derives from `std::runtime_error`, so `what()` says why. A reader or writer that exists is always open, with no null or unopened state to check. PcapPlusPlus can catch it in its device's `open()`, log it and return `false`.
  - **They throw where legacy's open fails:** the file can't be opened, or a damaged block stops the scan that `scanInterfacesFirst` and `openForAppend()` do. `openForAppend()` also throws for a zstd file (#15), and for a file whose last section isn't in the host's byte order: the writer always writes the host's, so its blocks would be unreadable in that section. Legacy can't read such files at all (#18). A file with a missing or damaged section header still opens, as in legacy: `lastError()` is already set, `fileInfo()` has its defaults, and `next()` returns false.
  - **`next()`, `write()`, `flush()` and `close()` return false on an error,** with `lastError()` saying why. At a normal end of file it's empty, so callers can tell a complete file from a damaged one; legacy can't. It's plain text, since nothing needs an error code yet. Damaged and truncated input is expected when reading, and the packets before the damage are still wanted, so a `while (reader.next(packet))` loop shouldn't need a `try`.
- **`FileInfo`'s strings are plain `std::string`s,** empty when the SHB lacks the option or has it empty. Legacy doesn't tell the two apart either: it reads an empty option as missing, and never writes one. Neither does PcapPlusPlus, which returns an empty string for both. `NewBackend` dumps an empty string as `null`, as the goldens have it.
- **`interfaces()` covers the whole file:** every interface from the sections read so far, each listed once. With `scanInterfacesFirst` it's complete from the start, and reading doesn't add to it; legacy lists every interface twice then (#41). Interface IDs start again at 0 in each section, so a packet's `interfaceId` isn't an index into this list. Its interface is the one with the same `section` and `id`, if there is one: a damaged file can have an ID that doesn't exist. Most callers don't need it, since `PacketView` already has the link type and the timestamp. The reader keeps this list apart from `SectionState`'s, which has only the current section.
- **`close()` reports what the destructor can't.** The last packets may still be in the write buffer, or in zstd, when the writer is closed. If writing them fails, for example because the disk is full, `close()` returns false; a destructor could only lose the error. Calling it is optional. After it, `write()` and `flush()` return false. The reader has no `close()`: it has nothing left to write, so closing it can't lose anything, and a caller who wants the file released early destroys the reader.
- **`flush()` writes out everything written so far,** including what zstd holds (`ZSTD_e_flush`), so the file can be read up to that point. Legacy flushes only stdio, which leaves a compressed file without its latest packets (#42).
- **No option for the write buffer's size.** PcapPlusPlus #2195 adds one because stdio's small buffer causes about a system call per packet. The writer batches 64 KB at a time, which avoids that. `PcapNgWriter::Options` has a place for it if the benchmarks show a need.
- **No interface parameter on write**, as legacy ignores it. The writer picks the interface by link type, as legacy does, which keeps the files byte-identical.

## Class structure

```mermaid
classDiagram
    direction TB
    class PcapNgReader {
        +PcapNgReader(path)
        +PcapNgReader(path, Options)
        +fileInfo() FileInfo
        +interfaces() vector~InterfaceInfo~
        +next(PacketView&) bool
        +lastError() string
    }
    class PcapNgWriter {
        +PcapNgWriter(path, FileInfo)
        +PcapNgWriter(path, FileInfo, Options)
        +openForAppend(path)$ PcapNgWriter
        +write(PacketToWrite) bool
        +flush() bool
        +close() bool
        +lastError() string
    }
    class ByteSource { <<interface>> +read(buffer, size) size_t }
    class FileSource
    class ZstdSource
    class ByteSink { <<interface>> +write(data, size) bool +flush() bool }
    class FileSink
    class ZstdSink
    class BlockReader {
        -ByteSource& source
        -vector~uint8_t~ buffer
        -ByteOrder order
        +next(BlockView&) bool
    }
    class BlockWriter {
        -ByteSink& sink
        -vector~uint8_t~ buffer
        +write(type, body) bool
    }
    class BlockView { +type +body ByteSpan +order ByteOrder }
    class OptionIterator { +next(Option&) bool }
    class SectionHeaderBlock { +parse() +serialize() }
    class InterfaceDescriptionBlock { +parse() +serialize() +ticksPerSecond() }
    class EnhancedPacketBlock { +parse() +serialize() }
    class SimplePacketBlock { +parse() }
    class SectionState {
        -vector~Interface~ interfaces
        +addInterface(InterfaceDescriptionBlock)
        +toPacket(EnhancedPacketBlock, PacketView&)
        +toPacket(SimplePacketBlock, PacketView&)
        +findInterface(linkType)
    }
    ByteSource <|.. FileSource
    ByteSource <|.. ZstdSource
    ByteSink <|.. FileSink
    ByteSink <|.. ZstdSink
    ZstdSource o-- FileSource
    ZstdSink o-- FileSink
    PcapNgReader *-- ByteSource
    PcapNgReader *-- BlockReader
    PcapNgReader *-- SectionState
    BlockReader ..> BlockView
    PcapNgReader ..> SectionHeaderBlock
    PcapNgReader ..> InterfaceDescriptionBlock
    PcapNgReader ..> EnhancedPacketBlock
    PcapNgReader ..> SimplePacketBlock
    SectionHeaderBlock ..> OptionIterator
    InterfaceDescriptionBlock ..> OptionIterator
    EnhancedPacketBlock ..> OptionIterator
    PcapNgWriter *-- ByteSink
    PcapNgWriter *-- BlockWriter
    PcapNgWriter *-- SectionState
    PcapNgWriter ..> SectionHeaderBlock
    PcapNgWriter ..> InterfaceDescriptionBlock
    PcapNgWriter ..> EnhancedPacketBlock
```

- **Public, in `include/pcapngpp/`:** `PcapNgReader`, `PcapNgWriter`, the exception `PcapNgError`, and the value types `FileInfo`, `Timestamp` and `StringView`.
- **Internal, in `src/` under `pcpp::pcapng::internal`:** everything else.
- **The library has its own namespace inside `pcpp`.** It's meant to be used inside PcapPlusPlus, which has over 20 `pcpp::internal` blocks and could add a `Timestamp` or `FileInfo` of its own. Two internal classes with the same name might not even fail to compile, since their headers are never included together. PcapPlusPlus's code, being in `pcpp`, writes `pcapng::PcapNgReader`.
- **`ByteSpan`** is a small pointer-and-length type of our own, since C++14 has no `std::span`. Bodies, option values and packet data pass through it without copying.
- **`PcapNgReader::next()`** loops:
  1. `BlockReader::next()` gives the next `BlockView`, or returns false at the end of the file. It throws `PcapNgError` for a damaged block or a failed read, which `PcapNgReader::next()` catches and turns into an error.
  2. If the body is shorter than its class's `MinBodySize`, that's an error.
  3. For an SHB, it parses `SectionHeaderBlock` and starts a new `SectionState`. The first SHB also fills `fileInfo()`.
  4. For an IDB, it parses `InterfaceDescriptionBlock` and adds it to the section.
  5. For an EPB or SPB, it parses the block, has `SectionState::toPacket()` fill a fresh `PacketView`, assigns it to the caller's, and returns `true`.
  6. Any other type is skipped.
- **`PcapNgWriter::write()`:**
  1. It asks `SectionState::findInterface()` for an interface with the packet's link type.
  2. If there's none, it serializes an `InterfaceDescriptionBlock` first (`if_tsresol` 9), as legacy does for a new link type, and adds it to the `SectionState`.
  3. It serializes an `EnhancedPacketBlock` through `BlockWriter`, reusing one buffer.
- **`openForAppend()`** reads the existing file through a `PcapNgReader` with `scanInterfacesFirst`, to learn the interfaces, and then writes through a `FileSink` in append mode. The writer starts with the `SectionState` of the file's last section, since that's the section the new blocks belong to (#17).
- **Ownership:** `PcapNgReader` and `PcapNgWriter` own their source or sink, framing object and section state, and are move-only. Nothing in the library is static or global.

## Byte-identical writing

The writer reproduces legacy's layout exactly, so the write and append goldens' sha256 values match:

- **The SHB:** version 1.0, section length −1. Options only for non-empty strings, in the order comment, hardware, OS, user app, then `opt_endofopt`.
- **An IDB per new link type,** written just before that link type's first packet: snap length 0, `if_tsresol` 9, `opt_endofopt`.
- **EPBs:** the interface chosen by link type, timestamps in nanoseconds. A packet comment, if any, is the only option, then `opt_endofopt`. Padding bytes are zero.
- **Append** reads the file for its interfaces (as `scanInterfacesFirst`), then appends in the same layout.
- **Where fixing legacy changes the bytes, the fix wins:**
  - a 65535-byte comment is written in full instead of crashing (#13);
  - timestamps on 32-bit platforms are written from 64-bit seconds (#22);
  - appending to a file whose interface isn't in nanoseconds writes a new IDB (#40).

  Those cases get expected dumps in `divergences/`. Any other difference found while making the write goldens pass is a new divergence, decided case by case.

## Efficiency

The aim is the efficient limit for a streaming reader and writer: packet data copied as little as the file streams allow, parsed in place, and no allocation per packet once reading or writing is under way.

**Where legacy spends its time and memory.** For every block it reads, `light_read_record()` `calloc`s the body and `fread`s it in. `parse_by_block_type()` then `calloc`s a second copy, and builds a linked list of option nodes, each allocated and copied. Writing does similar work per packet: it builds a block list, then serializes it. Removing that per-block work is the biggest difference, in speed, and in keeping peak memory flat.

**Reading.**

- **Large reads into the reader's buffer.** Depending on the standard library, the data may first go through the stream's small default buffer and then into ours. On macOS that took 23 ms for a 64 MB file, against 8.2 ms with unbuffered `fread()`: small next to parsing, and the price of using C++ streams. Parsing then copies nothing.
- **A chunked buffer, with blocks parsed in place:**
  - the reader reads fixed-size chunks (64 KB to start) into its buffer;
  - a block that's entirely in the buffer is parsed where it is, and its packet is handed out as a view;
  - when a block straddles the end of the buffer, the unread tail moves to the front and the next chunk is read after it;
  - the buffer grows only for a single block larger than a chunk, for example a jumbo packet with large options.

  So there's no read per block and no copy per block. Memory is one chunk plus the largest block seen.
- **zstd decompresses straight into that buffer.** Legacy decompresses into zstd's output buffer, then copies into its own; zstd's streaming API can write wherever it's pointed, which saves a copy of all the decompressed data.
- **Parsing costs nothing when there's nothing to parse.** An EPB without options skips straight to the next block. One with options is walked once, for the comment.

**Writing.**

- Each EPB's fields are serialized straight into one reusable write buffer, and the packet data is copied in once.
- Full chunks go to the stream.

Packet data is copied exactly once on its way out. That copy can't be avoided, since the caller's buffer isn't in pcapng layout.

**Timestamps.** When reading, converting units to seconds and nanoseconds divides 64-bit numbers on every packet, as legacy does. Writing only multiplies and adds, since it always uses nanoseconds. The common resolutions, 10^6 and 10^9 ticks per second, get a fast path, where the compiler turns division by a constant into a multiplication.

**What doesn't matter.** `ByteSource` and `ByteSink` are virtual, but they're called once per chunk, not per packet.

**Considered and not done.**

- **Memory-mapping uncompressed files.** It would avoid the kernel-to-buffer copy, but every page read counts toward the process's resident memory. The peak-memory benchmark would then show memory growing with the file, which is exactly the regression it's meant to catch. It also can't serve zstd files, and behaves differently on Windows. A sequential read into a reused buffer is about as fast for this access pattern.
- **Asynchronous I/O or threads:** more complexity than a library read one packet at a time needs.

**What stays a cost.**

- **zstd's own memory dominates compressed files,** as in legacy: legacy's level 10 is zstd's level 21, which peaks at about 320 MB. The level mapping is kept, so that's parity, not a regression.
- **PcapPlusPlus copies each packet into a `RawPacket` after reading.** An API that reads straight into a caller-provided buffer could avoid that. That's a possible phase-2 change on PcapPlusPlus's side, not something the library can avoid by itself.

None of this is proven until the benchmarks show it on all 9 platforms. The benchmark harness gets a `new` backend as soon as the first reader exists.

## Cross-cutting

- **Memory:** RAII throughout, with no raw `new`/`delete`. Classes that own memory are move-only. The reader's buffer grows to the largest block, never per block. The writer reuses one buffer for each packet's block. There's no global or static mutable state, unlike legacy's compression function pointers.
- **Threads:** a reader or writer is used from one thread at a time. Separate objects are independent.
- **Performance:** see "Efficiency". The benchmarks measure it against legacy on every platform.
- **Platforms:** sizes and offsets in `uint32_t`/`uint64_t` and `size_t`, never `long` or `time_t`. Nothing depends on the host's byte order (#18 needs both orders on every host).
- **Build:** a library target `pcapngpp` (static by default, shared with `BUILD_SHARED_LIBS`), with public headers in `include/pcapngpp/` and sources in `src/`. `PCAPNGPP_ZSTD` enables zstd. Built with warnings as errors, and with LSan in the M4 sanitizer gate.
- **Testing:**
  - `NewBackend` in the conformance tool wraps this API, turning `PacketView`s into `PacketRecord`s. The suite then runs unchanged, with `--backend new`.
  - The benchmarks get a `new` backend next to `legacy`.
  - The differential fuzz target compares the two.
  - **Unit tests with Catch2 v3** cover the internal classes on byte buffers and plain values: `OptionIterator`, `BlockReader`/`BlockWriter`, each block class's parse and serialize round trip, `SectionState`'s timestamp conversion, `StringView`, and opening UTF-8 paths. Catch2 is kept in the project, as nlohmann/json is: its release's two amalgamated files, `catch_amalgamated.hpp` and `catch_amalgamated.cpp`, go in `tests/third_party/catch2/`, with the version recorded next to them. Catch2 is simpler than GoogleTest, with one assertion macro that prints both sides and sections instead of fixture classes, and it needs only C++14, where GoogleTest 1.17 needs C++17. The tests live in `tests/unit/` and run with `ctest` in every CI job that runs the conformance suite.

## How the 20 divergences fall out of the design

| Issue | Where it's fixed |
| --- | --- |
| #12 `scanInterfacesFirst` on `.zst` | I/O: reopen instead of seek |
| #13 65535-byte option | `BlockWriter`: padding computed in `size_t` |
| #14 plain file named `.zst` hangs | `ZstdSource`: a zstd error is a clean read error |
| #15 append to `.zst` | `openForAppend` refuses compressed files |
| #16 unchecked body allocation | `BlockReader`: the length is checked against the input before reading |
| #17 sections don't reset interfaces | `SectionState` per SHB |
| #18 big-endian sections | `BlockReader` detects the byte order from the SHB's magic; the block classes read in it |
| #19 zero-length option ends the list | `OptionIterator` |
| #20 `if_tsresol` overflow | 64-bit ticks per second and conversion |
| #21 SPB without an IDB | `SectionState`: link type 0xFFFF |
| #22 32-bit `tv_sec` | `Timestamp` with 64-bit `std::chrono::seconds` |
| #28 sub-second timestamps zeroed | timestamp conversion |
| #29 2554 read limit | timestamp conversion |
| #30 `if_tsoffset` ignored | `SectionState`: interface offset |
| #36 reading resumes after an error | `PcapNgReader`: once `next()` has failed, it keeps failing with the same `lastError()` |
| #37 block length not a multiple of 4 | `BlockReader`: the length is checked before reading the body |
| #40 append ignores the interface's resolution | `SectionState::findInterface()` |
| #41 interfaces listed twice | `PcapNgReader`: after a scan, reading doesn't add to `interfaces()` |
| #42 flush leaves data in zstd | `ZstdSink::flush()` |
| #45 a directory opens as an empty file | `FileSource`'s constructor |

One more change isn't a divergence entry yet: there's no 32-interface limit (see "Section state"). It changes the recorded behavior of `interfaces/max_plus_one`, `interfaces/forty`, `too_many_interfaces.pcapng` and `write/packets/link_types_33`. Its entry, issue and expected dumps come when the new code first runs the suite.
