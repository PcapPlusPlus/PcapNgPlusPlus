#include "FileSource.h"

#include "pcapngpp/PcapNgError.h"

#include "catch_amalgamated.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <random>
#include <string>
#include <vector>

#ifdef _WIN32
#	include <wchar.h>
#endif

using namespace pcpp::pcapng;
using namespace pcpp::pcapng::internal;

namespace
{
	/// A file in the current directory, deleted at the end of the test
	class TempFile
	{
	public:
		explicit TempFile(const std::vector<uint8_t>& content)
		{
			// A new name for each file, so that one test can have several
			static int count = 0;
			m_Name = "pcapngpp-unit-tests-" + std::to_string(count++) + ".tmp";

			std::ofstream file(m_Name, std::ios::binary);
			file.write(reinterpret_cast<const char*>(content.data()), static_cast<std::streamsize>(content.size()));
			file.close();
			REQUIRE(file.good());
		}

		~TempFile()
		{
			std::remove(m_Name.c_str());
		}

		TempFile(const TempFile&) = delete;
		TempFile& operator=(const TempFile&) = delete;

		const std::string& name() const
		{
			return m_Name;
		}

	private:
		std::string m_Name;
	};

	std::vector<uint8_t> readAll(ByteSource& source, size_t chunkSize)
	{
		std::vector<uint8_t> result;
		std::vector<uint8_t> chunk(chunkSize);
		while (const size_t count = source.read(chunk.data(), chunk.size()))
		{
			result.insert(result.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(count));
		}
		return result;
	}
}  // namespace

TEST_CASE("A file is read in full, whatever the chunk size", "[FileSource]")
{
	// The length isn't a multiple of the smaller chunk sizes. The generator's default seed is fixed, so the content is
	// the same in every run
	std::vector<uint8_t> content(100003);
	std::mt19937 generator;
	std::generate(content.begin(), content.end(), [&generator] { return static_cast<uint8_t>(generator()); });

	const TempFile file(content);
	const auto chunkSize = GENERATE(as<size_t>{}, 1, 1000, 65536, 100003, 200000);

	FileSource source(file.name());
	CHECK(readAll(source, chunkSize) == content);

	// The end is final
	uint8_t byte = 0;
	CHECK(source.read(&byte, 1) == 0);
}

TEST_CASE("An empty file opens and has nothing to read", "[FileSource]")
{
	const TempFile file(std::vector<uint8_t>{});
	FileSource source(file.name());
	uint8_t byte = 0;
	CHECK(source.read(&byte, 1) == 0);
}

TEST_CASE("Line endings and the Ctrl-Z character are read as they are", "[FileSource]")
{
	// On Windows, a file opened in text mode would change or end at these
	const std::vector<uint8_t> content = { '\r', '\n', '\n', 0x1a, '\r', 0, 'x' };
	const TempFile file(content);
	FileSource source(file.name());
	CHECK(readAll(source, 4) == content);
}

TEST_CASE("Opening a file that doesn't exist throws, and says which file", "[FileSource]")
{
	CHECK_THROWS_AS(FileSource("FileSourceTests_missing.bin"), PcapNgError);
	CHECK_THROWS_WITH(FileSource("FileSourceTests_missing.bin"), "Can't open 'FileSourceTests_missing.bin'");
}

TEST_CASE("Opening a directory throws", "[FileSource]")
{
	CHECK_THROWS_WITH(FileSource("."), "Can't open '.'");
}

#ifdef _WIN32
TEST_CASE("On Windows, a UTF-8 path is opened by its UTF-16 name", "[FileSource]")
{
	// "FileSourceTests_" and "hello" in Chinese. The file is created with its UTF-16 name, so the test doesn't depend
	// on the conversion it checks
	const std::string path = "FileSourceTests_\xe4\xbd\xa0\xe5\xa5\xbd.bin";
	const wchar_t* const widePath = L"FileSourceTests_\x4f60\x597d.bin";
	std::ofstream file;
	// Only the stream's buffer takes a wide path in both MSVC and MinGW
	file.rdbuf()->open(widePath, std::ios::out | std::ios::binary);
	REQUIRE(file.is_open());
	file << "utf-8";
	file.close();
	REQUIRE(file.good());

	std::vector<uint8_t> content;
	{
		FileSource source(path);
		content = readAll(source, 100);
	}
	_wremove(widePath);
	CHECK(content == std::vector<uint8_t>{ 'u', 't', 'f', '-', '8' });
}

TEST_CASE("On Windows, a path that isn't UTF-8 is opened in the ANSI code page", "[FileSource]")
{
	const std::string path = "FileSourceTests_\xe9.bin";
	std::ofstream file(path, std::ios::binary);
	file << "ansi";
	file.close();
	REQUIRE(file.good());

	std::vector<uint8_t> content;
	{
		FileSource source(path);
		content = readAll(source, 100);
	}
	std::remove(path.c_str());
	CHECK(content == std::vector<uint8_t>{ 'a', 'n', 's', 'i' });
}
#else
TEST_CASE("A UTF-8 path is opened as it is", "[FileSource]")
{
	// "FileSourceTests_" and "hello" in Chinese
	const std::string path = "FileSourceTests_\xe4\xbd\xa0\xe5\xa5\xbd.bin";
	std::ofstream file(path, std::ios::binary);
	file << "utf-8";
	file.close();
	REQUIRE(file.good());

	std::vector<uint8_t> content;
	{
		FileSource source(path);
		content = readAll(source, 100);
	}
	std::remove(path.c_str());
	CHECK(content == std::vector<uint8_t>{ 'u', 't', 'f', '-', '8' });
}
#endif

// Only libstdc++ is known to report this; with libc++ a failed read looks like the end of the file
#if defined(__linux__) && defined(__GLIBCXX__)
TEST_CASE("A failed read throws, and isn't the end of the file", "[FileSource]")
{
	// The process's own memory: opening it succeeds, but reading it from address 0, which isn't mapped, fails
	FileSource source("/proc/self/mem");
	uint8_t byte = 0;
	CHECK_THROWS_AS(source.read(&byte, 1), PcapNgError);

	// The failure is final
	CHECK_THROWS_AS(source.read(&byte, 1), PcapNgError);
}
#endif
