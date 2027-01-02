#include "BlockReader.h"

#include "pcapngpp/PcapNgError.h"

#include "catch_amalgamated.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

using namespace pcpp::pcapng;
using namespace pcpp::pcapng::internal;

namespace
{
	/// Gives out bytes from memory, at most `maxRead` at a time. At the end, it can fail instead of ending
	class MemorySource : public ByteSource
	{
	public:
		explicit MemorySource(std::vector<uint8_t> data, size_t maxRead = SIZE_MAX, bool failAtEnd = false)
		    : m_Data(std::move(data)), m_MaxRead(maxRead), m_FailAtEnd(failAtEnd)
		{}

		size_t read(uint8_t* buffer, size_t size) override
		{
			const size_t count = std::min({ size, m_MaxRead, m_Data.size() - m_Position });
			if (count == 0 && m_FailAtEnd)
			{
				throw PcapNgError("MemorySource failed");
			}
			std::copy_n(m_Data.data() + m_Position, count, buffer);
			m_Position += count;
			return count;
		}

	private:
		std::vector<uint8_t> m_Data;
		size_t m_MaxRead;
		bool m_FailAtEnd;
		size_t m_Position = 0;
	};

	void appendUint32(std::vector<uint8_t>& data, uint32_t value)
	{
		uint8_t bytes[sizeof(value)];
		std::memcpy(bytes, &value, sizeof(value));
		data.insert(data.end(), bytes, bytes + sizeof(value));
	}

	void appendBlock(std::vector<uint8_t>& data, uint32_t type, const std::vector<uint8_t>& body)
	{
		const auto totalLength = static_cast<uint32_t>(body.size() + 12);
		appendUint32(data, type);
		appendUint32(data, totalLength);
		data.insert(data.end(), body.begin(), body.end());
		appendUint32(data, totalLength);
	}

	std::vector<uint8_t> bodyOf(const BlockView& block)
	{
		return std::vector<uint8_t>(block.body, block.body + block.bodySize);
	}
}  // namespace

TEST_CASE("Blocks are read one after the other, however the input is split", "[BlockReader]")
{
	// The third body is larger than the reader's buffer grows by at a time, and the last block is small again
	const std::vector<uint8_t> smallBlockData = { 1, 2, 3, 4, 5, 6, 7, 8 };
	std::vector<uint8_t> largeBlockData(3 * 1024 * 1024 + 4, 0xab);
	largeBlockData.back() = 0xcd;
	std::vector<uint8_t> sourceData;
	appendBlock(sourceData, 10, smallBlockData);
	appendBlock(sourceData, 11, {});
	appendBlock(sourceData, 12, largeBlockData);
	appendBlock(sourceData, 13, smallBlockData);

	const auto maxRead = GENERATE(as<size_t>{}, 1, 7, 4096, SIZE_MAX);
	MemorySource source(sourceData, maxRead);
	BlockReader reader(source);
	BlockView block;

	REQUIRE(reader.next(block));
	CHECK(block.type == 10);
	CHECK(bodyOf(block) == smallBlockData);

	REQUIRE(reader.next(block));
	CHECK(block.type == 11);
	CHECK(block.bodySize == 0);

	REQUIRE(reader.next(block));
	CHECK(block.type == 12);
	CHECK((bodyOf(block) == largeBlockData));  // in parentheses, so a failure doesn't print 3 MB

	REQUIRE(reader.next(block));
	CHECK(block.type == 13);
	CHECK(bodyOf(block) == smallBlockData);

	CHECK_FALSE(reader.next(block));
	CHECK_FALSE(reader.next(block));
}

TEST_CASE("An empty input has no blocks", "[BlockReader]")
{
	MemorySource source({});
	BlockReader reader(source);
	BlockView block;
	CHECK_FALSE(reader.next(block));
}

TEST_CASE("A block that's cut off anywhere is an error", "[BlockReader]")
{
	std::vector<uint8_t> sourceData;
	appendBlock(sourceData, 1, { 1, 2, 3, 4 });
	const auto size = GENERATE(range(1, 16));
	sourceData.resize(static_cast<size_t>(size));

	MemorySource source(sourceData);
	BlockReader reader(source);
	BlockView block;
	CHECK_THROWS_WITH(reader.next(block), "The file ends in the middle of a block");
}

TEST_CASE("A block length that's too short, or not a multiple of 4, is an error", "[BlockReader]")
{
	const auto length = GENERATE(as<uint32_t>{}, 0, 4, 8, 11, 13, 15, 0xffffffff);
	std::vector<uint8_t> sourceData;
	appendUint32(sourceData, 1);
	appendUint32(sourceData, length);
	sourceData.resize(100);

	MemorySource source(sourceData);
	BlockReader reader(source);
	BlockView block;
	CHECK_THROWS_WITH(reader.next(block), "Invalid block length: " + std::to_string(length));
}

TEST_CASE("A block length far larger than the input is an error", "[BlockReader]")
{
	std::vector<uint8_t> sourceData;
	appendUint32(sourceData, 1);
	appendUint32(sourceData, 0xfffffffc);
	sourceData.resize(100);

	MemorySource source(sourceData);
	BlockReader reader(source);
	BlockView block;
	CHECK_THROWS_WITH(reader.next(block), "The file ends in the middle of a block");
}

TEST_CASE("Different lengths at the start and the end of a block are an error", "[BlockReader]")
{
	std::vector<uint8_t> sourceData;
	appendUint32(sourceData, 1);
	appendUint32(sourceData, 16);
	appendUint32(sourceData, 0);
	appendUint32(sourceData, 20);

	MemorySource source(sourceData);
	BlockReader reader(source);
	BlockView block;
	CHECK_THROWS_WITH(reader.next(block), "The lengths at the start and the end of a block are different: 16 and 20");
}

TEST_CASE("A failed read between two blocks isn't the end of the input", "[BlockReader]")
{
	std::vector<uint8_t> sourceData;
	appendBlock(sourceData, 1, { 1, 2, 3, 4 });
	MemorySource source(sourceData, SIZE_MAX, true);
	BlockReader reader(source);
	BlockView block;
	REQUIRE(reader.next(block));
	CHECK_THROWS_WITH(reader.next(block), "MemorySource failed");
}
