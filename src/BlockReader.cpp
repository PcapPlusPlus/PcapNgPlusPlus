#include "BlockReader.h"

#include "pcapngpp/PcapNgError.h"

#include <algorithm>
#include <string>

namespace pcpp
{
	namespace pcapng
	{
		namespace internal
		{
			// A block is its type, its total length, its body, and the total length again
			constexpr size_t LengthOffset = 4;
			constexpr size_t BodyOffset = 8;
			constexpr size_t TrailingLengthSize = 4;
			constexpr size_t MinBlockSize = BodyOffset + TrailingLengthSize;

			// The type of a Section Header Block, which starts each section. It reads the same in both byte orders
			constexpr uint32_t SectionHeaderType = 0x0A0D0D0A;
			// Every section header has this number, written in the section's byte order
			constexpr uint32_t ByteOrderMagic = 0x1A2B3C4D;

			// How much the buffer grows by at a time
			constexpr size_t MaxReadSize = 1024 * 1024;

			bool BlockReader::next(BlockView& block)
			{
				m_BlockData.resize(std::max(m_BlockData.size(), MinBlockSize));
				const size_t count = readFully(m_BlockData.data(), MinBlockSize);
				if (count == 0)
				{
					return false;
				}
				if (count < MinBlockSize)
				{
					throw PcapNgError("The file ends in the middle of a block");
				}

				// A section header's body starts with a magic number that gives the section's byte order. Its length
				// comes earlier, but can't be read without it. Like legacy, accept a wrong magic as little-endian
				if (readUint32(m_BlockData.data(), ByteOrder::LittleEndian) == SectionHeaderType)
				{
					const uint32_t magic = readUint32(m_BlockData.data() + BodyOffset, ByteOrder::BigEndian);
					m_ByteOrder = magic == ByteOrderMagic ? ByteOrder::BigEndian : ByteOrder::LittleEndian;
				}

				const uint32_t type = readUint32(m_BlockData.data(), m_ByteOrder);
				const uint32_t totalLength = readUint32(m_BlockData.data() + LengthOffset, m_ByteOrder);
				if (totalLength < MinBlockSize || totalLength % 4 != 0)
				{
					throw PcapNgError("Invalid block length: " + std::to_string(totalLength));
				}

				readBlockData(totalLength);

				const uint32_t trailingLength =
				    readUint32(m_BlockData.data() + totalLength - TrailingLengthSize, m_ByteOrder);
				if (trailingLength != totalLength)
				{
					throw PcapNgError("The lengths at the start and the end of a block are different: " +
					                  std::to_string(totalLength) + " and " + std::to_string(trailingLength));
				}

				block.type = type;
				block.body = m_BlockData.data() + BodyOffset;
				block.bodySize = totalLength - MinBlockSize;
				block.byteOrder = m_ByteOrder;
				return true;
			}

			size_t BlockReader::readFully(uint8_t* buffer, size_t size)
			{
				size_t total = 0;
				while (total < size)
				{
					const size_t count = m_Source.read(buffer + total, size - total);
					if (count == 0)
					{
						break;
					}
					total += count;
				}
				return total;
			}

			void BlockReader::readBlockData(size_t totalLength)
			{
				// The length can be garbage, up to 4 GB, so grow the buffer only as the data turns out to be there
				size_t total = MinBlockSize;
				while (total < totalLength)
				{
					const size_t chunkSize = std::min(totalLength - total, MaxReadSize);
					if (m_BlockData.size() < total + chunkSize)
					{
						m_BlockData.resize(total + chunkSize);
					}
					if (readFully(m_BlockData.data() + total, chunkSize) < chunkSize)
					{
						throw PcapNgError("The file ends in the middle of a block");
					}
					total += chunkSize;
				}
			}
		}  // namespace internal
	}  // namespace pcapng
}  // namespace pcpp
