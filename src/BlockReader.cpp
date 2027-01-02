#include "BlockReader.h"

#include "pcapngpp/PcapNgError.h"

#include <algorithm>
#include <cstring>
#include <string>

namespace pcpp
{
	namespace pcapng
	{
		namespace internal
		{
			// A block is its type, its total length, its body, and the total length again
			constexpr size_t LengthSize = sizeof(uint32_t);
			constexpr size_t HeaderSize = sizeof(uint32_t) + LengthSize;
			constexpr size_t MinBlockSize = HeaderSize + LengthSize;

			// How much the buffer grows by at a time
			constexpr size_t MaxReadSize = 1024 * 1024;

			bool BlockReader::next(BlockView& block)
			{
				uint8_t header[HeaderSize];
				const size_t headerBytes = readFully(header, HeaderSize);
				if (headerBytes == 0)
				{
					return false;
				}
				if (headerBytes < HeaderSize)
				{
					throw PcapNgError("The file ends in the middle of a block");
				}

				uint32_t type = 0;
				uint32_t totalLength = 0;
				std::memcpy(&type, header, sizeof(type));
				std::memcpy(&totalLength, header + sizeof(type), sizeof(totalLength));
				if (totalLength < MinBlockSize || totalLength % 4 != 0)
				{
					throw PcapNgError("Invalid block length: " + std::to_string(totalLength));
				}

				readBlockData(totalLength - HeaderSize);

				const size_t bodySize = totalLength - MinBlockSize;
				uint32_t trailingLength = 0;
				std::memcpy(&trailingLength, m_BlockData.data() + bodySize, sizeof(trailingLength));
				if (trailingLength != totalLength)
				{
					throw PcapNgError("The lengths at the start and the end of a block are different: " +
					                  std::to_string(totalLength) + " and " + std::to_string(trailingLength));
				}

				block.type = type;
				block.body = m_BlockData.data();
				block.bodySize = bodySize;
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

			void BlockReader::readBlockData(size_t size)
			{
				// The length can be garbage, up to 4 GB, so grow the buffer only as the data turns out to be there
				size_t total = 0;
				while (total < size)
				{
					const size_t chunkSize = std::min(size - total, MaxReadSize);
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
