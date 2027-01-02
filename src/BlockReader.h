#pragma once

#include "ByteSource.h"

#include <vector>

namespace pcpp
{
	namespace pcapng
	{
		namespace internal
		{
			enum class ByteOrder
			{
				LittleEndian,
				BigEndian
			};

			/// Reads a number stored in the given byte order, whatever the host's own order is
			inline uint32_t readUint32(const uint8_t* bytes, ByteOrder byteOrder)
			{
				const uint32_t b0 = bytes[0];
				const uint32_t b1 = bytes[1];
				const uint32_t b2 = bytes[2];
				const uint32_t b3 = bytes[3];
				return byteOrder == ByteOrder::LittleEndian ? (b3 << 24) | (b2 << 16) | (b1 << 8) | b0
				                                            : (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
			}

			/// One block of a pcapng file, as BlockReader returns it
			struct BlockView
			{
				uint32_t type = 0;
				/// What's between the block's two length fields. Points into the reader's buffer, so it's valid until
				/// the reader's next call
				const uint8_t* body = nullptr;
				size_t bodySize = 0;
				/// The byte order of the numbers in the body
				ByteOrder byteOrder = ByteOrder::LittleEndian;
			};

			/// Splits the input into blocks, without interpreting them
			class BlockReader
			{
			public:
				/// @param[in] source Where to read from; must outlive the reader
				explicit BlockReader(ByteSource& source) : m_Source(source)
				{}

				/// Reads the next block.
				/// @param[out] block The block; unchanged if there isn't one
				/// @return False at the end of the input
				/// @throws PcapNgError if the block is damaged or cut off, or if reading failed. There's no way to find
				/// the next block after that, so don't call this again
				bool next(BlockView& block);

			private:
				// Returns less than `size` only at the end of the input
				size_t readFully(uint8_t* buffer, size_t size);
				void readBlockData(size_t totalLength);

				ByteSource& m_Source;
				// Set by each section header, and used for all the blocks until the next one
				ByteOrder m_ByteOrder = ByteOrder::LittleEndian;
				std::vector<uint8_t> m_BlockData;
			};
		}  // namespace internal
	}  // namespace pcapng
}  // namespace pcpp
