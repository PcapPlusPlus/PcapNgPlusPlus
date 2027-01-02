#pragma once

#include "ByteSource.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace pcpp
{
	namespace pcapng
	{
		namespace internal
		{
			/// One block of a pcapng file, as BlockReader returns it
			struct BlockView
			{
				uint32_t type = 0;
				/// What's between the block's two length fields. Points into the reader's buffer, so it's valid until
				/// the reader's next call
				const uint8_t* body = nullptr;
				size_t bodySize = 0;
			};

			/// Splits the input into blocks, without interpreting them. Reads only files in the host's byte order.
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
				void readBlockData(size_t size);

				ByteSource& m_Source;
				std::vector<uint8_t> m_BlockData;
			};
		}  // namespace internal
	}  // namespace pcapng
}  // namespace pcpp
