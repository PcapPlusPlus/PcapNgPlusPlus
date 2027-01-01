#pragma once

#include <cstddef>
#include <cstdint>

namespace pcpp
{
	namespace pcapng
	{
		namespace internal
		{
			/// Where a reader's bytes come from, such as a file. Bytes are read in order, from the start to the end.
			class ByteSource
			{
			public:
				ByteSource() = default;
				virtual ~ByteSource() = default;

				ByteSource(const ByteSource&) = delete;
				ByteSource& operator=(const ByteSource&) = delete;

				/// Reads the next bytes into the caller's buffer.
				/// @param[out] buffer Where to put them; must have room for @p size bytes
				/// @param[in] size How many bytes to read; more than 0
				/// @return How many were read, which can be fewer than @p size; 0 means the end of the input
				/// @throws PcapNgError if reading failed. Bytes read before the failure are returned first, and the
				/// next call throws
				virtual size_t read(uint8_t* buffer, size_t size) = 0;
			};
		}  // namespace internal
	}  // namespace pcapng
}  // namespace pcpp
