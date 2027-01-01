#pragma once

#include "ByteSource.h"

#include <fstream>
#include <string>

namespace pcpp
{
	namespace pcapng
	{
		namespace internal
		{
			/// Reads an uncompressed file.
			///
			/// A failed read is reported only if the standard library's stream reports it. libc++ (macOS, FreeBSD,
			/// Android) doesn't: there, it looks like the end of the file.
			class FileSource : public ByteSource
			{
			public:
				/// Opens the file.
				/// @param[in] path The file's path, in UTF-8. On Windows, a path that isn't valid UTF-8 is taken to be
				/// in the ANSI code page
				/// @throws PcapNgError if the file can't be opened, or is a directory
				explicit FileSource(const std::string& path);

				size_t read(uint8_t* buffer, size_t size) override;

			private:
				std::ifstream m_Stream;
			};
		}  // namespace internal
	}  // namespace pcapng
}  // namespace pcpp
