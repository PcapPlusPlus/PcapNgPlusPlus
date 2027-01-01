#include "FileSource.h"

#include "pcapngpp/PcapNgError.h"

#ifdef _WIN32
#	include <windows.h>
#else
#	include <sys/stat.h>
#endif

namespace pcpp
{
	namespace pcapng
	{
		namespace internal
		{
			FileSource::FileSource(const std::string& path)
			{
#ifdef _WIN32
				// Windows takes a narrow path to be in the ANSI code page, so a UTF-8 one has to be converted to
				// UTF-16. The length of -1 means up to and including the terminating null
				const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, nullptr, 0);
				if (length > 0)
				{
					std::wstring widePath(static_cast<size_t>(length), L'\0');
					MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, &widePath[0], length);
					// Only the stream's buffer takes a wide path in both MSVC and MinGW
					m_Stream.rdbuf()->open(widePath.c_str(), std::ios::in | std::ios::binary);
				}
				else
				{
					// Not valid UTF-8: open it as legacy does, so every path that works there works here
					m_Stream.open(path, std::ios::binary);
				}
#else
				// Unlike on Windows, opening a directory succeeds here, and only reading it fails
				struct stat info;
				const bool isDirectory = stat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode);
				if (!isDirectory)
				{
					m_Stream.open(path, std::ios::binary);
				}
#endif

				if (!m_Stream.is_open())
				{
					throw PcapNgError("Can't open '" + path + "'");
				}
			}

			size_t FileSource::read(uint8_t* buffer, size_t size)
			{
				m_Stream.read(reinterpret_cast<char*>(buffer), static_cast<std::streamsize>(size));
				const auto count = static_cast<size_t>(m_Stream.gcount());

				// If some bytes were read before the failure, return them. The stream stays bad, so the next call
				// throws
				if (count == 0 && m_Stream.bad())
				{
					throw PcapNgError("Can't read from the file");
				}
				return count;
			}
		}  // namespace internal
	}  // namespace pcapng
}  // namespace pcpp
