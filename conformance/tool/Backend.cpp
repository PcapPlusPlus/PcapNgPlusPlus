#include "Backend.h"

#include "LegacyBackend.h"

#include <fstream>

namespace pcpp
{
	namespace conformance
	{
		std::unique_ptr<Backend> createBackend(const std::string& name)
		{
			if (name == "legacy")
			{
				return std::unique_ptr<Backend>(new LegacyBackend());
			}
			return nullptr;
		}

		std::vector<std::string> availableBackends()
		{
			return { "legacy" };
		}

		uint64_t fileSizeOnDisk(const std::string& path)
		{
			// Seeking in a new stream rather than asking the file system: Windows only updates a directory entry's size
			// when the writer closes the file
			std::ifstream file(path, std::ios::binary | std::ios::ate);
			return file ? static_cast<uint64_t>(file.tellg()) : 0;
		}
	}  // namespace conformance
}  // namespace pcpp
