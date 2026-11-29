#include "PeakMemory.h"

#ifdef _WIN32
#	include <windows.h>
// windows.h first: psapi.h needs its types
#	include <psapi.h>
#else
#	include <sys/resource.h>
#endif

namespace pcpp
{
	namespace bench
	{
		uint64_t peakResidentBytes()
		{
#ifdef _WIN32
			PROCESS_MEMORY_COUNTERS counters;
			if (!GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)))
			{
				return 0;
			}
			return static_cast<uint64_t>(counters.PeakWorkingSetSize);
#else
			struct rusage usage;
			if (getrusage(RUSAGE_SELF, &usage) != 0)
			{
				return 0;
			}
#	ifdef __APPLE__
			return static_cast<uint64_t>(usage.ru_maxrss);  // bytes on macOS
#	else
			return static_cast<uint64_t>(usage.ru_maxrss) * 1024;  // kilobytes on Linux and FreeBSD
#	endif
#endif
		}
	}  // namespace bench
}  // namespace pcpp
