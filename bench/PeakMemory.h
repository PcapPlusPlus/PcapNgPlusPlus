#pragma once

#include <cstdint>

namespace pcpp
{
	namespace bench
	{
		/// The process's peak resident memory so far, in bytes, as the OS reports it: getrusage() on Linux, macOS
		/// and FreeBSD, GetProcessMemoryInfo() on Windows. Returns 0 if the OS doesn't report it.
		uint64_t peakResidentBytes();
	}  // namespace bench
}  // namespace pcpp
