#pragma once

#include <cstdint>
#include <string>

namespace pcpp
{
	namespace bench
	{
		// Input file names, written under <inputs>/large/ and <inputs>/small/
		constexpr const char* SmallPacketsInput = "small_packets.pcapng";      // 64-byte packets
		constexpr const char* JumboPacketsInput = "jumbo_packets.pcapng";      // 9000-byte packets
		constexpr const char* OptionDenseInput = "option_dense.pcapng";        // 64-byte packets, 20 options each
		constexpr const char* ManyInterfacesInput = "many_interfaces.pcapng";  // 32 IDBs, packets on all of them
		constexpr const char* ZstdInput = "small_packets.pcapng.zst";          // the small packets, zstd level 5

		constexpr uint32_t SmallPacketSize = 64;
		// The option-dense input holds a quarter of the packet data: 20 options per packet make its file about 5x
		// larger
		constexpr uint64_t OptionDenseDivisor = 4;
		constexpr uint32_t JumboPacketSize = 9000;

		/// Writes every input, sized to about @p largeBytes and @p smallBytes of packet data, under
		/// `<directory>/large/` and `<directory>/small/`, plus `<directory>/inputs.json` with the sizes. The zstd input
		/// is written only when the build has zstd. Returns false, with a message on stderr, if a file can't be
		/// written.
		bool generateInputs(const std::string& directory, uint64_t largeBytes, uint64_t smallBytes);

		/// The packet-data size an inputs directory was generated with, for "large" or "small".
		uint64_t inputBytes(const std::string& directory, const std::string& size);
	}  // namespace bench
}  // namespace pcpp
