#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

/// @file
/// The thin benchmark path: what each backend must do, without the conformance dump, which would dominate the
/// timing.

namespace pcpp
{
	namespace bench
	{
		/// One packet to write. `data` points into the stream's buffer and stays valid until the next call to next().
		struct PacketView
		{
			const uint8_t* data = nullptr;
			uint32_t length = 0;
			int64_t timestampSec = 0;
			int64_t timestampNsec = 0;
			uint16_t linkType = 1;
		};

		/// Deterministic packets of a fixed size, generated on the fly into one reused buffer, so writing doesn't
		/// hold the whole input in memory.
		class PacketStream
		{
		public:
			/// @param[in] packetSize Bytes per packet.
			/// @param[in] totalBytes Packets are produced until their data adds up to at least this many bytes.
			PacketStream(uint32_t packetSize, uint64_t totalBytes);

			/// Fills @p packet with the next packet; false when the stream is done.
			bool next(PacketView& packet);

			uint64_t packetCount() const
			{
				return m_PacketCount;
			}

		private:
			std::vector<uint8_t> m_Buffer;
			uint64_t m_TotalBytes;
			uint64_t m_BytesProduced = 0;
			uint64_t m_PacketCount = 0;
		};

		/// What a read touched, so the compiler can't drop the work.
		struct ReadStats
		{
			uint64_t packets = 0;
			uint64_t bytes = 0;
			uint64_t checksum = 0;
		};

		/// A pcapng implementation, as the benchmarks drive it.
		class BenchBackend
		{
		public:
			virtual ~BenchBackend() = default;

			/// Opens @p path, reads every packet, touching its lengths and data, and closes it.
			virtual ReadStats read(const std::string& path, bool readAllInterfaces) = 0;

			/// Creates @p path and writes every packet of @p packets, with the given compression level.
			/// @return The number of packets written.
			virtual uint64_t write(const std::string& path, PacketStream& packets, int compressionLevel) = 0;

			/// Opens the existing @p path for appending and writes every packet of @p packets.
			/// @return The number of packets written.
			virtual uint64_t append(const std::string& path, PacketStream& packets) = 0;
		};

		/// The backends to benchmark, by name. "legacy-b" is a second, identical legacy backend, so that comparing it
		/// with "legacy" measures the runner's noise.
		std::vector<std::pair<std::string, std::unique_ptr<BenchBackend>>> createBenchBackends();
	}  // namespace bench
}  // namespace pcpp
