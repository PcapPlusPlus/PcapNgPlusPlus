#include "BenchBackend.h"

namespace pcpp
{
	namespace bench
	{
		std::unique_ptr<BenchBackend> createLegacyBenchBackend();

		PacketStream::PacketStream(uint32_t packetSize, uint64_t totalBytes)
		    : m_Buffer(packetSize), m_TotalBytes(totalBytes)
		{}

		bool PacketStream::next(PacketView& packet)
		{
			if (m_BytesProduced >= m_TotalBytes || m_Buffer.empty())
			{
				return false;
			}
			// Cheap, deterministic contents that change from packet to packet
			for (size_t i = 0; i < m_Buffer.size(); i += 64)
			{
				m_Buffer[i] = static_cast<uint8_t>(m_PacketCount + i);
			}
			packet.data = m_Buffer.data();
			packet.length = static_cast<uint32_t>(m_Buffer.size());
			packet.timestampSec = 1700000000 + static_cast<int64_t>(m_PacketCount / 1000);
			packet.timestampNsec = static_cast<int64_t>(m_PacketCount % 1000) * 1000000;
			packet.linkType = 1;
			m_BytesProduced += m_Buffer.size();
			++m_PacketCount;
			return true;
		}

		std::vector<std::pair<std::string, std::unique_ptr<BenchBackend>>> createBenchBackends()
		{
			std::vector<std::pair<std::string, std::unique_ptr<BenchBackend>>> backends;
			backends.emplace_back("legacy", createLegacyBenchBackend());
			backends.emplace_back("legacy-b", createLegacyBenchBackend());
			return backends;
		}
	}  // namespace bench
}  // namespace pcpp
