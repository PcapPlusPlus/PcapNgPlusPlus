// The legacy LightPcapNg backend for the benchmarks: the 11 ext functions, called the way PcapPlusPlus calls them.

#include "BenchBackend.h"

#include "light_pcapng_ext.h"

#include <cstring>

namespace pcpp
{
	namespace bench
	{
		namespace
		{
			struct HandleCloser
			{
				void operator()(light_pcapng_t* handle) const
				{
					light_pcapng_close(handle);
				}
			};
			using Handle = std::unique_ptr<light_pcapng_t, HandleCloser>;

			void writePackets(light_pcapng_t* handle, PacketStream& packets)
			{
				PacketView packet;
				while (packets.next(packet))
				{
					// As PcapNgFileWriterDevice::writePacket() fills it, without a comment
					light_packet_header header;
					std::memset(&header, 0, sizeof(header));
					header.captured_length = packet.length;
					header.original_length = packet.length;
					header.timestamp.tv_sec = static_cast<decltype(header.timestamp.tv_sec)>(packet.timestampSec);
					header.timestamp.tv_nsec = static_cast<decltype(header.timestamp.tv_nsec)>(packet.timestampNsec);
					header.data_link = packet.linkType;
					light_write_packet(handle, &header, packet.data);
				}
			}

			class LegacyBenchBackend : public BenchBackend
			{
			public:
				ReadStats read(const std::string& path, bool readAllInterfaces) override
				{
					ReadStats stats;
					Handle handle(light_pcapng_open_read(path.c_str(), readAllInterfaces ? LIGHT_TRUE : LIGHT_FALSE));
					if (!handle)
					{
						return stats;
					}
					light_packet_header header;
					const uint8_t* data = nullptr;
					while (light_get_next_packet(handle.get(), &header, &data))
					{
						++stats.packets;
						stats.bytes += header.captured_length;
						// Touch the data at both ends, as a consumer copying it would
						if (data != nullptr && header.captured_length > 0)
						{
							stats.checksum += data[0] + data[header.captured_length - 1] + header.data_link;
						}
					}
					return stats;
				}

				uint64_t write(const std::string& path, PacketStream& packets, int compressionLevel) override
				{
					light_pcapng_file_info* info = light_create_file_info("bench", "bench", "pcapng-bench", "");
					Handle handle(light_pcapng_open_write(path.c_str(), info, compressionLevel));
					if (!handle)
					{
						light_free_file_info(info);
						return 0;
					}
					writePackets(handle.get(), packets);
					return packets.packetCount();
				}

				uint64_t append(const std::string& path, PacketStream& packets) override
				{
					Handle handle(light_pcapng_open_append(path.c_str()));
					if (!handle)
					{
						return 0;
					}
					writePackets(handle.get(), packets);
					return packets.packetCount();
				}
			};
		}  // namespace

		std::unique_ptr<BenchBackend> createLegacyBenchBackend()
		{
			return std::unique_ptr<BenchBackend>(new LegacyBenchBackend());
		}
	}  // namespace bench
}  // namespace pcpp
