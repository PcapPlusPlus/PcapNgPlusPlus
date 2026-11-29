#include "Inputs.h"

#include "BenchBackend.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>

#ifdef _WIN32
#	include <direct.h>
#else
#	include <sys/stat.h>
#endif

namespace pcpp
{
	namespace bench
	{
		namespace
		{
			/// Writes little-endian pcapng blocks. Every benchmark platform is little-endian.
			class RawWriter
			{
			public:
				explicit RawWriter(const std::string& path) : m_File(path, std::ios::binary)
				{}

				bool ok() const
				{
					return static_cast<bool>(m_File);
				}

				void shb()
				{
					std::vector<uint8_t> body;
					put32(body, 0x1A2B3C4D);
					put16(body, 1);
					put16(body, 0);
					put32(body, 0xFFFFFFFF);  // section length -1
					put32(body, 0xFFFFFFFF);
					block(0x0A0D0D0A, body, {});
				}

				void idb(uint16_t linkType)
				{
					std::vector<uint8_t> body;
					put16(body, linkType);
					put16(body, 0);
					put32(body, 0);
					block(1, body, { option(9, std::vector<uint8_t>{ 9 }) });  // if_tsresol 9: nanoseconds
				}

				void epb(uint32_t interfaceId, uint64_t timestamp, const PacketView& packet,
				         const std::vector<std::vector<uint8_t>>& options)
				{
					std::vector<uint8_t> body;
					put32(body, interfaceId);
					put32(body, static_cast<uint32_t>(timestamp >> 32));
					put32(body, static_cast<uint32_t>(timestamp));
					put32(body, packet.length);
					put32(body, packet.length);
					body.insert(body.end(), packet.data, packet.data + packet.length);
					pad(body);
					block(6, body, options);
				}

				static std::vector<uint8_t> option(uint16_t code, const std::vector<uint8_t>& value)
				{
					std::vector<uint8_t> out;
					put16(out, code);
					put16(out, static_cast<uint16_t>(value.size()));
					out.insert(out.end(), value.begin(), value.end());
					pad(out);
					return out;
				}

			private:
				void block(uint32_t type, std::vector<uint8_t> body, const std::vector<std::vector<uint8_t>>& options)
				{
					for (const auto& option : options)
					{
						body.insert(body.end(), option.begin(), option.end());
					}
					if (!options.empty())
					{
						put32(body, 0);  // opt_endofopt
					}
					std::vector<uint8_t> out;
					const uint32_t length = static_cast<uint32_t>(12 + body.size());
					put32(out, type);
					put32(out, length);
					out.insert(out.end(), body.begin(), body.end());
					put32(out, length);
					m_File.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
				}

				static void put16(std::vector<uint8_t>& out, uint16_t value)
				{
					out.push_back(static_cast<uint8_t>(value));
					out.push_back(static_cast<uint8_t>(value >> 8));
				}

				static void put32(std::vector<uint8_t>& out, uint32_t value)
				{
					for (int shift = 0; shift < 32; shift += 8)
					{
						out.push_back(static_cast<uint8_t>(value >> shift));
					}
				}

				static void pad(std::vector<uint8_t>& out)
				{
					while (out.size() % 4 != 0)
					{
						out.push_back(0);
					}
				}

				std::ofstream m_File;
			};

			uint64_t timestampOf(const PacketView& packet)
			{
				return static_cast<uint64_t>(packet.timestampSec) * 1000000000ULL +
				       static_cast<uint64_t>(packet.timestampNsec);
			}

			bool writeRaw(const std::string& path, uint32_t packetSize, uint64_t bytes, uint32_t interfaces,
			              uint32_t optionsPerPacket)
			{
				RawWriter writer(path);
				writer.shb();
				for (uint32_t i = 0; i < interfaces; ++i)
				{
					writer.idb(1);
				}
				// Custom options (code 2989): the example Private Enterprise Number 32473, then 4 bytes
				std::vector<std::vector<uint8_t>> options;
				for (uint32_t i = 0; i < optionsPerPacket; ++i)
				{
					options.push_back(RawWriter::option(
					    2989, { 0xD9, 0x7E, 0, 0, static_cast<uint8_t>(i), 1, 2, 3 }));  // 32473 = 0x7ED9
				}
				PacketStream packets(packetSize, bytes);
				PacketView packet;
				uint64_t index = 0;
				while (packets.next(packet))
				{
					writer.epb(static_cast<uint32_t>(index++ % interfaces), timestampOf(packet), packet, options);
				}
				return writer.ok();
			}

			bool generateSize(const std::string& directory, uint64_t bytes)
			{
				bool ok =
				    writeRaw(directory + "/" + SmallPacketsInput, SmallPacketSize, bytes, 1, 0) &&
				    writeRaw(directory + "/" + JumboPacketsInput, JumboPacketSize, bytes, 1, 0) &&
				    writeRaw(directory + "/" + OptionDenseInput, SmallPacketSize, bytes / OptionDenseDivisor, 1, 20) &&
				    writeRaw(directory + "/" + ManyInterfacesInput, SmallPacketSize, bytes, 32, 0);
#ifdef PCAPNGPP_HAS_ZSTD
				if (ok)
				{
					// Compressed with legacy's writer, as PcapPlusPlus would write it; it's only the input
					PacketStream packets(SmallPacketSize, bytes);
					auto backends = createBenchBackends();
					ok = backends.front().second->write(directory + "/" + ZstdInput, packets, 5) > 0;
				}
#endif
				return ok;
			}

			/// Creates a directory; succeeds if it already exists.
			bool makeDirectory(const std::string& path)
			{
#ifdef _WIN32
				return _mkdir(path.c_str()) == 0 || errno == EEXIST;
#else
				return mkdir(path.c_str(), 0755) == 0 || errno == EEXIST;
#endif
			}
		}  // namespace

		bool generateInputs(const std::string& directory, uint64_t largeBytes, uint64_t smallBytes)
		{
			for (const char* size : { "large", "small" })
			{
				const std::string path = directory + "/" + size;
				if (!makeDirectory(directory) || !makeDirectory(path) ||
				    !generateSize(path, std::string(size) == "large" ? largeBytes : smallBytes))
				{
					std::cerr << "error: could not write the inputs in " << path << "\n";
					return false;
				}
			}
			std::ofstream manifest(directory + "/inputs.json");
			manifest << "{\"large\": " << largeBytes << ", \"small\": " << smallBytes << "}\n";
			return static_cast<bool>(manifest);
		}

		uint64_t inputBytes(const std::string& directory, const std::string& size)
		{
			std::ifstream manifest(directory + "/inputs.json");
			std::stringstream text;
			text << manifest.rdbuf();
			const std::string json = text.str();
			const std::string key = "\"" + size + "\": ";
			const size_t at = json.find(key);
			return at == std::string::npos ? 0 : std::stoull(json.substr(at + key.size()));
		}
	}  // namespace bench
}  // namespace pcpp
