// pcapng-bench: speed and peak-memory benchmarks of the pcapng backends, through the thin benchmark path.
//
//   pcapng-bench generate --inputs <dir> --large-mb <n> --small-mb <n>
//   pcapng-bench list
//   pcapng-bench time --inputs <dir> [Google Benchmark flags]
//   pcapng-bench memory --inputs <dir> --benchmark <name> --backend <name> --size <large|small>
//
// bench/run_benchmarks.py drives these; see bench/README.md.

#include "BenchBackend.h"
#include "Inputs.h"
#include "PeakMemory.h"

#include <benchmark/benchmark.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

namespace
{
	using pcpp::bench::BenchBackend;
	using pcpp::bench::PacketStream;

	/// One benchmark: what it runs on a backend, given the inputs directory and the input size.
	struct Benchmark
	{
		std::string name;
		std::function<uint64_t(BenchBackend&, const std::string& inputs, const std::string& size)> run;
		// The bytes the run processes, for throughput
		std::function<uint64_t(const std::string& inputs, const std::string& size)> bytes;
	};

	std::string inputPath(const std::string& inputs, const std::string& size, const char* name)
	{
		return inputs + "/" + size + "/" + name;
	}

	std::string outputPath(const std::string& inputs, const std::string& name)
	{
		return inputs + "/out-" + name;
	}

	bool copyFile(const std::string& from, const std::string& to)
	{
		std::ifstream in(from, std::ios::binary);
		std::ofstream out(to, std::ios::binary);
		out << in.rdbuf();
		return static_cast<bool>(out);
	}

	uint64_t inputSize(const std::string& inputs, const std::string& size)
	{
		return pcpp::bench::inputBytes(inputs, size);
	}

	/// @param[in] divisor The input holds the input size divided by this (see Inputs.h).
	Benchmark readBenchmark(const std::string& name, const char* input, bool readAllInterfaces, uint64_t divisor = 1)
	{
		return { name,
			     [input, readAllInterfaces](BenchBackend& backend, const std::string& inputs, const std::string& size) {
			         return backend.read(inputPath(inputs, size, input), readAllInterfaces).checksum;
			     },
			     [divisor](const std::string& inputs, const std::string& size) {
			         return inputSize(inputs, size) / divisor;
			     } };
	}

	/// @param[in] divisor Writes the input size divided by this, for benchmarks too slow at full size.
	Benchmark writeBenchmark(const std::string& name, uint32_t packetSize, int compressionLevel, const char* extension,
	                         uint64_t divisor = 1)
	{
		return { name,
			     [name, packetSize, compressionLevel, extension,
			      divisor](BenchBackend& backend, const std::string& inputs, const std::string& size) {
			         PacketStream packets(packetSize, inputSize(inputs, size) / divisor);
			         const std::string path = outputPath(inputs, name) + extension;
			         uint64_t written = backend.write(path, packets, compressionLevel);
			         std::remove(path.c_str());
			         return written;
			     },
			     [divisor](const std::string& inputs, const std::string& size) {
			         return inputSize(inputs, size) / divisor;
			     } };
	}

	std::vector<Benchmark> allBenchmarks()
	{
		using namespace pcpp::bench;
		std::vector<Benchmark> benchmarks = {
			readBenchmark("read_small_packets", SmallPacketsInput, false),
			readBenchmark("read_jumbo_packets", JumboPacketsInput, false),
			readBenchmark("read_option_dense", OptionDenseInput, false, OptionDenseDivisor),
			readBenchmark("open_many_interfaces", ManyInterfacesInput, true),
			writeBenchmark("write_small_packets", SmallPacketSize, 0, ".pcapng"),
			writeBenchmark("write_jumbo_packets", JumboPacketSize, 0, ".pcapng"),
			// Appends a tenth of the input's size onto a copy of the small-packet input
			{ "append_small_packets",
             [](BenchBackend& backend, const std::string& inputs, const std::string& size) {
			      const std::string path = outputPath(inputs, "append.pcapng");
			      copyFile(inputPath(inputs, size, SmallPacketsInput), path);
			      PacketStream packets(SmallPacketSize, inputSize(inputs, size) / 10);
			      uint64_t written = backend.append(path, packets);
			      std::remove(path.c_str());
			      return written;
			  }, [](const std::string& inputs, const std::string& size) { return inputSize(inputs, size) / 10; } },
		};
#ifdef PCAPNGPP_HAS_ZSTD
		benchmarks.push_back(readBenchmark("read_zstd", ZstdInput, false));
		// Legacy maps level 10 to zstd's level 21, which takes about 30x longer than level 5 and several hundred MB of
		// memory, so it writes a 32nd of the input
		for (int level : { 1, 5, 10 })
		{
			benchmarks.push_back(writeBenchmark("write_zstd_" + std::to_string(level), SmallPacketSize, level,
			                                    ".pcapng.zst", level == 10 ? 32 : 1));
		}
#endif
		return benchmarks;
	}

	std::string option(int argc, char* argv[], const std::string& name)
	{
		for (int i = 2; i + 1 < argc; ++i)
		{
			if (argv[i] == name)
			{
				return argv[i + 1];
			}
		}
		return "";
	}

	int usage()
	{
		std::cerr << "usage: pcapng-bench generate --inputs <dir> --large-mb <n> --small-mb <n>\n"
		             "       pcapng-bench list\n"
		             "       pcapng-bench time --inputs <dir> [Google Benchmark flags]\n"
		             "       pcapng-bench memory --inputs <dir> --benchmark <name> --backend <name> --size <size>\n";
		return 2;
	}

	int runGenerate(int argc, char* argv[])
	{
		const std::string inputs = option(argc, argv, "--inputs");
		const std::string large = option(argc, argv, "--large-mb");
		const std::string small = option(argc, argv, "--small-mb");
		if (inputs.empty() || large.empty() || small.empty())
		{
			return usage();
		}
		const uint64_t mb = 1024 * 1024;
		return pcpp::bench::generateInputs(inputs, std::stoull(large) * mb, std::stoull(small) * mb) ? 0 : 1;
	}

	int runList()
	{
		std::cout << "[";
		const auto benchmarks = allBenchmarks();
		for (size_t i = 0; i < benchmarks.size(); ++i)
		{
			std::cout << (i ? ", " : "") << "\"" << benchmarks[i].name << "\"";
		}
		std::cout << "]\n";
		return 0;
	}

	/// Runs one benchmark once, in this process, and prints the process's peak memory as JSON.
	int runMemory(int argc, char* argv[])
	{
		const std::string inputs = option(argc, argv, "--inputs");
		const std::string name = option(argc, argv, "--benchmark");
		const std::string backendName = option(argc, argv, "--backend");
		const std::string size = option(argc, argv, "--size");
		if (inputs.empty() || name.empty() || backendName.empty() || size.empty())
		{
			return usage();
		}
		for (const auto& benchmark : allBenchmarks())
		{
			if (benchmark.name != name)
			{
				continue;
			}
			for (auto& backend : pcpp::bench::createBenchBackends())
			{
				if (backend.first == backendName)
				{
					const uint64_t result = benchmark.run(*backend.second, inputs, size);
					std::cout << "{\"peakBytes\": " << pcpp::bench::peakResidentBytes() << ", \"result\": " << result
					          << "}\n";
					return 0;
				}
			}
		}
		std::cerr << "error: unknown benchmark or backend\n";
		return 2;
	}

	int runTime(int argc, char* argv[])
	{
		const std::string inputs = option(argc, argv, "--inputs");
		if (inputs.empty())
		{
			return usage();
		}
		// Kept alive for the whole run: the registered lambdas use them
		static auto backends = pcpp::bench::createBenchBackends();
		static auto benchmarks = allBenchmarks();
		for (const auto& benchmark : benchmarks)
		{
			for (auto& backend : backends)
			{
				const Benchmark* b = &benchmark;
				BenchBackend* runner = backend.second.get();
				benchmark::RegisterBenchmark(
				    (benchmark.name + "/" + backend.first).c_str(),
				    [b, runner, inputs](benchmark::State& state) {
					    uint64_t result = 0;
					    for (auto _ : state)
					    {
						    result += b->run(*runner, inputs, "large");
					    }
					    benchmark::DoNotOptimize(result);
					    state.SetBytesProcessed(static_cast<int64_t>(state.iterations() * b->bytes(inputs, "large")));
				    })
				    ->Unit(benchmark::kMillisecond)
				    ->UseRealTime();
			}
		}
		// Google Benchmark sees the program name and the flags after "time --inputs <dir>"
		std::vector<char*> args = { argv[0] };
		for (int i = 2; i < argc; ++i)
		{
			if (std::string(argv[i]) == "--inputs")
			{
				++i;
				continue;
			}
			args.push_back(argv[i]);
		}
		int count = static_cast<int>(args.size());
		benchmark::Initialize(&count, args.data());
		if (benchmark::ReportUnrecognizedArguments(count, args.data()))
		{
			return 2;
		}
		benchmark::RunSpecifiedBenchmarks();
		benchmark::Shutdown();
		return 0;
	}
}  // namespace

int main(int argc, char* argv[])
{
	if (argc < 2)
	{
		return usage();
	}
	const std::string mode = argv[1];
	if (mode == "generate")
	{
		return runGenerate(argc, argv);
	}
	if (mode == "list")
	{
		return runList();
	}
	if (mode == "time")
	{
		return runTime(argc, argv);
	}
	if (mode == "memory")
	{
		return runMemory(argc, argv);
	}
	return usage();
}
