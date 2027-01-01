#pragma once

#include <stdexcept>

namespace pcpp
{
	namespace pcapng
	{
		/// Thrown when a file can't be opened. what() says why.
		class PcapNgError : public std::runtime_error
		{
		public:
			using std::runtime_error::runtime_error;
		};
	}  // namespace pcapng
}  // namespace pcpp
