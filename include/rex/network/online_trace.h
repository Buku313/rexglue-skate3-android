#pragma once
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <rex/cvar.h>
#include <rex/logging.h>
REXCVAR_DECLARE(bool, xnet_trace_calls);
namespace rex::network {
// Metadata only. Sample repeated polling per call/detail so startup polling
// cannot consume the trace before the player opens the original Online menu.
inline void TraceOnlineCall(const char* call, uint32_t detail = 0) {
  if (!REXCVAR_GET(xnet_trace_calls)) return;
  static std::mutex mutex;
  static std::map<std::pair<std::string, uint32_t>, uint64_t> counts;
  static uint32_t sequence = 0;
  std::lock_guard lock(mutex);
  const auto key = std::make_pair(std::string(call), detail);
  auto it = counts.find(key);
  if (it == counts.end()) {
    if (counts.size() >= 256) return;
    it = counts.emplace(key, 0).first;
  }
  const auto count = ++it->second;
  if (count > 8 && (count & (count - 1))) return;
  if (sequence < 4096)
    REXLOG_INFO("[online-trace] seq={} call={} detail={:08X} count={}",
                sequence++, call, detail, count);
}
}
