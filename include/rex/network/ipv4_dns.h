#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <netinet/in.h>
#endif

namespace rex::network {
struct Ipv4DnsResult {
  int32_t status = 11001; // WSAHOST_NOT_FOUND, not a host errno.
  uint32_t count = 0;
  // Raw network-order bytes. Do not endian-swap these when copying into XNDNS.
  std::array<in_addr, 8> addresses{};
};

inline Ipv4DnsResult CollectIpv4Addresses(const addrinfo* list) {
  Ipv4DnsResult result;
  for (auto* entry = list; entry && result.count < result.addresses.size(); entry = entry->ai_next) {
    if (entry->ai_family != AF_INET || !entry->ai_addr ||
        entry->ai_addrlen < sizeof(sockaddr_in)) continue;
    in_addr address = reinterpret_cast<const sockaddr_in*>(entry->ai_addr)->sin_addr;
    bool duplicate = false;
    for (uint32_t i = 0; i < result.count; ++i)
      duplicate |= result.addresses[i].s_addr == address.s_addr;
    if (!duplicate) result.addresses[result.count++] = address;
  }
  if (result.count) result.status = 0;
  return result;
}

inline Ipv4DnsResult ResolveIpv4(const char* hostname) {
  Ipv4DnsResult failure;
  if (!hostname || !*hostname || std::strlen(hostname) > 253) {
    failure.status = 10022; // WSAEINVAL
    return failure;
  }
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* addresses = nullptr;
  int error = getaddrinfo(hostname, nullptr, &hints, &addresses);
  if (error) {
    if (error == EAI_AGAIN) failure.status = 11002; // WSATRY_AGAIN
    else if (error == EAI_MEMORY) failure.status = 10055; // WSAENOBUFS
    return failure;
  }
  auto result = CollectIpv4Addresses(addresses);
  freeaddrinfo(addresses);
  return result;
}
} // namespace rex::network
