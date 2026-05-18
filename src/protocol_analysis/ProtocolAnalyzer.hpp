#pragma once

#include "../utils/Types.hpp"
#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/ethernet.h>

class ProtocolAnalyzer {
public:
    static PacketMetadata parsePacket(const u_char* packet, uint32_t length);
private:
    static std::string ipToString(uint32_t ip);
};
