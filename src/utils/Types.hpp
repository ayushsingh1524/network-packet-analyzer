#pragma once

#include <string>
#include <cstdint>
#include <netinet/in.h>

enum class Protocol {
    UNKNOWN,
    TCP,
    UDP,
    ICMP,
    ARP
};

enum class Severity {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

struct PacketMetadata {
    Protocol protocol;
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t size;
    std::string timestamp;
    uint8_t tcp_flags;
};

struct ThreatAlert {
    std::string timestamp;
    std::string threat_type;
    std::string mitre_technique;
    std::string src_ip;
    std::string dst_ip;
    Protocol protocol;
    Severity severity;
    std::string description;
};

inline std::string ProtocolToString(Protocol p) {
    switch(p) {
        case Protocol::TCP: return "TCP";
        case Protocol::UDP: return "UDP";
        case Protocol::ICMP: return "ICMP";
        case Protocol::ARP: return "ARP";
        default: return "UNKNOWN";
    }
}

inline std::string SeverityToString(Severity s) {
    switch(s) {
        case Severity::LOW: return "LOW";
        case Severity::MEDIUM: return "MEDIUM";
        case Severity::HIGH: return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
        default: return "UNKNOWN";
    }
}
