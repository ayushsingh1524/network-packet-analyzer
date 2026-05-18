#include "ProtocolAnalyzer.hpp"
#include <arpa/inet.h>
#include <chrono>
#include <iomanip>
#include <sstream>

std::string ProtocolAnalyzer::ipToString(uint32_t ip) {
    struct in_addr ip_addr;
    ip_addr.s_addr = ip;
    return std::string(inet_ntoa(ip_addr));
}

PacketMetadata ProtocolAnalyzer::parsePacket(const u_char* packet, uint32_t length) {
    PacketMetadata meta;
    meta.protocol = Protocol::UNKNOWN;
    meta.size = length;
    meta.src_port = 0;
    meta.dst_port = 0;
    meta.tcp_flags = 0;

    auto now = std::chrono::system_clock::now();
    auto in_time_t = std::chrono::system_clock::to_time_t(now);
    std::stringstream ss;
    ss << std::put_time(std::localtime(&in_time_t), "%Y-%m-%dT%H:%M:%S");
    meta.timestamp = ss.str();

    if (length < sizeof(struct ether_header)) return meta;

    struct ether_header* eth = (struct ether_header*)packet;
    
    if (ntohs(eth->ether_type) == ETHERTYPE_ARP) {
        meta.protocol = Protocol::ARP;
        return meta;
    }
    
    if (ntohs(eth->ether_type) == ETHERTYPE_IP) {
        if (length < sizeof(struct ether_header) + sizeof(struct ip)) return meta;
        
        struct ip* iph = (struct ip*)(packet + sizeof(struct ether_header));
        meta.src_ip = ipToString(iph->ip_src.s_addr);
        meta.dst_ip = ipToString(iph->ip_dst.s_addr);
        
        uint32_t ip_hdr_len = iph->ip_hl * 4;
        
        if (iph->ip_p == IPPROTO_TCP) {
            meta.protocol = Protocol::TCP;
            if (length >= sizeof(struct ether_header) + ip_hdr_len + sizeof(struct tcphdr)) {
                struct tcphdr* tcph = (struct tcphdr*)(packet + sizeof(struct ether_header) + ip_hdr_len);
                meta.src_port = ntohs(tcph->th_sport);
                meta.dst_port = ntohs(tcph->th_dport);
                meta.tcp_flags = tcph->th_flags;
            }
        } else if (iph->ip_p == IPPROTO_UDP) {
            meta.protocol = Protocol::UDP;
            if (length >= sizeof(struct ether_header) + ip_hdr_len + sizeof(struct udphdr)) {
                struct udphdr* udph = (struct udphdr*)(packet + sizeof(struct ether_header) + ip_hdr_len);
                meta.src_port = ntohs(udph->uh_sport);
                meta.dst_port = ntohs(udph->uh_dport);
            }
        } else if (iph->ip_p == IPPROTO_ICMP) {
            meta.protocol = Protocol::ICMP;
        }
    }
    
    return meta;
}
