#include "MitreMapper.hpp"

MitreMapper::MitreMapper() {
    mapping["PORT_SCAN"] = {"T1046", "Network Service Scanning"};
    mapping["SYN_FLOOD"] = {"T1498", "Network Denial of Service"};
    mapping["PACKET_SNIFFING"] = {"T1040", "Network Sniffing"};
    mapping["ARP_SPOOFING"] = {"T1557", "Adversary-in-the-Middle"};
    mapping["ICMP_FLOOD"] = {"T1498", "Network Denial of Service"};
}

MitreTechnique MitreMapper::getTechniqueForThreat(const std::string& threat_type) const {
    auto it = mapping.find(threat_type);
    if (it != mapping.end()) {
        return it->second;
    }
    return {"UNKNOWN", "Unknown Technique"};
}
