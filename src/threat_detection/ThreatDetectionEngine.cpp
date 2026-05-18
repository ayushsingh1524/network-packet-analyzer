#include "ThreatDetectionEngine.hpp"
#include <iostream>

ThreatDetectionEngine::ThreatDetectionEngine() : total_alerts(0) {}

void ThreatDetectionEngine::analyzePacket(const PacketMetadata& packet) {
    std::lock_guard<std::mutex> lock(state_mutex);
    auto now = std::chrono::steady_clock::now();

    // Port Scanning Detection (TCP)
    if (packet.protocol == Protocol::TCP && (packet.tcp_flags & 0x02)) { // SYN flag
        auto& scan_state = port_scans[packet.src_ip];
        scan_state[packet.dst_port] = true;
        if (scan_state.size() >= rules.getThreshold("port_scan")) {
            triggerAlert("PORT_SCAN", packet);
            scan_state.clear(); // Reset to avoid alert spam
        }
        
        // SYN Flood Detection
        auto& syn_state = syn_counts[packet.dst_ip];
        if (syn_state.count == 0) syn_state.first_seen = now;
        syn_state.count++;
        
        auto duration = std::chrono::duration_cast<std::chrono::seconds>(now - syn_state.first_seen).count();
        if (duration < 1 && syn_state.count >= rules.getThreshold("tcp_syn_flood")) {
            triggerAlert("SYN_FLOOD", packet);
            syn_state.count = 0;
        } else if (duration >= 1) {
            syn_state.count = 1;
            syn_state.first_seen = now;
        }
    }

    // ICMP Flood Detection
    if (packet.protocol == Protocol::ICMP) {
        auto& icmp_state = icmp_counts[packet.src_ip];
        if (icmp_state.count == 0) icmp_state.first_seen = now;
        icmp_state.count++;
        
        auto duration = std::chrono::duration_cast<std::chrono::seconds>(now - icmp_state.first_seen).count();
        if (duration < 1 && icmp_state.count >= rules.getThreshold("icmp_flood")) {
            triggerAlert("ICMP_FLOOD", packet);
            icmp_state.count = 0;
        } else if (duration >= 1) {
            icmp_state.count = 1;
            icmp_state.first_seen = now;
        }
    }
    
    // Packet Sniffing / Promiscuous ARP (simplified)
    if (packet.protocol == Protocol::ARP) {
        // Advanced ARP spoofing logic goes here
    }
}

void ThreatDetectionEngine::triggerAlert(const std::string& threat_type, const PacketMetadata& packet) {
    MitreTechnique t = mitre.getTechniqueForThreat(threat_type);
    
    Severity sev = Severity::LOW;
    std::string s_str = rules.getSeverity(threat_type);
    if (s_str == "HIGH") sev = Severity::HIGH;
    else if (s_str == "MEDIUM") sev = Severity::MEDIUM;
    else if (s_str == "CRITICAL") sev = Severity::CRITICAL;

    ThreatAlert alert = {
        packet.timestamp,
        threat_type,
        t.id,
        packet.src_ip,
        packet.dst_ip,
        packet.protocol,
        sev,
        t.name
    };

    recent_alerts.push(alert);
    if (recent_alerts.size() > 50) {
        recent_alerts.pop();
    }
    total_alerts++;
    
    Logger::getInstance().logAlert(alert);
}

std::vector<ThreatAlert> ThreatDetectionEngine::getRecentAlerts() {
    std::lock_guard<std::mutex> lock(state_mutex);
    std::vector<ThreatAlert> alerts;
    std::queue<ThreatAlert> copy = recent_alerts;
    while (!copy.empty()) {
        alerts.push_back(copy.front());
        copy.pop();
    }
    return alerts;
}

int ThreatDetectionEngine::getTotalAlerts() const {
    return total_alerts;
}
