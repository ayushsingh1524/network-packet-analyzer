#pragma once

#include "../utils/Types.hpp"
#include "../rules_engine/RulesEngine.hpp"
#include "../mitre_mapping/MitreMapper.hpp"
#include "../logging/Logger.hpp"

#include <string>
#include <unordered_map>
#include <chrono>
#include <mutex>
#include <vector>
#include <queue>

class ThreatDetectionEngine {
public:
    ThreatDetectionEngine();
    void analyzePacket(const PacketMetadata& packet);
    
    std::vector<ThreatAlert> getRecentAlerts();
    int getTotalAlerts() const;

private:
    RulesEngine rules;
    MitreMapper mitre;
    
    std::mutex state_mutex;
    std::queue<ThreatAlert> recent_alerts;
    int total_alerts;

    // State tracking for detection
    struct TrackState {
        int count;
        std::chrono::steady_clock::time_point first_seen;
    };
    
    std::unordered_map<std::string, TrackState> syn_counts;
    std::unordered_map<std::string, TrackState> icmp_counts;
    std::unordered_map<std::string, std::unordered_map<uint16_t, bool>> port_scans;

    void triggerAlert(const std::string& threat_type, const PacketMetadata& packet);
    void cleanUpOldStates();
};
