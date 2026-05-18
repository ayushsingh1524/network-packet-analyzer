#include "RulesEngine.hpp"

RulesEngine::RulesEngine() {
    // Default fallback rules
    rules["tcp_syn_flood"] = {"tcp_syn_flood", 100, "HIGH"};
    rules["icmp_flood"] = {"icmp_flood", 50, "MEDIUM"};
    rules["port_scan"] = {"port_scan", 20, "HIGH"};
}

void RulesEngine::loadRules(const std::string& config_path) {
    // In a full implementation, we would parse YAML/JSON here.
    // For this lightweight version, default hardcoded rules are used if file is absent.
}

int RulesEngine::getThreshold(const std::string& rule_type) const {
    auto it = rules.find(rule_type);
    if (it != rules.end()) {
        return it->second.threshold;
    }
    return 1000; // safe default
}

std::string RulesEngine::getSeverity(const std::string& rule_type) const {
    auto it = rules.find(rule_type);
    if (it != rules.end()) {
        return it->second.severity;
    }
    return "LOW";
}
