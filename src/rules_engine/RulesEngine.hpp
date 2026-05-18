#pragma once

#include <string>
#include <unordered_map>

struct Rule {
    std::string type;
    int threshold;
    std::string severity;
};

class RulesEngine {
public:
    RulesEngine();
    void loadRules(const std::string& config_path); // Stub for YAML/JSON parsing if added later
    
    int getThreshold(const std::string& rule_type) const;
    std::string getSeverity(const std::string& rule_type) const;

private:
    std::unordered_map<std::string, Rule> rules;
};
