#pragma once

#include <string>
#include <unordered_map>

struct MitreTechnique {
    std::string id;
    std::string name;
};

class MitreMapper {
public:
    MitreMapper();
    MitreTechnique getTechniqueForThreat(const std::string& threat_type) const;

private:
    std::unordered_map<std::string, MitreTechnique> mapping;
};
