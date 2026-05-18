#pragma once

#include <string>
#include <fstream>
#include <mutex>
#include "../utils/Types.hpp"

class Logger {
public:
    static Logger& getInstance() {
        static Logger instance;
        return instance;
    }

    void initialize(const std::string& log_file_path);
    void logAlert(const ThreatAlert& alert);
    void logPacket(const PacketMetadata& packet);

private:
    Logger() = default;
    ~Logger();
    
    std::ofstream log_file;
    std::mutex log_mutex;
    
    std::string escapeJsonString(const std::string& input);
};
