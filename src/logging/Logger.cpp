#include "Logger.hpp"
#include <iostream>
#include <sstream>

void Logger::initialize(const std::string& log_file_path) {
    std::lock_guard<std::mutex> lock(log_mutex);
    if (log_file.is_open()) {
        log_file.close();
    }
    log_file.open(log_file_path, std::ios::app);
}

Logger::~Logger() {
    if (log_file.is_open()) {
        log_file.close();
    }
}

std::string Logger::escapeJsonString(const std::string& input) {
    std::ostringstream ss;
    for (auto c : input) {
        if (c == '"' || c == '\\' || ('\x00' <= c && c <= '\x1f')) {
            ss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << (int)c;
        } else {
            ss << c;
        }
    }
    return ss.str();
}

void Logger::logAlert(const ThreatAlert& alert) {
    std::lock_guard<std::mutex> lock(log_mutex);
    if (!log_file.is_open()) return;

    log_file << "{"
             << "\"timestamp\":\"" << alert.timestamp << "\","
             << "\"threat\":\"" << alert.threat_type << "\","
             << "\"technique\":\"" << alert.mitre_technique << "\","
             << "\"source_ip\":\"" << alert.src_ip << "\","
             << "\"protocol\":\"" << ProtocolToString(alert.protocol) << "\","
             << "\"severity\":\"" << SeverityToString(alert.severity) << "\""
             << "}\n";
    log_file.flush();
}

void Logger::logPacket(const PacketMetadata& packet) {
    // Optional: Log raw packets if needed
}
