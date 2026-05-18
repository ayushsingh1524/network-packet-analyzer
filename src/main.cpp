#include <iostream>
#include <csignal>
#include <atomic>
#include <thread>
#include <chrono>

#include "logging/Logger.hpp"
#include "threat_detection/ThreatDetectionEngine.hpp"
#include "packet_capture/PacketCaptureEngine.hpp"
#include "dashboard/Dashboard.hpp"

std::atomic<bool> global_running(true);

void signalHandler(int signum) {
    global_running = false;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <interface>" << std::endl;
        std::cerr << "Example: " << argv[0] << " lo" << std::endl;
        return 1;
    }

    std::string interface_name = argv[1];

    std::signal(SIGINT, signalHandler);
    std::signal(SIGTERM, signalHandler);

    // Initialize Logger
    Logger::getInstance().initialize("threat_alerts.json");

    // Initialize Engines
    ThreatDetectionEngine threat_engine;
    PacketCaptureEngine capture_engine(interface_name, threat_engine);
    Dashboard dashboard(capture_engine, threat_engine, interface_name);

    if (!capture_engine.start()) {
        std::cerr << "Failed to start packet capture on interface " << interface_name << std::endl;
        return 1;
    }

    dashboard.start();

    // Main loop waits for interrupt
    while (global_running) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    // Cleanup
    dashboard.stop();
    capture_engine.stop();

    return 0;
}
