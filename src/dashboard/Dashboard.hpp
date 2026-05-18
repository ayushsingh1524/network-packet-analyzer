#pragma once

#include "../packet_capture/PacketCaptureEngine.hpp"
#include "../threat_detection/ThreatDetectionEngine.hpp"
#include <atomic>
#include <thread>
#include <string>

class Dashboard {
public:
    Dashboard(PacketCaptureEngine& capture_engine, ThreatDetectionEngine& threat_engine, const std::string& interface_name);
    ~Dashboard();

    void start();
    void stop();

private:
    PacketCaptureEngine& capture_engine;
    ThreatDetectionEngine& threat_engine;
    std::string interface_name;
    
    std::atomic<bool> is_running;
    std::thread render_thread;

    void renderLoop();
};
