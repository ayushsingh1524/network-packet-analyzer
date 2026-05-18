#pragma once

#include <string>
#include <atomic>
#include <pcap.h>
#include <thread>
#include "../threat_detection/ThreatDetectionEngine.hpp"

class PacketCaptureEngine {
public:
    PacketCaptureEngine(const std::string& interface_name, ThreatDetectionEngine& threat_engine);
    ~PacketCaptureEngine();

    bool start();
    void stop();
    
    int getPacketsCaptured() const;

private:
    std::string interface_name;
    ThreatDetectionEngine& threat_engine;
    
    pcap_t* pcap_handle;
    std::atomic<bool> is_running;
    std::atomic<int> packets_captured;
    std::thread capture_thread;

    void captureLoop();
    static void packetHandler(u_char* user_data, const struct pcap_pkthdr* pkthdr, const u_char* packet);
};
