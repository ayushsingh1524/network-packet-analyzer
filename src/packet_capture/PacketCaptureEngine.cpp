#include "PacketCaptureEngine.hpp"
#include "../protocol_analysis/ProtocolAnalyzer.hpp"
#include <iostream>

PacketCaptureEngine::PacketCaptureEngine(const std::string& interface_name, ThreatDetectionEngine& threat_engine)
    : interface_name(interface_name), threat_engine(threat_engine), pcap_handle(nullptr), is_running(false), packets_captured(0) {
}

PacketCaptureEngine::~PacketCaptureEngine() {
    stop();
}

bool PacketCaptureEngine::start() {
    char errbuf[PCAP_ERRBUF_SIZE];
    
    pcap_handle = pcap_open_live(interface_name.c_str(), BUFSIZ, 1, 1000, errbuf); // Promiscuous mode, 1000ms timeout
    if (pcap_handle == nullptr) {
        std::cerr << "Could not open device " << interface_name << ": " << errbuf << std::endl;
        return false;
    }

    is_running = true;
    capture_thread = std::thread(&PacketCaptureEngine::captureLoop, this);
    return true;
}

void PacketCaptureEngine::stop() {
    if (is_running) {
        is_running = false;
        if (pcap_handle) {
            pcap_breakloop(pcap_handle);
        }
        if (capture_thread.joinable()) {
            capture_thread.join();
        }
        if (pcap_handle) {
            pcap_close(pcap_handle);
            pcap_handle = nullptr;
        }
    }
}

void PacketCaptureEngine::captureLoop() {
    while (is_running) {
        pcap_dispatch(pcap_handle, 10, packetHandler, reinterpret_cast<u_char*>(this));
    }
}

void PacketCaptureEngine::packetHandler(u_char* user_data, const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    PacketCaptureEngine* engine = reinterpret_cast<PacketCaptureEngine*>(user_data);
    engine->packets_captured++;

    PacketMetadata meta = ProtocolAnalyzer::parsePacket(packet, pkthdr->len);
    if (meta.protocol != Protocol::UNKNOWN) {
        engine->threat_engine.analyzePacket(meta);
    }
}

int PacketCaptureEngine::getPacketsCaptured() const {
    return packets_captured.load();
}
