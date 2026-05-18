#include "Dashboard.hpp"
#include <ncurses.h>
#include <unistd.h>

Dashboard::Dashboard(PacketCaptureEngine& capture_engine, ThreatDetectionEngine& threat_engine, const std::string& interface_name)
    : capture_engine(capture_engine), threat_engine(threat_engine), interface_name(interface_name), is_running(false) {
}

Dashboard::~Dashboard() {
    stop();
}

void Dashboard::start() {
    is_running = true;
    render_thread = std::thread(&Dashboard::renderLoop, this);
}

void Dashboard::stop() {
    if (is_running) {
        is_running = false;
        if (render_thread.joinable()) {
            render_thread.join();
        }
    }
}

void Dashboard::renderLoop() {
    initscr();
    cbreak();
    noecho();
    nodelay(stdscr, TRUE);
    curs_set(0);
    
    start_color();
    init_pair(1, COLOR_WHITE, COLOR_BLACK);
    init_pair(2, COLOR_RED, COLOR_BLACK);    // HIGH/CRITICAL
    init_pair(3, COLOR_YELLOW, COLOR_BLACK); // MEDIUM
    init_pair(4, COLOR_GREEN, COLOR_BLACK);  // LOW

    while (is_running) {
        clear();
        
        attron(A_BOLD | COLOR_PAIR(1));
        mvprintw(0, 0, "==================================================");
        mvprintw(1, 0, "          NETWORK THREAT MONITOR                  ");
        mvprintw(2, 0, "==================================================");
        attroff(A_BOLD | COLOR_PAIR(1));

        mvprintw(4, 0, "Interface: %s", interface_name.c_str());
        mvprintw(5, 0, "Packets Captured: %d", capture_engine.getPacketsCaptured());
        mvprintw(6, 0, "Threat Alerts: %d", threat_engine.getTotalAlerts());
        
        mvprintw(8, 0, "Recent Alerts:");
        
        auto alerts = threat_engine.getRecentAlerts();
        int row = 10;
        
        // Print alerts in reverse order (newest first) up to 10
        int count = 0;
        for (auto it = alerts.rbegin(); it != alerts.rend() && count < 10; ++it, ++count) {
            int color_pair = 1;
            if (it->severity == Severity::HIGH || it->severity == Severity::CRITICAL) color_pair = 2;
            else if (it->severity == Severity::MEDIUM) color_pair = 3;
            else color_pair = 4;
            
            attron(COLOR_PAIR(color_pair));
            mvprintw(row++, 0, "[%s] %s Detected", it->mitre_technique.c_str(), it->threat_type.c_str());
            mvprintw(row++, 0, "SRC: %s", it->src_ip.c_str());
            mvprintw(row++, 0, "PROTO: %s", ProtocolToString(it->protocol).c_str());
            mvprintw(row++, 0, "SEVERITY: %s", SeverityToString(it->severity).c_str());
            attroff(COLOR_PAIR(color_pair));
            row++;
        }
        
        refresh();
        usleep(500000); // update every 500ms
        
        int ch = getch();
        if (ch == 'q' || ch == 'Q') {
            is_running = false; // signals program to exit if managed externally, but we will handle signals in main
        }
    }
    
    endwin();
}
