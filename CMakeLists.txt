cmake_minimum_required(VERSION 3.10)
project(network-packet-analyzer VERSION 1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED True)

# Add dependencies
find_package(Threads REQUIRED)

# We need libpcap and ncurses
find_library(PCAP_LIBRARY pcap REQUIRED)
find_library(NCURSES_LIBRARY ncurses REQUIRED)

# Include directories
include_directories(src)

# Source files
file(GLOB_RECURSE SOURCES "src/*.cpp")

# Executable
add_executable(${PROJECT_NAME} ${SOURCES})

# Link libraries
target_link_libraries(${PROJECT_NAME} 
    Threads::Threads 
    ${PCAP_LIBRARY} 
    ${NCURSES_LIBRARY}
)
