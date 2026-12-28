#include "server.hpp"
#include <iostream>
#include <cstdlib>
int main() {
    int port = 8080;
    if (const char* p = std::getenv("PORT")) port = std::atoi(p);
    std::cout << "CyberPulse API starting on 0.0.0.0:" << port << std::endl;
    startServer(port);
    return 0;
}
