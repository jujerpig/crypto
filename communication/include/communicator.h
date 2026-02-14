#pragma once

#include <vector>
#include <stdint.h>
#include <string>
#include <sys/socket.h>
using EndPoint = struct Endpoint;

class Communicator {
    public:
        const EndPoint& Connect(const std::string &ip);
        int Send(const EndPoint &endPoint, uint8_t *buffer, uint32_t bufLen);
        int Recv(const EndPoint &endPoint, uint8_t *buffer, uint32_t *bufLen);
        int AsynSend(const EndPoint &endPoint, uint8_t *buffer, uint32_t bufLen);
        int AsynRecv(const EndPoint &endPoint, uint8_t *buffer, uint32_t *bufLen);
};
