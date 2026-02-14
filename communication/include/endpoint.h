#pragma once

#include <string.h>
#include "communicator.h"

class EndPoint {
    public:
        EndPoint(Communicator &comm, std::string name, std::string localIp, int port): mPort(port), mIp(localIp), mCommunicator(comm){};
        int SendData();
    private:
        int mPort;
        std::string mIp;
        Communicator &mCommunicator;
};