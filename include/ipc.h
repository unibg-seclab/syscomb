#ifndef IPC_H
#define IPC_H

#define SERVER_RUNTIME_FOLDER "/run/syscomb"

// As specified by https://refspecs.linuxfoundation.org/FHS_3.0/fhs/ch03s15.html
// socket files should be put under /run
#define SERVER_SOCKET "/run/syscomb/server.sock"

enum msg {
    ACK,
    DIE,
    ECHO,
};

#endif
