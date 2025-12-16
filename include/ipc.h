#ifndef IPC_H
#define IPC_H

#include "cli.h"
#include <signal.h>
#include <stddef.h>

#define SERVER_RUNTIME_FOLDER "/run/syscomb"

// As specified by https://refspecs.linuxfoundation.org/FHS_3.0/fhs/ch03s15.html
// socket files should be put under /run
#define SERVER_SOCKET "/run/syscomb/server.sock"

// Should be large enough for all messages
#define BUFFER_SIZE 8192

// Generic structure of a packet
//
// First 4 bytes (uint32_t) are the packet type, given by `enum packet_type`.
// The remaining is the corresponding structure.
//
// I have made a separate type from `cli_args_t` to better isolate network
// communication, and it is easier to parse a structure that is always fixed
// without conditional parsing and all.

enum packet_type {
    PCK_ACK,
    PCK_TRACE_PID,
    PCK_TRACE_TID,
    PCK_TRACE_UID,
    PCK_TRACE_CMD,
};

struct packet_trace_pid {
    pid_t pid;
    bool keep_root;
    long duration;
    size_t num_syms;
    char **syms;
    char *output;
    // enum mode mode;
    // bool reduce;
};
struct packet_trace_tid {};
struct packet_trace_uid {};
struct packet_trace_cmd {};

char *encode_packet_trace_pid(char *buffer, struct packet_trace_pid *packet);
char *decode_packet_trace_pid(char *buffer, struct packet_trace_pid *packet);
char *decode_uint32(char *buffer, uint32_t *value);

// Receives a generic packet on `sockfd`.
// It writes into `packet_type` what structure `packet` is.
// `packet` is allocated by this function, and must be freed by the caller.
// Returns `1` on error and sets `errno`. Already prints helpful messages.
int recv_packet(int sockfd, void **packet, enum packet_type *type);

#endif
