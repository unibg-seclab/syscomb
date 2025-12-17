#ifndef IPC_H
#define IPC_H

#include "cli.h"
#include <stddef.h>

#define SERVER_RUNTIME_FOLDER "/run/syscomb"

// As specified by https://refspecs.linuxfoundation.org/FHS_3.0/fhs/ch03s15.html
// socket files should be put under /run
#define SERVER_SOCKET "/run/syscomb/server.sock"

// Should be large enough for all messages
// TODO: Fix buffer size to accomodate any valid packet
#define BUFFER_SIZE 8192

// Generic structure of a packet
//
// First 4 bytes (uint32_t) are the packet type, given by `enum packet_type`.
// The remaining is the corresponding structure.

enum packet_type {
    PCK_ACK = 0,
    PCK_TASK_ARGS,
    PCK_TYPE_COUNT,
};

struct trace_args_t {
    enum mode mode;
    size_t num_syms;
    char **syms;
    long duration;
    bool to_reduce;
};

struct enforce_args_t {
    enum action action;
    int error_code;
    struct app_policy *profiles;
};

struct task_args_t {
    uint32_t pkt_size;
    enum filter_type_t filter_type;
    uint32_t id; // PID, TID, or UID
    char **command_and_args;
    bool keep_root;
    bool tracing;
    struct trace_args_t *trace;
    struct enforce_args_t *enforce;
};

char *encode_packet_task_args(char *buffer, struct cli_args_t *packet);
int decode_packet_task_args(int sockfd, struct task_args_t *packet);
void free_task_args(struct task_args_t *packet);

// Receives a generic packet on `sockfd`.
// It writes into `packet_type` what structure `packet` is.
// `packet` is allocated by this function, and must be freed by the caller.
// Returns `1` on error and sets `errno`. Already prints helpful messages.
int recv_packet(int sockfd, void **packet, enum packet_type *type);

#endif
