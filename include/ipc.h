#ifndef IPC_H
#define IPC_H

#include <stddef.h>
#include <stdint.h>

#include "task.h"

#define SERVER_RUNTIME_FOLDER "/run/syscomb"

// As specified by https://refspecs.linuxfoundation.org/FHS_3.0/fhs/ch03s15.html
// socket files should be put under /run
#define SERVER_SOCKET "/run/syscomb/server.sock"

// We encode sizes in uint16_t, so that we have a maximum of 65KiB for packet
// and strings. In this way, we put a higher effort on clients wanting to
// do a DoS.
#define MAX_PACKET_SIZE (UINT16_MAX)
#define MAX_STR_SIZE (UINT16_MAX)
#define SIZE_FIELD_BYTES 2
#define PACKET_TYPE_BYTES 2

// Generic structure of a packet
//
// First 4 bytes (uint32_t) are the packet type, given by `enum packet_type`.
// The remaining is the corresponding structure.

enum packet_type {
    PCK_ACK,
    PCK_TASK,
    PCK_BYE, // Used when a connection is closed by the other peer
};
#define PACKET_TYPE_COUNT 3

// NOTE: Exported only for testing from `test-client`
char *encode_task(char *buffer, struct task_t *task);

// Receives a generic packet on `sockfd`.
// It writes into `packet_type` what structure `packet` is.
// `packet` is allocated by this function, and must be freed by the caller.
// Returns `1` on error and sets `errno`. Already prints helpful messages.
int recv_packet(int sockfd, void **packet, enum packet_type *type);

// Send a generic packet on `sockfd`, based on the packet's type in `type`.
// Returns `1` on error and sets `errno`. Already prints helpful messages.
int send_packet(int sockfd, void *packet, enum packet_type type);

#endif
