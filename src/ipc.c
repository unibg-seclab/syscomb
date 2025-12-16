#include "ipc.h"

#include <arpa/inet.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

// Note that, when we send integers, we have to convert between host and network
// order to use the socket correctly (ntohl and htonl), because people could
// not agree on one byte order when things got developed.

// ---------- Encoding and decoding of integers
// We only have 16-bit and 32-bit unsigned integer converting functions
// for the correct byte order, so as long as we send only positive numbers
// we should be fine.

// Encode a 32-bit unsigned integer `value` to `buffer`
// Returns the new buffer address.
char *encode_uint32(char *buffer, uint32_t value) {
    *(uint32_t *)buffer = htonl(value);
    return buffer + sizeof(value);
}
// Decode a 32-bit unsigned integer from `buffer` into `value`.
// Returns the new buffer address.
char *decode_uint32(char *buffer, uint32_t *value) {
    *value = *(uint32_t *)buffer;
    *value = ntohl(*value);
    return buffer + sizeof(*value);
}

// Encode a 16-bit unsigned integer `value` to `buffer`
// Returns the new buffer address.
char *encode_uint16(char *buffer, uint16_t value) {
    *(uint16_t *)buffer = htons(value);
    return buffer + sizeof(value);
}
// Decode a 16-bit unsigned integer from `buffer` into `value`.
// Returns the new buffer address.
char *decode_uint16(char *buffer, uint16_t *value) {
    *value = *(uint16_t *)buffer;
    *value = ntohs(*value);
    return buffer + sizeof(*value);
}

// Encodes a `char` as a single-byte.
// Returns the new buffer address.
char *encode_char(char *buffer, char value) {
    *buffer = value;
    return buffer + sizeof(value);
}
// Decodes a `char` as a single-byte.
// Returns the new buffer address.
char *decode_char(char *buffer, char *value) {
    *value = *buffer;
    return buffer + sizeof(*value);
}

// Encodes a `bool` as a single-byte.
// Returns the new buffer address.
char *encode_bool(char *buffer, bool value) {
    char to_encode = (char)value;
    return encode_char(buffer, to_encode);
}
// Decodes a `bool` as a single-byte.
// Returns the new buffer address.
char *decode_bool(char *buffer, bool *value) {
    char decoded = 0;
    buffer = decode_char(buffer, &decoded);
    *value = (bool)decoded;
    return buffer;
}

// ---------- Encoding and decoding of strings
// To send a string of generic length, and correctly read it from the other side,
// we also send its length as the first 4 bytes.
// For example, to send "ABC", we send 3ABC.

// Encode a generic string `str` in `buffer`.
// Returns the new buffer address.
char *encode_str(char *buffer, char *str) {
    uint32_t len = strlen(str);
    buffer = encode_uint32(buffer, len);
    strncpy(buffer, str, len);
    return buffer + len;
}

// Decode a generic string `str` from `buffer`.
// Returns the new buffer address.
// We assume that `str` has already been initialized to a large-enough size,
// and then we communicate `len` to the caller to have the correct length.
char *decode_str(char *buffer, char *str, uint32_t *len) {
    buffer = decode_uint32(buffer, len);
    strncpy(str, buffer, *len);
    return buffer + *len;
}

// ---------- Receiving and sending actual packets

char *encode_packet_trace_pid(char *buffer, struct packet_trace_pid *packet) {
    buffer = encode_uint32(buffer, (uint32_t)PCK_TRACE_PID);

    buffer = encode_uint32(buffer, (uint32_t)packet->pid);
    buffer = encode_bool(buffer, packet->keep_root);
    buffer = encode_uint32(buffer, (uint32_t)packet->duration);
    buffer = encode_uint32(buffer, (uint32_t)packet->num_syms);

    for (size_t i = 0; i < packet->num_syms; i++) {
        buffer = encode_str(buffer, packet->syms[i]);
    }

    buffer = encode_str(buffer, packet->output);

    return buffer;
}

char *decode_packet_trace_pid(char *buffer, struct packet_trace_pid *packet) {
    // char *output;
    // enum mode mode;
    // bool reduce;

    uint32_t len;

    uint32_t pid;
    buffer = decode_uint32(buffer, &pid);
    packet->pid = (pid_t)pid;

    buffer = decode_bool(buffer, &packet->keep_root);

    uint32_t duration;
    buffer = decode_uint32(buffer, &duration);
    packet->duration = (long)duration;

    uint32_t num_syms;
    buffer = decode_uint32(buffer, &num_syms);
    packet->num_syms = (size_t)num_syms;

    packet->syms = calloc(packet->num_syms, sizeof(*(packet->syms)));
    for (size_t i = 0; i < packet->num_syms; i++) {
        packet->syms[i] = malloc(BUFFER_SIZE);
        bzero(packet->syms[i], BUFFER_SIZE);

        buffer = decode_str(buffer, packet->syms[i], &len);
        packet->syms[i] = realloc(packet->syms[i], len + 1);
    }

    packet->output = malloc(BUFFER_SIZE);
    bzero(packet->output, BUFFER_SIZE);
    buffer = decode_str(buffer, packet->output, &len);

    packet->output = realloc(packet->output, len + 1);

    return buffer;
}

int recv_packet(int sockfd, void **packet, enum packet_type *type) {
    char buffer[BUFFER_SIZE];
    char *p = buffer;

    ssize_t n = read(sockfd, buffer, BUFFER_SIZE);
    if (n < 0) {
        perror("Could not read from sockfd");
        return 1;
    }

    printf("Read %zd bytes\n", n);

    // Understand what type of packet we received
    uint32_t header;
    p = decode_uint32(p, &header);
    printf("Header is %d\n", header);
    *type = (enum packet_type)header;

    switch (*type) {
    case PCK_ACK:
        printf("Received an ACK. Ignoring.\n");
        break;
    case PCK_TRACE_PID:
        *packet = malloc(sizeof(struct packet_trace_pid));
        decode_packet_trace_pid(p, (struct packet_trace_pid *)*packet);
        break;
    default:
        fprintf(stderr, "Unrecognized message: packet type = %d\n", header);
        *type = -1;
        return 1;
    }

    return 0;
}
