#include "ipc.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/limits.h>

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
char *decode_uint32(char *buffer, uint32_t *value, uint32_t max) {
    if (!buffer) return NULL;
    *value = *(uint32_t *)buffer;
    *value = ntohl(*value);
    return (*value <= max ? buffer + sizeof(*value) : NULL);
}

// Encode a 16-bit unsigned integer `value` to `buffer`
// Returns the new buffer address.
char *encode_uint16(char *buffer, uint16_t value) {
    *(uint16_t *)buffer = htons(value);
    return buffer + sizeof(value);
}
// Decode a 16-bit unsigned integer from `buffer` into `value`.
// Returns the new buffer address.
char *decode_uint16(char *buffer, uint16_t *value, uint16_t max) {
    if (!buffer) return NULL;
    *value = *(uint16_t *)buffer;
    *value = ntohs(*value);
    return (*value < max ? buffer + sizeof(*value) : NULL);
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
    if (!buffer) return NULL;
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
    if (!buffer) return NULL;
    char decoded;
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
    buffer[len + 1] = '\0';
    return buffer + len + 1;
}

// Decode a generic string `str` from `buffer`.
// Returns the new buffer address.
// We ensure `str` can fit the string encoded in the buffer, and then we
// communicate `len` to the caller to have the correct length.
char *decode_str(char *buffer, char *str, uint32_t *len) {
    if (!buffer) return NULL;
    buffer = decode_uint32(buffer, len, *len);
    if (!buffer) return NULL;
    strncpy(str, buffer, *len);
    str[*len + 1] = '\0';
    return buffer + *len + 1;
}

// ---------- Receiving and sending actual packets

char *encode_packet_cli_args(char *buffer, struct cli_args_t *packet) {
    buffer = encode_uint32(buffer, (uint32_t)PCK_CLI_ARGS);

    // Leave 4 bytes for the packet size
    char *size_ptr = buffer;
    buffer += sizeof(uint32_t);

    // Encode filtering information
    buffer = encode_uint32(buffer, (uint32_t)packet->filter_type);
    switch (packet->filter_type) {
    case NONE:
        // Nothing to encode
        break;
    case PID:
        buffer = encode_uint32(buffer, (uint32_t)packet->pid);
        break;
    case TID:
        buffer = encode_uint32(buffer, (uint32_t)packet->tid);
        break;
    case UID:
        buffer = encode_uint32(buffer, (uint32_t)packet->uid);
        break;
    case COMMAND:
        size_t argv = 0;
        if (packet->command_and_args) {
            while (packet->command_and_args[argv] != NULL) {
                argv++;
            }
        }
        buffer = encode_uint32(buffer, (uint32_t)argv);
        for (size_t i = 0; i < argv; i++) {
            buffer = encode_str(buffer, packet->command_and_args[i]);
        }
        break;
    }

    buffer = encode_bool(buffer, packet->keep_root);
    buffer = encode_bool(buffer, packet->tracing);
    // Skipping verbose (it only regulates the client's output)

    if (packet->tracing) {
        // Encode tracing information
        buffer = encode_uint32(buffer, (uint32_t)packet->trace.duration);
        buffer = encode_uint32(buffer, (uint32_t)packet->trace.num_syms);
        for (size_t i = 0; i < packet->trace.num_syms; i++) {
            buffer = encode_str(buffer, packet->trace.syms[i]);
        }
        buffer = encode_str(buffer, packet->trace.output);
        buffer = encode_uint32(buffer, (uint32_t)packet->trace.mode);
        buffer = encode_bool(buffer, packet->trace.to_reduce);
    } else {
        // Encode enforce information
        buffer = encode_str(buffer, packet->enforce.profiles_path);
        buffer = encode_uint32(buffer, (uint32_t)packet->enforce.action);
        buffer = encode_uint32(buffer, (uint32_t)packet->enforce.error_code);
    }

    // Now we can write the packet size
    size_t pkt_size = (size_t)(buffer - size_ptr - sizeof(uint32_t));
    encode_uint32(size_ptr, pkt_size);

    return buffer;
}

// TODO: Fix memory leaks
int decode_packet_cli_args(int sockfd, struct cli_args_t *packet) {
    uint32_t len;

    uint32_t pkt_size;
    ssize_t n = read(sockfd, &pkt_size, sizeof(pkt_size));
    if (n < 0) {
        perror("Could not read packet size");
        return 1;
    }

    if (!decode_uint32((char *)&pkt_size, &pkt_size, BUFFER_SIZE)) {
        fprintf(stderr, "Packet size exceeds maximum buffer size\n");
        return 1;
    }

    char *orig_buffer, *buffer;
    orig_buffer = buffer = malloc(pkt_size);
    n = read(sockfd, buffer, pkt_size);
    if (n < 0) {
        perror("Could not read packet");
        return 1;
    }

    // TODO: Ensure we do not decode beyond buffer size

    // Decode filtering information
    uint32_t filter_type;
    buffer = decode_uint32(buffer, &filter_type, COMMAND);
    packet->filter_type = (enum filter_type_t)filter_type;

    switch (packet->filter_type) {
    case NONE:
        // Nothing to decode
        break;
    case PID:
        uint32_t pid;
        buffer = decode_uint32(buffer, &pid, INT32_MAX);
        packet->pid = (pid_t)pid;
        break;
    case TID:
        uint32_t tid;
        buffer = decode_uint32(buffer, &tid, INT32_MAX);
        packet->tid = (pid_t)tid;
        break;
    case UID:
        uint32_t uid;
        buffer = decode_uint32(buffer, &uid, UINT32_MAX);
        packet->uid = (uid_t)uid;
        break;
    case COMMAND:
        uint32_t argv;
        buffer = decode_uint32(buffer, &argv, MAX_ARGS);
        packet->command_and_args = calloc(argv + 1, sizeof(char *));
        for (size_t i = 0; i < argv; i++) {
            packet->command_and_args[i] = malloc(PATH_MAX);
            len = PATH_MAX - 1;
            buffer = decode_str(buffer, packet->command_and_args[i], &len);
            packet->command_and_args[i] = realloc(packet->command_and_args[i], len + 1);
        }
        packet->command_and_args[argv] = NULL;
        break;
    }

    buffer = decode_bool(buffer, &packet->keep_root);
    buffer = decode_bool(buffer, &packet->tracing);

    if (packet->tracing) {
        // Decode tracing information
        uint32_t duration;
        buffer = decode_uint32(buffer, &duration, UINT32_MAX);
        packet->trace.duration = (long)duration;

        uint32_t num_syms;
        buffer = decode_uint32(buffer, &num_syms, MAX_STATES);
        packet->trace.num_syms = (size_t)num_syms;

        packet->trace.syms = calloc(packet->trace.num_syms, sizeof(char *));
        for (size_t i = 0; i < packet->trace.num_syms; i++) {
            packet->trace.syms[i] = malloc(PATH_MAX);
            len = PATH_MAX - 1;
            buffer = decode_str(buffer, packet->trace.syms[i], &len);
            packet->trace.syms[i] = realloc(packet->trace.syms[i], len + 1);
        }

        packet->trace.output = malloc(PATH_MAX);
        len = PATH_MAX - 1;
        buffer = decode_str(buffer, packet->trace.output, &len);
        packet->trace.output = realloc(packet->trace.output, len + 1);

        uint32_t mode;
        buffer = decode_uint32(buffer, &mode, STACKING);
        packet->trace.mode = (enum mode)mode;

        buffer = decode_bool(buffer, &packet->trace.to_reduce);
    } else {
        // Decode enforce information
        packet->enforce.profiles_path = malloc(PATH_MAX);
        len = PATH_MAX - 1;
        buffer = decode_str(buffer, packet->enforce.profiles_path, &len);
        packet->enforce.profiles_path = realloc(packet->enforce.profiles_path, len + 1);

        uint32_t action;
        buffer = decode_uint32(buffer, &action, ERRNO);
        packet->enforce.action = (enum action)action;

        uint32_t error_code;
        buffer = decode_uint32(buffer, &error_code, INT32_MAX);
        packet->enforce.error_code = (int)error_code;
    }

    free(orig_buffer);
    return (buffer == NULL);
}

int recv_packet(int sockfd, void **packet, enum packet_type *type) {
    int err;
    uint32_t buffer;

    ssize_t n = read(sockfd, &buffer, sizeof(buffer));
    if (n < 0) {
        perror("Could not read from sockfd");
        return 1;
    }

    decode_uint32((char *)&buffer, type, PCK_CLI_ARGS);
    printf("Packet type: %d\n", *type);

    switch (*type) {
    case PCK_ACK:
        printf("Received an ACK. Ignoring.\n");
        break;
    case PCK_CLI_ARGS:
        *packet = malloc(sizeof(struct cli_args_t));
        err = decode_packet_cli_args(sockfd, (struct cli_args_t *)*packet);
        if (err) {
            fprintf(stderr, "Invalid packet: ignoring\n");
            return 1;
        }
        break;
    default:
        fprintf(stderr, "Invalid packet type %d\n", *type);
        *type = -1;
        return 1;
    }

    return 0;
}
