#include "ipc.h"
#include "policy.h"

#include <arpa/inet.h>
#include <linux/limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

// Returns `NULL` if the next position of `buffer` would be invalid.
char *nextbuf(char *buffer, char *buffer_end, size_t size) {
    char *next = buffer + size;
    if (buffer == NULL || next > buffer_end)
        return NULL;
    return next;
}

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
// Returns `NULL` if `value` is greater than `max`, or if the next buffer address would be invalid.
char *decode_uint32(char *buffer, char *buffer_end, uint32_t *value, uint32_t max) {
    char *next = nextbuf(buffer, buffer_end, sizeof(*value));
    if (next == NULL)
        return NULL;

    *value = ntohl(*(uint32_t *)buffer);
    return (*value <= max ? next : NULL);
}

// Encode a 16-bit unsigned integer `value` to `buffer`.
// Returns the new buffer address.
char *encode_uint16(char *buffer, uint16_t value) {
    *(uint16_t *)buffer = htons(value);
    return buffer + sizeof(value);
}
// Decode a 16-bit unsigned integer from `buffer` into `value`.
// Returns the new buffer address.
// Returns `NULL` if `value` is greater than `max`, or if the next buffer address would be invalid.
char *decode_uint16(char *buffer, char *buffer_end, uint16_t *value, uint16_t max) {
    char *next = nextbuf(buffer, buffer_end, sizeof(*value));
    if (next == NULL)
        return NULL;

    *value = ntohs(*(uint16_t *)buffer);
    return (*value <= max ? next : NULL);
}

// Encodes a `char` as a single-byte.
// Returns the new buffer address.
char *encode_char(char *buffer, char value) {
    *buffer = value;
    return buffer + sizeof(value);
}
// Decodes a `char` as a single-byte.
// Returns the new buffer address.
// Returns `NULL` if the next buffer address would be invalid.
char *decode_char(char *buffer, char *buffer_end, char *value) {
    char *next = nextbuf(buffer, buffer_end, sizeof(*value));
    if (next == NULL)
        return NULL;

    *value = *buffer;
    return next;
}

// Encodes a `bool` as a single-byte.
// Returns the new buffer address.
char *encode_bool(char *buffer, bool value) {
    return encode_char(buffer, (char)value);
}
// Decodes a `bool` as a single-byte.
// Returns the new buffer address.
// Returns `NULL` if the next buffer address would be invalid.
char *decode_bool(char *buffer, char *buffer_end, bool *value) {
    return decode_char(buffer, buffer_end, (char *)value);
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

// Decode from `buffer` a string `str` of maximum lenght `len` (including the
// terminating null byte).
// Returns the new buffer address, and `len` is updated to the actual length of
// the string (including the terminating null byte).
char *decode_str(char *buffer, char *buffer_end, char *str, uint32_t *len) {
    uint32_t max_len = *len - 1;
    uint32_t str_len = 0;

    buffer = decode_uint32(buffer, buffer_end, &str_len, max_len);

    if (!buffer || buffer_end < buffer + str_len)
        return NULL;

    strncpy(str, buffer, str_len);
    str[str_len] = '\0';

    *len = str_len + 1; // Count the NULL terminator too
    return buffer + str_len;
}

// Fit memory allocation of the decoded string `str` without exceeding maximum
// length `len`.
// This function allocates `str` and it is up to the caller to free the memory.
char *alloc_decode_str(char *buffer, char *buffer_end, char **str, uint32_t max_len) {
    *str = malloc(max_len);
    uint32_t actual_len = max_len;
    buffer = decode_str(buffer, buffer_end, *str, &actual_len);
    if (buffer)
        *str = realloc(*str, actual_len);

    return buffer;
}

// Encodes a `struct task_t` onto the buffer.
char *encode_task(char *buffer, struct task_t *task) {
    size_t argv = 0;

    // Encode packet type
    buffer = encode_uint32(buffer, (uint32_t)PCK_TASK_ARGS);

    // Leave 4 bytes for the packet size
    char *size_ptr = buffer;
    buffer += sizeof(uint32_t);

    // Encode filtering information
    buffer = encode_uint32(buffer, (uint32_t)task->filter_type);
    switch (task->filter_type) {
    case TASK_FILTER_NONE:
        // Nothing to encode
        break;
    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
    case TASK_FILTER_UID:
        buffer = encode_uint32(buffer, task->id);
        break;
    case TASK_FILTER_COMMAND:
        if (task->command_and_args) {
            while (task->command_and_args[argv] != NULL) {
                argv++;
            }
        }
        buffer = encode_uint32(buffer, (uint32_t)argv);
        for (size_t i = 0; i < argv; i++) {
            buffer = encode_str(buffer, task->command_and_args[i]);
        }
        break;
    }

    buffer = encode_bool(buffer, task->keep_root);
    buffer = encode_bool(buffer, task->tracing);
    // Skipping verbose (it only regulates the client's output)

    if (task->tracing) {
        // Encode tracing information
        buffer = encode_uint32(buffer, (uint32_t)task->trace.mode);
        buffer = encode_uint32(buffer, (uint32_t)task->trace.num_syms);
        for (size_t i = 0; i < task->trace.num_syms; i++) {
            buffer = encode_str(buffer, task->trace.syms[i]);
        }
        buffer = encode_uint32(buffer, (uint32_t)task->trace.duration);
        buffer = encode_bool(buffer, task->trace.to_reduce);
    } else {
        // Encode enforce information
        buffer = encode_uint32(buffer, (uint32_t)task->enforce.action);
        buffer = encode_uint32(buffer, (uint32_t)task->enforce.error_code);

        char *json = serialize_policy(task->enforce.policy);
        buffer = encode_str(buffer, json);
        free(json);
    }

    // Now we can write the packet size
    size_t pkt_size = (size_t)(buffer - size_ptr - sizeof(uint32_t));
    encode_uint32(size_ptr, pkt_size);

    return buffer;
}

char *decode_task(char *buffer, char *buffer_end, struct task_t *task) {
    uint32_t filter_type;
    buffer = decode_uint32(buffer, buffer_end, &filter_type, TASK_FILTER_COMMAND);
    task->filter_type = (enum task_filter_t)filter_type;

    uint32_t argv;
    switch (task->filter_type) {
    case TASK_FILTER_NONE:
        // Nothing to decode
        break;
    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
        buffer = decode_uint32(buffer, buffer_end, &task->id, INT32_MAX);
        break;
    case TASK_FILTER_UID:
        buffer = decode_uint32(buffer, buffer_end, &task->id, UINT32_MAX);
        break;
    case TASK_FILTER_COMMAND:
        buffer = decode_uint32(buffer, buffer_end, &argv, MAX_ARGS);
        task->command_and_args = calloc(argv + 1, sizeof(char *));
        for (size_t i = 0; i < argv; i++) {
            buffer = alloc_decode_str(buffer, buffer_end, &task->command_and_args[i], PATH_MAX);
        }
        task->command_and_args[argv] = NULL;
        break;
    }

    buffer = decode_bool(buffer, buffer_end, &task->keep_root);
    buffer = decode_bool(buffer, buffer_end, &task->tracing);

    if (task->tracing) {
        // Decode tracing information
        task->trace.syms = NULL;

        uint32_t mode;
        buffer = decode_uint32(buffer, buffer_end, &mode, STACKING);
        task->trace.mode = (enum mode)mode;

        uint32_t num_syms;
        buffer = decode_uint32(buffer, buffer_end, &num_syms, MAX_STATES);
        task->trace.num_syms = (size_t)num_syms;

        task->trace.syms = calloc(task->trace.num_syms, sizeof(char *));
        for (size_t i = 0; i < task->trace.num_syms; i++) {
            buffer = alloc_decode_str(buffer, buffer_end, &task->trace.syms[i], PATH_MAX);
        }

        uint32_t duration;
        buffer = decode_uint32(buffer, buffer_end, &duration, UINT32_MAX);
        task->trace.duration = (long)duration;

        buffer = decode_bool(buffer, buffer_end, &task->trace.to_reduce);
    } else {
        uint32_t action;
        buffer = decode_uint32(buffer, buffer_end, &action, ERRNO);
        task->enforce.action = (enum action)action;

        uint32_t error_code;
        buffer = decode_uint32(buffer, buffer_end, &error_code, INT32_MAX);
        task->enforce.error_code = (int)error_code;

        char *json_str;
        buffer = alloc_decode_str(buffer, buffer_end, &json_str, BUFFER_SIZE);

        task->enforce.policy = parse_policy(json_str);

        free(json_str);
    }

    return buffer;
}

// Receives a `struct task_t` on `sockfd`.
// Returns `1` on error. Already prints helpful messages.
int recv_task(int sockfd, struct task_t *task) {
    char *buffer = NULL, *buffer_end = NULL;
    int err = 0;

    // Initialize task_args_t pointers
    task->command_and_args = NULL;

    // Read and decode packet size
    uint32_t pkt_size;

    buffer = malloc(sizeof(pkt_size));
    buffer_end = buffer + sizeof(pkt_size);

    ssize_t n = read(sockfd, buffer, sizeof(pkt_size));
    if (n < 0) {
        err = 1;
        perror("Could not read packet size");
        goto cleanup;
    }

    if (!decode_uint32(buffer, buffer_end, &pkt_size, BUFFER_SIZE)) {
        err = 1;
        fprintf(stderr, "Packet size exceeds maximum buffer size\n");
        goto cleanup;
    }

    // Read entire packet
    buffer = realloc(buffer, pkt_size);
    buffer_end = buffer + pkt_size;
    bzero(buffer, pkt_size);

    char *b = buffer;
    n = read(sockfd, buffer, pkt_size);
    if (n < 0) {
        err = 1;
        perror("Could not read packet");
        goto cleanup;
    }

    b = decode_task(b, buffer_end, task);

    err = (buffer == NULL);

cleanup:
    free(buffer);
    return err;
}

int recv_packet(int sockfd, void **packet, enum packet_type *type) {
    int err;
    char buffer[sizeof(uint32_t)];

    ssize_t n = read(sockfd, &buffer, sizeof(buffer));
    if (n < 0) {
        perror("Could not read from sockfd");
        return 1;
    }

    decode_uint32(buffer, buffer + sizeof(buffer), type, PCK_TYPE_COUNT);
    printf("Packet type: %d\n", *type);

    switch (*type) {
    case PCK_ACK:
        printf("Received an ACK. Ignoring.\n");
        break;
    case PCK_TASK_ARGS:
        *packet = malloc(sizeof(struct task_t));
        err = recv_task(sockfd, (struct task_t *)*packet);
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
