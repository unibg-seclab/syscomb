#include "ipc.h"
#include "config.h"
#include "policy.h"
#include "task.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#if __BIG_ENDIAN__
# define htonll(x) (x)
# define ntohll(x) (x)
#else
# define htonll(x) (((uint64_t)htonl((x) & 0xFFFFFFFF) << 32) | htonl((x) >> 32))
# define ntohll(x) (((uint64_t)ntohl((x) & 0xFFFFFFFF) << 32) | ntohl((x) >> 32))
#endif

const struct sockaddr_un SERVER_ADDR = {
    .sun_family = AF_UNIX,
    .sun_path = SERVER_SOCKET,
};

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

// -------------------------------- Encoding and decoding of integers

// We only have 16-bit, 32-bit, and 64-bit unsigned integer converting functions
// for the correct byte order, so as long as we send only positive numbers
// we should be fine.

// Encode a 64-bit unsigned integer `value` to `buffer`
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_uint64(char *buffer, char *buffer_end, uint64_t value) {
    char *next = nextbuf(buffer, buffer_end, sizeof(value));
    if (next == NULL)
        return NULL;

    *(uint64_t *)buffer = htonll(value);
    return next;
}
// Decode a 64-bit unsigned integer from `buffer` into `value`.
// Returns the new buffer address.
// Returns `NULL` if the next buffer address would be invalid.
char *decode_uint64(char *buffer, char *buffer_end, uint64_t *value) {
    char *next = nextbuf(buffer, buffer_end, sizeof(*value));
    if (next == NULL)
        return NULL;

    *value = ntohll(*(uint64_t *)buffer);
    return next;
}

// Encode a 32-bit unsigned integer `value` to `buffer`
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_uint32(char *buffer, char *buffer_end, uint32_t value) {
    char *next = nextbuf(buffer, buffer_end, sizeof(value));
    if (next == NULL)
        return NULL;

    *(uint32_t *)buffer = htonl(value);
    return next;
}
// Decode a 32-bit unsigned integer from `buffer` into `value`.
// Returns the new buffer address.
// Returns `NULL` if the next buffer address would be invalid.
char *decode_uint32(char *buffer, char *buffer_end, uint32_t *value) {
    char *next = nextbuf(buffer, buffer_end, sizeof(*value));
    if (next == NULL)
        return NULL;

    *value = ntohl(*(uint32_t *)buffer);
    return next;
}

// Encode a 16-bit unsigned integer `value` to `buffer`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_uint16(char *buffer, char *buffer_end, uint16_t value) {
    char *next = nextbuf(buffer, buffer_end, sizeof(value));
    if (next == NULL)
        return NULL;

    *(uint16_t *)buffer = htons(value);
    return next;
}
// Decode a 16-bit unsigned integer from `buffer` into `value`.
// Returns the new buffer address.
// Returns `NULL` if `value` is greater than `max`, or if the next buffer
// address would be invalid.
char *decode_uint16(char *buffer, char *buffer_end, uint16_t *value) {
    char *next = nextbuf(buffer, buffer_end, sizeof(*value));
    if (next == NULL)
        return NULL;

    *value = ntohs(*(uint16_t *)buffer);
    return next;
}

// Encodes a `char` as a single-byte.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_char(char *buffer, char *buffer_end, char value) {
    char *next = nextbuf(buffer, buffer_end, sizeof(value));
    if (next == NULL)
        return NULL;
    *buffer = value;
    return next;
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
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_bool(char *buffer, char *buffer_end, bool value) {
    return encode_char(buffer, buffer_end, (char)value);
}
// Decodes a `bool` as a single-byte.
// Returns the new buffer address.
// Returns `NULL` if the next buffer address would be invalid.
char *decode_bool(char *buffer, char *buffer_end, bool *value) {
    return decode_char(buffer, buffer_end, (char *)value);
}

// Encodes a size as a `uint16_t`, so to restrict the maximum size of allocation
// in order to reduce DoS attacks.
// Returns the new buffer address, or `NULL` if the requested size is too great
// and/or the new address would be invalid.
char *encode_size(char *buffer, char *buffer_end, size_t value) {
    if (value > MAX_PACKET_SIZE) {
        errno = EINVAL;
        fprintf(stderr, "Size too big (%zu), maximum is %d\n", value,
                MAX_PACKET_SIZE);
        return NULL;
    }
    return encode_uint16(buffer, buffer_end, (uint16_t)value);
}
// Decods a size as a `uint16_t`, so to restrict the maximum size of allocation
// in order to reduce DoS attacks.
// Returns the new buffer address, or `NULL` in case of errors.
char *decode_size(char *buffer, char *buffer_end, size_t *value) {
    uint16_t tmp = 0;
    char *next = decode_uint16(buffer, buffer_end, &tmp);
    *value = tmp;
    return next;
}

// -------------------------------- Encoding and decoding of strings

// To send a string of generic length, and correctly read it from the other
// side, we also send its length as the first 4 bytes. For example, to send
// "ABC", we send 3ABC.

// Encode a generic string `str` in `buffer`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_str(char *buffer, char *buffer_end, char *str) {
    size_t len = strlen(str);
    buffer = encode_size(buffer, buffer_end, len);
    if (buffer == NULL)
        return NULL;
    if (buffer + len > buffer_end)
        return NULL;

    strncpy(buffer, str, len);
    return buffer + len;
}

// Fit memory allocation of the decoded string `str` without exceeding maximum
// length `len`.
// This function allocates `str` and it is up to the caller to free the memory.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *alloc_decode_str(char *buffer, char *buffer_end, char **str) {
    *str = NULL;

    size_t len = 0;
    buffer = decode_size(buffer, buffer_end, &len);
    if (!buffer)
        return NULL;

    char *next = nextbuf(buffer, buffer_end, len);
    if (next == NULL)
        return NULL;

    *str = malloc(len + 1);
    strncpy(*str, buffer, len);
    (*str)[len] = '\0';

    return next;
}

// -------------------------------- Encoding and decoding of arrays

// Encode an array of `n` strings from `arr`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_str_array(char *buffer, char *buffer_end, char **arr, size_t n) {
    buffer = encode_size(buffer, buffer_end, n);
    for (size_t i = 0; i < n; i++) {
        buffer = encode_str(buffer, buffer_end, arr[i]);
    }

    return buffer;
}

// Decode an array of `n` strings into `arr`.
// This function allocates `arr` and it is up to the caller to free the memory.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *decode_str_array(char *buffer, char *buffer_end, char ***arr, size_t *n) {
    buffer = decode_size(buffer, buffer_end, n);
    if (buffer == NULL)
        return NULL;

    *arr = calloc(*n, sizeof(char *));
    for (size_t i = 0; i < *n; i++) {
        buffer = alloc_decode_str(buffer, buffer_end, &(*arr)[i]);
    }

    return buffer;
}

// Encode an array of `n` uint64_t from `arr`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_uint64_array(char *buffer, char *buffer_end, uint64_t *arr,
                          size_t n) {
    buffer = encode_size(buffer, buffer_end, n);
    for (size_t i = 0; i < n; i++) {
        buffer = encode_uint64(buffer, buffer_end, arr[i]);
    }

    return buffer;
}

// Decode an array of `n` uint64_t into `arr`.
// This function allocates `arr` and it is up to the caller to free the memory.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *decode_uint64_array(char *buffer, char *buffer_end, uint64_t **arr,
                          size_t *n) {
    buffer = decode_size(buffer, buffer_end, n);
    if (buffer == NULL)
        return NULL;

    *arr = calloc(*n, sizeof(uint64_t));
    for (size_t i = 0; i < *n; i++) {
        buffer = decode_uint64(buffer, buffer_end, &(*arr)[i]);
    }

    return buffer;
}

// -------------------------------- Encoding and decoding of different enums

// Encodes a `enum packet_type` as a `uint16_t`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_packet_type(char *buffer, char *buffer_end,
                         enum packet_type value) {
    return encode_uint16(buffer, buffer_end, (uint16_t)value);
}

// Encodes a `enum packet_type` as a `uint16_t`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *decode_packet_type(char *buffer, char *buffer_end,
                         enum packet_type *value) {
    uint16_t tmp = 0;
    char *next = decode_uint16(buffer, buffer_end, &tmp);

    switch (tmp) {
    case PCK_ACK:
    case PCK_BYE:
    case PCK_ERR:
    case PCK_POL:
    case PCK_TASK:
    case PCK_TERM:
        *value = tmp;
        return next;

    default:
        fprintf(stderr, "Invalid packet type: %d\n", tmp);
        return NULL;
    }
}

// Encodes a `enum task_filter_t` as a `uint16_t`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_task_filter(char *buffer, char *buffer_end,
                         enum task_filter_t value) {
    return encode_uint16(buffer, buffer_end, (uint16_t)value);
}

// Encodes a `enum task_filter_t` as a `uint16_t`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *decode_task_filter(char *buffer, char *buffer_end,
                         enum task_filter_t *value) {
    uint16_t tmp = 0;
    char *next = decode_uint16(buffer, buffer_end, &tmp);

    switch (tmp) {
    case TASK_FILTER_NONE:
    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
    case TASK_FILTER_UID:
    case TASK_FILTER_COMMAND:
        *value = tmp;
        return next;

    default:
        fprintf(stderr, "Invalid task filter: %d\n", tmp);
        return NULL;
    }
}

// Encodes a `enum mode` as a `uint16_t`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_mode(char *buffer, char *buffer_end, enum mode value) {
    return encode_uint16(buffer, buffer_end, (uint16_t)value);
}

// Encodes a `enum mode` as a `uint16_t`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *decode_mode(char *buffer, char *buffer_end, enum mode *value) {
    uint16_t tmp = 0;
    char *next = decode_uint16(buffer, buffer_end, &tmp);

    switch (tmp) {
    case MODE_SECCOMP:
    case MODE_PHASING:
    case MODE_STACKING:
        *value = tmp;
        return next;

    default:
        fprintf(stderr, "Invalid filter mode: %d\n", tmp);
        return NULL;
        break;
    }
}

// Encodes a `enum action` as a `uint16_t`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_action(char *buffer, char *buffer_end, enum action value) {
    return encode_uint16(buffer, buffer_end, (uint16_t)value);
}

// Encodes a `enum action` as a `uint16_t`.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *decode_action(char *buffer, char *buffer_end, enum action *value) {
    uint16_t tmp = 0;
    char *next = decode_uint16(buffer, buffer_end, &tmp);

    switch (tmp) {
    case ACTION_LOG:
    case ACTION_KILL_PROCESS:
    case ACTION_KILL_THREAD:
    case ACTION_ERRNO:
        *value = tmp;
        return next;

    default:
        fprintf(stderr, "Invalid action: %d\n", tmp);
        return NULL;
        break;
    }
}

// -------------------------------- Encoding and decoding of `struct app_policy`

char *encode_policy(char *buffer, char *buffer_end, struct app_policy *policy) {
    char *json = serialize_policy(policy);
    if (json == NULL)
        return NULL;
    buffer = encode_str(buffer, buffer_end, json);
    free(json);
    return buffer;
}

char *decode_policy(char *buffer, char *buffer_end,
                    struct app_policy **policy) {
    char *json_str = NULL;
    buffer = alloc_decode_str(buffer, buffer_end, &json_str);
    *policy = parse_policy(json_str, false);
    free(json_str);
    return buffer;
}

// -------------------------------- Encoding and decoding of `struct task_t`

// Encodes a `struct task_t` onto the buffer.
// Returns the new buffer address, or `NULL` if the new address would be
// invalid.
char *encode_task(char *buffer, char *buffer_end, struct task_t *task) {
    // Encode filtering information
    buffer = encode_task_filter(buffer, buffer_end, task->filter_type);
    switch (task->filter_type) {
    case TASK_FILTER_NONE:
        // Nothing to encode
        break;
    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
    case TASK_FILTER_UID:
        buffer = encode_uint32(buffer, buffer_end, task->id);
        break;
    case TASK_FILTER_COMMAND:
        buffer = encode_uint32(buffer, buffer_end, task->id);
        if (task->command_and_args) {
            // Encode only the path of the command (other arguments are not
            // needed by the server)
            buffer = encode_str(buffer, buffer_end, task->command_and_args[0]);
        }
        break;
    }

    // Skipping uid, gid, and verbose since they are only needed on the
    // client-side
    buffer = encode_bool(buffer, buffer_end, task->tracing);

    if (task->tracing) {
        // Encode tracing information
        // Skipping duration, orig_syms, output, and to_reduce since they are
        // only needed on the client-side
        buffer = encode_mode(buffer, buffer_end, task->trace.mode);
        buffer = encode_str_array(buffer, buffer_end, task->trace.paths,
                                  task->trace.num_syms);
        buffer = encode_str_array(buffer, buffer_end, task->trace.syms,
                                  task->trace.num_syms);
        buffer = encode_uint64_array(buffer, buffer_end,
                                     (uint64_t *)task->trace.offsets,
                                     task->trace.num_syms);
    } else {
        // Encode enforce information
        // Skipping profiles_path since it is only needed on the client-side
        buffer = encode_action(buffer, buffer_end, task->enforce.action);
        buffer = encode_uint32(buffer, buffer_end,
                               (uint32_t)task->enforce.error_code);
        buffer = encode_policy(buffer, buffer_end, task->enforce.policy);
    }

    return buffer;
}

char *decode_task(char *buffer, char *buffer_end, struct task_t *task) {
    buffer = decode_task_filter(buffer, buffer_end, &task->filter_type);
    if (!buffer)
        return NULL;

    switch (task->filter_type) {
    case TASK_FILTER_NONE:
        // Nothing to decode
        break;

    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
        buffer = decode_uint32(buffer, buffer_end, &task->id);
        if (task->id > INT32_MAX)
            return NULL;
        break;

    case TASK_FILTER_UID:
        buffer = decode_uint32(buffer, buffer_end, &task->id);
        if (task->id >= INVALID_UID)
            return NULL;
        break;

    case TASK_FILTER_COMMAND:
        buffer = decode_uint32(buffer, buffer_end, &task->id);
        if (task->id > INT32_MAX)
            return NULL;

        task->command_and_args = calloc(2 /* cmd and term */, sizeof(char *));
        buffer = alloc_decode_str(buffer, buffer_end,
                                  &task->command_and_args[0]);
        break;
    }

    buffer = decode_bool(buffer, buffer_end, &task->tracing);

    if (task->tracing) {
        // Decode tracing information
        task->trace.syms = NULL;

        buffer = decode_mode(buffer, buffer_end, &task->trace.mode);
        if (!buffer)
            return NULL;

        size_t na, nb, nc;
        buffer = decode_str_array(buffer, buffer_end, &task->trace.paths, &na);
        buffer = decode_str_array(buffer, buffer_end, &task->trace.syms, &nb);
        buffer = decode_uint64_array(buffer, buffer_end,
                                     (uint64_t **)&task->trace.offsets, &nc);
        if (na > MAX_STATES || na != nb || nb != nc)
            return NULL;
        task->trace.num_syms = na;
    } else {
        buffer = decode_action(buffer, buffer_end, &task->enforce.action);
        if (!buffer)
            return NULL;

        uint32_t error_code;
        buffer = decode_uint32(buffer, buffer_end, &error_code);
        if (error_code > INT32_MAX)
            return NULL;
        task->enforce.error_code = (int)error_code;

        buffer = decode_policy(buffer, buffer_end, &task->enforce.policy);
    }

    return buffer;
}

bool has_peer_closed_connection(int sockfd) {
    char buffer;
    // If, when trying to read (with a PEEK to not consume data), we get 0,
    // then it means that the client has closed the connection.
    ssize_t n = recv(sockfd, &buffer, 1, MSG_PEEK);
    return n == 0;
}

// Receives an error code packet on `sockfd`.
// Returns `1` on error. Already prints helpful messages.
int recv_error_code(int sockfd, void **out) {
    int err = 0;

    char *buffer = malloc(sizeof(uint32_t));
    ssize_t n = read(sockfd, buffer, sizeof(uint32_t));
    if (n < 0) {
        err = 1;
        perror("Could not read error code");
        goto cleanup;
    }

    *out = malloc(sizeof(uint32_t));
    if (!decode_uint32(buffer, buffer + sizeof(uint32_t), (uint32_t *)*out)) {
        err = 1;
        fprintf(stderr, "Could not decode error code\n");
        goto cleanup;
    }

cleanup:
    free(buffer);
    return err;
}

// Receives a variable-size packet on `sockfd`.
// Returns `1` on error. Already prints helpful messages.
int recv_varsize_packet(int sockfd, enum packet_type type, void **out) {
    int err = 0;

    // Read and decode packet size
    size_t pkt_size = 0;

    char *buffer = malloc(SIZE_FIELD_BYTES);
    char *buffer_end = buffer + SIZE_FIELD_BYTES;

    ssize_t n = read(sockfd, buffer, SIZE_FIELD_BYTES);
    if (n < 0) {
        err = 1;
        perror("Could not read packet size");
        goto cleanup;
    }

    if (!decode_size(buffer, buffer_end, &pkt_size)) {
        err = 1;
        fprintf(stderr, "Could not decode packet size\n");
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

    switch (type) {
    case PCK_POL:
        b = decode_policy(b, buffer_end, (struct app_policy **)out);
        break;
    case PCK_TASK:
        *out = calloc(1, sizeof(struct task_t));
        b = decode_task(b, buffer_end, (struct task_t *)*out);
        break;
    default:
        err = 1;
        fprintf(stderr, "Invalid variable-size packet type: %d\n", type);
        goto cleanup;
    }

    err = (b == NULL);

cleanup:
    free(buffer);
    return err;
}

int recv_packet(int sockfd, void **packet, enum packet_type *type) {
    int err = 0;
    char buffer[PACKET_TYPE_BYTES];

    if (has_peer_closed_connection(sockfd)) {
        *packet = NULL;
        *type = PCK_BYE;
        goto handle_packet;
    }

    ssize_t n = read(sockfd, &buffer, sizeof(buffer));
    if (n < 0) {
        perror("Could not read from sockfd");
        return 1;
    }

    decode_packet_type(buffer, buffer + sizeof(buffer), type);

handle_packet:
    switch (*type) {
    case PCK_ACK:
    case PCK_BYE:
    case PCK_TERM:
        break;
    case PCK_ERR:
        err = recv_error_code(sockfd, packet);
        if (err) {
            fprintf(stderr, "Invalid error packet. Ignoring.\n");
            free(*packet);
            *packet = NULL;
            return 1;
        }
        break;
    case PCK_POL:
    case PCK_TASK:
        err = recv_varsize_packet(sockfd, *type, packet);
        if (err) {
            fprintf(stderr, "Invalid packet. Ignoring.\n");
            free(*packet);
            *packet = NULL;
            return 1;
        }
        break;
    default:
        fprintf(stderr, "Invalid packet type %d\n", *type);
        *type = -1;
        *packet = NULL;
        return 1;
    }

    return 0;
}

// Encode a variable-size packet onto `buffer`.
// Returns the new buffer address on success, `NULL` otherwise.
char *encode_varsize_packet(char *buffer, char *buffer_end, void *out,
                            enum packet_type type) {
    // Leave 2 bytes for the packet size
    char *size_ptr = buffer;
    buffer += SIZE_FIELD_BYTES;
    char *size_ptr_end = buffer;

    switch (type) {
    case PCK_POL:
        buffer = encode_policy(buffer, buffer_end, (struct app_policy *)out);
        break;
    case PCK_TASK:
        buffer = encode_task(buffer, buffer_end, (struct task_t *)out);
        break;
    default:
        errno = EINVAL;
        fprintf(stderr, "Invalid variable-size packet type: %d\n", type);
        return NULL;
    }

    if (buffer == NULL) {
        errno = EINVAL;
        fprintf(stderr, "Could not encode variable-size packet.\n");
        return NULL;
    }

    // Now we can write the packet size
    size_t pkt_size = (size_t)(buffer - size_ptr - SIZE_FIELD_BYTES);
    encode_size(size_ptr, size_ptr_end, pkt_size);

    return buffer;
}

int send_packet(int sockfd, void *packet, enum packet_type type) {
    char buffer[PACKET_TYPE_BYTES + SIZE_FIELD_BYTES + MAX_PACKET_SIZE];
    char *p = buffer;
    char *buffer_end = buffer + sizeof(buffer);

    p = encode_packet_type(p, buffer_end, type);

    switch (type) {
    case PCK_ACK:
    case PCK_BYE:
    case PCK_TERM:
        // Nothing to encode
        break;
    case PCK_ERR:
        // Encode error code
        p = encode_uint32(p, buffer_end, *(uint32_t *)packet);
        break;
    case PCK_POL:
    case PCK_TASK:
        p = encode_varsize_packet(p, buffer_end, packet, type);
        break;
    }

    if (p == NULL) {
        return 1;
    }

    size_t size = p - buffer;

    ssize_t n = write(sockfd, buffer, size);
    if (n < 0) {
        perror("write");
        return 1;
    }

    return 0;
}

void free_packet(void *packet, enum packet_type type) {
    switch (type) {
    case PCK_POL:
        free_policy((struct app_policy *)packet);
        break;
    case PCK_TASK:
        free_task((struct task_t *)packet);
        break;
    default:
        // Nothing to free
        break;
    }
}
