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

// Declaration in ipc.h
const struct sockaddr_un SERVER_ADDR = {
    .sun_family = AF_UNIX,
    .sun_path = SERVER_SOCKET,
};

// ---------------------------------------- Internal implementaation of the buffer

// This is useful because we delegate all the checks about correct bounds and
// simplify encoding/decoding functions

struct ipc_buffer {
    char *data;
    char *cur;
    size_t size;
};

void ipc_buffer_invalidate(struct ipc_buffer *buffer) {
    if (buffer)
        buffer->cur = NULL;
}

int ipc_buffer_write(struct ipc_buffer *buffer, void *bytes, size_t n) {
    if (buffer == NULL || bytes == NULL)
        return 1;

    if (buffer->cur == NULL || buffer->cur + n > buffer->data + buffer->size) {
        ipc_buffer_invalidate(buffer);
        return 1;
    }

    memcpy(buffer->cur, bytes, n);
    buffer->cur += n;
    return 0;
}

int ipc_buffer_read(struct ipc_buffer *buffer, void *bytes, size_t n) {
    if (buffer == NULL || bytes == NULL)
        return 1;

    if (buffer->cur == NULL || buffer->cur + n > buffer->data + buffer->size) {
        ipc_buffer_invalidate(buffer);
        return 1;
    }

    memcpy(bytes, buffer->cur, n);
    buffer->cur += n;
    return 0;
}

// ---------------------------------------- Encoding and decoding of integers

// We only have 16-bit, 32-bit, and 64-bit unsigned integer converting
// functions for the correct byte order, so as long as we send only positive
// numbers we should be fine.

// Encode a 64-bit unsigned integer `value` to `buffer`.
// Returns `0` in case of success, `1` otherwise.
int encode_uint64(struct ipc_buffer *buffer, uint64_t value) {
    return ipc_buffer_write(buffer, &value, sizeof(value));
}
// Decode a 64-bit unsigned integer from `buffer` into `value`.
// Returns `0` in case of success, `1` otherwise.
int decode_uint64(struct ipc_buffer *buffer, uint64_t *value) {
    return ipc_buffer_read(buffer, value, sizeof(*value));
}

// Encode a 32-bit unsigned integer `value` to `buffer`
// Returns `0` in case of success, `1` otherwise.
int encode_uint32(struct ipc_buffer *buffer, uint32_t value) {
    return ipc_buffer_write(buffer, &value, sizeof(value));
}
// Decode a 32-bit unsigned integer from `buffer` into `value`.
// Returns `0` in case of success, `1` otherwise.
int decode_uint32(struct ipc_buffer *buffer, uint32_t *value) {
    return ipc_buffer_read(buffer, value, sizeof(*value));
}

// Encode a 16-bit unsigned integer `value` to `buffer`.
// Returns `0` in case of success, `1` otherwise.
int encode_uint16(struct ipc_buffer *buffer, uint16_t value) {
    return ipc_buffer_write(buffer, &value, sizeof(value));
}
// Decode a 16-bit unsigned integer from `buffer` into `value`.
// Returns `0` in case of success, `1` otherwise.
int decode_uint16(struct ipc_buffer *buffer, uint16_t *value) {
    return ipc_buffer_read(buffer, value, sizeof(*value));
}

// Encodes a `char` as a single-byte.
// Returns `0` in case of success, `1` otherwise.
int encode_char(struct ipc_buffer *buffer, char value) {
    return ipc_buffer_write(buffer, &value, sizeof(value));
}
// Decodes a `char` as a single-byte.
// Returns `0` in case of success, `1` otherwise.
int decode_char(struct ipc_buffer *buffer, char *value) {
    return ipc_buffer_read(buffer, value, sizeof(*value));
}

// Encodes a `bool` as a single-byte.
// Returns `0` in case of success, `1` otherwise.
int encode_bool(struct ipc_buffer *buffer, bool value) {
    return encode_char(buffer, (char)value);
}
// Decodes a `bool` as a single-byte.
// Returns `0` in case of success, `1` otherwise.
int decode_bool(struct ipc_buffer *buffer, bool *value) {
    return decode_char(buffer, (char *)value);
}

#define ipc_buffer_encode(BUFFER, OBJ) \
    ipc_buffer_write((BUFFER), &(OBJ), sizeof(typeof((OBJ))));
#define ipc_buffer_decode(BUFFER, OBJ) \
    ipc_buffer_read((BUFFER), &(OBJ), sizeof(typeof((OBJ))));

// Encodes a size as a `uint16_t`, so to restrict the maximum size of allocation
// in order to reduce DoS attacks.
// Returns `0` in case of success, `1` otherwise.
int encode_size(struct ipc_buffer *buffer, size_t value) {
    if (value > MAX_PACKET_SIZE) {
        errno = EINVAL;
        fprintf(stderr, "Size too big (%zu), maximum is %d\n", value, MAX_PACKET_SIZE);
        return 1;
    }
    return encode_uint16(buffer, (uint16_t)value);
}
// Decods a size as a `uint16_t`, so to restrict the maximum size of allocation
// in order to reduce DoS attacks.
// Returns `0` in case of success, `1` otherwise.
int decode_size(struct ipc_buffer *buffer, size_t *value) {
    uint16_t decoded = 0;
    int err = decode_uint16(buffer, &decoded);
    *value = decoded;
    return err;
}

// ---------------------------------------- Encoding and decoding of strings

// To send a string of generic length, and correctly read it from the other
// side, we also send its length as the first 4 bytes. For example, to send
// "ABC", we send 3ABC.

// Encode a generic string `str` in `buffer`.
// Returns `0` in case of success, `1` otherwise.
int encode_str(struct ipc_buffer *buffer, char *str) {
    if (str == NULL) {
        // The NULL string is encoded as the empty string, i.e., with size 0
        return encode_size(buffer, 0);
    }

    size_t len = strlen(str);
    if (encode_size(buffer, len))
        return 1;
    if (ipc_buffer_write(buffer, str, len))
        return 1;
    return 0;
}

// Fit memory allocation of the decoded string `str` without exceeding maximum
// length `len`.
// This function allocates `str` and it is up to the caller to free the memory.
// The string is unallocated in case of errors.
// Returns `0` in case of success, `1` otherwise.
int alloc_decode_str(struct ipc_buffer *buffer, char **str) {
    size_t len = 0;
    *str = NULL;

    if (decode_size(buffer, &len))
        return 1;

    *str = malloc(len + 1);
    if (*str == NULL) {
        perror("Couldn't allocate string");
        ipc_buffer_invalidate(buffer);
        return 1;
    }
    if (ipc_buffer_read(buffer, *str, len)) {
        free(*str);
        *str = NULL;
        return 1;
    }

    (*str)[len] = '\0';
    return 0;
}

// -------------------------------- Encoding and decoding of a probe

int encode_probe(struct ipc_buffer *buffer, struct app_probe *probe) {
    if (!probe)
        return 1;

    int err = 0;
    err = encode_str(buffer, probe->path);
    err = encode_str(buffer, probe->symbol);
    err = encode_uint64(buffer, probe->offset);
    return err;
}

int decode_probe(struct ipc_buffer *buffer, struct app_probe *probe) {
    if (!probe)
        return 1;

    // Ensure all pointers can be freed in case some of the following
    // allocations fail
    bzero(probe, sizeof(struct app_probe));

    int err = 0;
    err = alloc_decode_str(buffer, &probe->path);
    err = alloc_decode_str(buffer, &probe->symbol);
    err = decode_uint64(buffer, &probe->offset);
    return err;
}

// -------------------------------- Encoding and decoding of arrays

// Encode an array of `n` elements of size `size` from `arr` to the buffer.
// Returns `0` on success, `1` otherwise.
int encode_array(struct ipc_buffer *buffer, void *arr, size_t n, size_t size, int (*encode_elem)(struct ipc_buffer *, void *)) {
    int err = encode_size(buffer, n);
    for (size_t i = 0; i < n; i++) {
        err = encode_elem(buffer, (char *)arr + i * size);
    }

    return err;
}

// Decode from the buffer an array of `n` elements of size `size` into `arr`.
// This function allocates `arr` and it is up to the caller to free the memory.
// Returns `0` on success, `1` otherwise.
int decode_array(struct ipc_buffer *buffer, void **arr, size_t *n, size_t elem_size, int (*decode_elem)(struct ipc_buffer *, void *)) {
    if (decode_size(buffer, n))
        return 1;

    *arr = calloc(*n, elem_size);
    if (*n && !(*arr))
        return 1;

    for (size_t i = 0; i < *n; i++) {
        if (decode_elem(buffer, (char *)*arr + i * elem_size))
            return 1;
    }

    return 0;
}

// -------------------------------- Encoding and decoding of different enums

// Encodes a `enum packet_type` as a `uint16_t`.
// Returns `0` in case of success, `1` otherwise.
int encode_packet_type(struct ipc_buffer *buffer, enum packet_type value) {
    return encode_uint16(buffer, (uint16_t)value);
}

// Encodes a `enum packet_type` as a `uint16_t`.
// Returns `0` in case of success, `1` otherwise.
int decode_packet_type(struct ipc_buffer *buffer, enum packet_type *value) {
    uint16_t tmp = 0;
    if (decode_uint16(buffer, &tmp))
        return 1;

    switch (tmp) {
    case PCK_ACK:
    case PCK_BYE:
    case PCK_ERR:
    case PCK_POL:
    case PCK_TASK:
    case PCK_TERM:
        *value = tmp;
        return 0;

    default:
        fprintf(stderr, "Invalid packet type: %d\n", tmp);
        ipc_buffer_invalidate(buffer);
        return 1;
    }
}

// Encodes a `enum task_filter_t` as a `uint16_t`.
// Returns `0` in case of success, `1` otherwise.
int encode_task_filter(struct ipc_buffer *buffer, enum task_filter_t value) {
    return encode_uint16(buffer, (uint16_t)value);
}

// Encodes a `enum task_filter_t` as a `uint16_t`.
// Returns `0` in case of success, `1` otherwise.
int decode_task_filter(struct ipc_buffer *buffer, enum task_filter_t *value) {
    uint16_t tmp = 0;
    if (decode_uint16(buffer, &tmp))
        return 1;

    switch (tmp) {
    case TASK_FILTER_NONE:
    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
    case TASK_FILTER_UID:
    case TASK_FILTER_CHILD:
    case TASK_FILTER_BINARY:
        *value = tmp;
        return 0;

    default:
        fprintf(stderr, "Invalid task filter: %d\n", tmp);
        ipc_buffer_invalidate(buffer);
        return 1;
    }
}

// Encodes a `enum mode` as a `uint16_t`.
// Returns `0` in case of success, `1` otherwise.
int encode_mode(struct ipc_buffer *buffer, enum mode value) {
    return encode_uint16(buffer, (uint16_t)value);
}

// Encodes a `enum mode` as a `uint16_t`.
// Returns `0` in case of success, `1` otherwise.
int decode_mode(struct ipc_buffer *buffer, enum mode *value) {
    uint16_t tmp = 0;
    if (decode_uint16(buffer, &tmp))
        return 1;

    switch (tmp) {
    case MODE_SECCOMP:
    case MODE_PHASING:
    case MODE_STACKING:
        *value = tmp;
        return 0;

    default:
        fprintf(stderr, "Invalid filter mode: %d\n", tmp);
        ipc_buffer_invalidate(buffer);
        return 1;
    }
}

// Encodes a `enum action` as a `uint16_t`.
// Returns `0` in case of success, `1` otherwise.
int encode_action(struct ipc_buffer *buffer, enum action value) {
    return encode_uint16(buffer, (uint16_t)value);
}

// Encodes a `enum action` as a `uint16_t`.
// Returns `0` in case of success, `1` otherwise.
int decode_action(struct ipc_buffer *buffer, enum action *value) {
    uint16_t tmp = 0;
    if (decode_uint16(buffer, &tmp))
        return 1;

    switch (tmp) {
    case ACTION_LOG:
    case ACTION_KILL_PROCESS:
    case ACTION_KILL_THREAD:
    case ACTION_ERRNO:
        *value = tmp;
        return 0;

    default:
        fprintf(stderr, "Invalid action: %d\n", tmp);
        ipc_buffer_invalidate(buffer);
        return 1;
    }
}

// -------------------------------- Encoding and decoding of `struct app_policy`

int encode_policy(struct ipc_buffer *buffer, struct app_policy *policy) {
    char *json = serialize_policy(policy);
    if (json == NULL) {
        ipc_buffer_invalidate(buffer);
        return 1;
    }
    int err = encode_str(buffer, json);
    free(json);
    return err;
}

int decode_policy(struct ipc_buffer *buffer, struct app_policy **policy) {
    char *json_str = NULL;
    if (alloc_decode_str(buffer, &json_str))
        return 1;
    *policy = parse_policy(json_str, false);
    free(json_str);
    return 0;
}

// -------------------------------- Encoding and decoding of `struct task_t`

// Encodes a `struct task_t` onto the buffer.
// Returns `0` in case of success, `1` otherwise.
int encode_task(struct ipc_buffer *buffer, struct task_t *task) {
    int err = 0; // Errors are propaagated, so we can reassign this variable

    // Encode filtering information
    err = encode_task_filter(buffer, task->filter_type);

    switch (task->filter_type) {
    case TASK_FILTER_NONE:
        // Nothing to encode
        break;
    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
    case TASK_FILTER_UID:
        err = encode_uint32(buffer, task->id);
        break;
    case TASK_FILTER_BINARY:
    case TASK_FILTER_CHILD:
        if (!task->command_and_args) {
            fprintf(stderr, "Filter by binary or child command without command "
                    "info\n");
            ipc_buffer_invalidate(buffer);
            return 1;
        }

        if (task->filter_type == TASK_FILTER_CHILD) {
            // For filtering by child command, we need to pass also the process
            // ID of the child process to the server
            err = encode_uint32(buffer, task->id);
        }

        // Encode only the path of the command (other arguments are not
        // needed by the server)
        err = encode_str(buffer, task->command_and_args[0]);
        break;
    }

    // Skipping uid, gid, and verbose since they are only needed on the
    // client-side
    err = encode_bool(buffer, task->tracing);

    if (task->tracing) {
        // Encode tracing information
        // Skipping duration, orig_syms, output, and to_reduce since they are
        // only needed on the client-side
        err = encode_mode(buffer, task->trace.mode);
        err = encode_array(buffer, task->trace.probes, task->trace.num_probes,
                           sizeof(struct app_probe), (int (*)(struct ipc_buffer *, void *))encode_probe);

    } else {
        // Encode enforce information
        // Skipping profiles_path since it is only needed on the client-side
        err = encode_action(buffer, task->enforce.action);
        err = encode_uint32(buffer, (uint32_t)task->enforce.error_code);
        err = encode_policy(buffer, task->enforce.policy);
    }

    return err;
}

int decode_task(struct ipc_buffer *buffer, struct task_t *task) {
    int err = 0;

    if (decode_task_filter(buffer, &task->filter_type))
        return 1;

    switch (task->filter_type) {
    case TASK_FILTER_NONE:
        // Nothing to decode
        break;

    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
        err = decode_uint32(buffer, &task->id);
        if (task->id > INT32_MAX) {
            ipc_buffer_invalidate(buffer);
            return 1;
        }
        break;

    case TASK_FILTER_UID:
        err = decode_uint32(buffer, &task->id);
        if (task->id >= INVALID_UID) {
            ipc_buffer_invalidate(buffer);
            return 1;
        }
        break;

    case TASK_FILTER_BINARY:
    case TASK_FILTER_CHILD:
        if (task->filter_type == TASK_FILTER_CHILD) {
            // This field is only used for filtering by child command to pass
            // the process ID of the child process
            err = decode_uint32(buffer, &task->id);
            if (task->id > INT32_MAX) {
                ipc_buffer_invalidate(buffer);
                return 1;
            }
        }

        task->command_and_args = calloc(2 /* cmd and term */, sizeof(char *));
        err = alloc_decode_str(buffer, &task->command_and_args[0]);
        break;
    }

    err = decode_bool(buffer, &task->tracing);

    if (task->tracing) {
        // Decode tracing information
        err = decode_mode(buffer, &task->trace.mode);
        err = decode_array(buffer, (void **)&task->trace.probes,
                           &task->trace.num_probes, sizeof(struct app_probe),
                           (int (*)(struct ipc_buffer *, void *))decode_probe);
    } else {
        err = decode_action(buffer, &task->enforce.action);

        uint32_t error_code;
        err = decode_uint32(buffer, &error_code);
        if (err || error_code > INT32_MAX) {
            ipc_buffer_invalidate(buffer);
            return 1;
        }
        task->enforce.error_code = (int)error_code;

        err = decode_policy(buffer, &task->enforce.policy);
    }

    return err;
}

// ---------------------------------------- Some recv utilities

bool has_peer_closed_connection(int sockfd) {
    char buffer;
    // If, when trying to read (with a PEEK to not consume data), we get 0,
    // then it means that the client has closed the connection.
    ssize_t n = recv(sockfd, &buffer, 1, MSG_PEEK);
    return n == 0;
}

// ---------------------------------------- Functions for sending and receiving data on sockets

// Receives an error code packet on `sockfd`.
// Returns `1` on error. Already prints helpful messages.
int recv_error_code(int sockfd, void **out) {
    char buf[sizeof(uint32_t)];
    struct ipc_buffer buffer = {
        .data = buf,
        .size = sizeof(uint32_t),
        .cur = buf,
    };
    ssize_t n = read(sockfd, buffer.data, buffer.size);
    if (n < 0) {
        perror("Could not read error code");
        return 1;
    }

    *out = malloc(sizeof(uint32_t));
    if (decode_uint32(&buffer, (uint32_t *)*out)) {
        fprintf(stderr, "Could not decode error code\n");
        return 1;
    }

    return 0;
}

// Receives a variable-size packet on `sockfd`.
// Returns `1` on error. Already prints helpful messages.
int recv_varsize_packet(int sockfd, enum packet_type type, void **out) {
    int err = 0;

    // Read and decode packet size
    size_t pkt_size = 0;

    char *buf = malloc(SIZE_FIELD_BYTES);
    struct ipc_buffer buffer = {
        .data = buf,
        .size = SIZE_FIELD_BYTES,
        .cur = buf,
    };

    ssize_t n = read(sockfd, buffer.data, buffer.size);
    if (n < 0) {
        err = 1;
        perror("Could not read packet size");
        goto cleanup;
    }

    if (decode_size(&buffer, &pkt_size)) {
        err = 1;
        fprintf(stderr, "Could not decode packet size\n");
        goto cleanup;
    }

    // Read entire packet
    buf = realloc(buf, pkt_size);
    buffer.data = buf;
    buffer.size = pkt_size;
    buffer.cur = buf;

    n = read(sockfd, buffer.data, buffer.size);
    if (n < 0) {
        err = 1;
        perror("Could not read packet");
        goto cleanup;
    }

    switch (type) {
    case PCK_POL:
        err = decode_policy(&buffer, (struct app_policy **)out);
        break;
    case PCK_TASK:
        *out = make_task();
        task_set_defaults((struct task_t *)*out);
        err = decode_task(&buffer, (struct task_t *)*out);
        break;
    default:
        err = 1;
        fprintf(stderr, "Invalid variable-size packet type: %d\n", type);
        break;
    }

cleanup:
    free(buf);
    return err;
}

int recv_packet(int sockfd, void **packet, enum packet_type *type) {
    char buf[PACKET_TYPE_BYTES];
    struct ipc_buffer buffer = {
        .data = buf,
        .size = PACKET_TYPE_BYTES,
        .cur = buf,
    };

    *packet = NULL;

    if (has_peer_closed_connection(sockfd)) {
        *type = PCK_BYE;
        return 0;
    }

    ssize_t n = read(sockfd, buffer.data, buffer.size);
    if (n < 0) {
        perror("Could not read from sockfd");
        goto error;
    }

    if (decode_packet_type(&buffer, type))
        goto error;

    switch (*type) {
    case PCK_ACK:
    case PCK_BYE:
    case PCK_TERM:
        break;
    case PCK_ERR:
        if (recv_error_code(sockfd, packet)) {
            fprintf(stderr, "Invalid error packet. Ignoring.\n");
            goto error;
        }
        break;
    case PCK_POL:
    case PCK_TASK:
        if (recv_varsize_packet(sockfd, *type, packet)) {
            fprintf(stderr, "Invalid packet. Ignoring.\n");
            goto error;
        }
        break;
    default:
        fprintf(stderr, "Invalid packet type %d\n", *type);
        goto error;
    }

    return 0;

error:
    free(*packet);
    *packet = NULL;
    *type = -1;
    return 1;
}

// Encode a variable-size packet onto `buffer`.
// Returns the new buffer address on success, `NULL` otherwise.
int encode_varsize_packet(struct ipc_buffer *buffer, void *out, enum packet_type type) {
    int err = 0;

    // Leave 2 bytes for the packet size
    struct ipc_buffer size_buffer = {
        .data = buffer->cur,
        .size = SIZE_FIELD_BYTES,
        .cur = buffer->cur,
    };

    buffer->cur += SIZE_FIELD_BYTES;
    char *start = buffer->cur;

    switch (type) {
    case PCK_POL:
        err = encode_policy(buffer, (struct app_policy *)out);
        break;
    case PCK_TASK:
        err = encode_task(buffer, (struct task_t *)out);
        break;
    default:
        err = 1;
        fprintf(stderr, "Invalid variable-size packet type: %d\n", type);
        break;
    }

    if (err) {
        errno = EINVAL;
        fprintf(stderr, "Could not encode variable-size packet.\n");
        return err;
    }

    // Now we can write the packet size
    size_t pkt_size = (size_t)(buffer->cur - start);
    return encode_size(&size_buffer, pkt_size);
}

int send_packet(int sockfd, void *packet, enum packet_type type) {
    char buf[PACKET_TYPE_BYTES + SIZE_FIELD_BYTES + MAX_PACKET_SIZE];
    struct ipc_buffer buffer = {
        .data = buf,
        .size = PACKET_TYPE_BYTES + SIZE_FIELD_BYTES + MAX_PACKET_SIZE,
        .cur = buf,
    };

    if (encode_packet_type(&buffer, type))
        return 1;

    switch (type) {
    case PCK_ACK:
    case PCK_BYE:
    case PCK_TERM:
        // Nothing to encode
        break;
    case PCK_ERR:
        // Encode error code
        if (encode_uint32(&buffer, *(uint32_t *)packet))
            return 1;
        break;

    case PCK_POL:
    case PCK_TASK:
        if (encode_varsize_packet(&buffer, packet, type))
            return 1;
        break;
    }

    ssize_t n = write(sockfd, buffer.data, (size_t)(buffer.cur - buffer.data));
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
