#ifndef TASK_H
#define TASK_H

#include <stddef.h>
#include <stdint.h>

#include "policy.h"

#define INVALID_ID (-1)

struct task_trace_t {
    long duration;
    char **syms;
    size_t num_syms;
    char *output;
    enum mode mode;
    bool to_reduce;
};

struct task_enforce_t {
    char *profiles_path;
    enum action action;
    int error_code;
    struct app_policy *policy;
};

enum task_filter_t {
    TASK_FILTER_NONE,
    TASK_FILTER_PID,
    TASK_FILTER_TID,
    TASK_FILTER_UID,
    TASK_FILTER_COMMAND,
};

struct task_t {
    uint32_t id;
    char **command_and_args;
    enum task_filter_t filter_type;
    bool keep_root;
    bool tracing;
    bool verbose;
    struct task_trace_t trace;
    struct task_enforce_t enforce;
};

struct task_t *make_task();
void task_set_defaults(struct task_t *task);
void free_task(struct task_t *packet);

#endif
