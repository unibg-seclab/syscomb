#ifndef TASK_H
#define TASK_H

#include "policy.h"
#include <stddef.h>
#include <stdint.h>

#define INVALID_ID (-1)

struct task_trace_t {
    long duration;
    char **orig_syms;
    char **paths;
    char **syms;
    size_t *offsets;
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

struct task_t {
    uint32_t id;
    uid_t uid;
    gid_t gid;
    char **command_and_args;
    enum task_filter_t filter_type;
    bool tracing;
    bool verbose;
    struct task_trace_t trace;
    struct task_enforce_t enforce;
};

struct task_t *make_task();
void task_set_defaults(struct task_t *task);
int complete_task_info(struct task_t *task);
void free_task(struct task_t *task);
uint32_t get_nof_states(const struct task_t *task);
bool is_stacking(const struct task_t *task);
void print_task(const struct task_t *task, bool is_server_side);

#endif
