/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "syscalls.h"

const volatile pid_t targ_pid = 0;
const volatile pid_t targ_tgid = 0;
const volatile uid_t targ_uid = INVALID_UID;
const volatile bool wait_comm_init = 0;

const volatile bool is_stacking = false;

__u64 target_task_id = 0;

/*
 * Keep track of the tasks to trace and references to their syscall profiles
*/
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, (BPF_F_NO_PREALLOC));
    __type(key, int);
    __type(value, u32);
} tracee_map SEC(".maps");

// TODO: Upgrade stack map to a map of maps in order to support
// tracing of multiple tasks

/*
 * Stack holding the syscall profile identifiers
*/
struct {
    __uint(type, BPF_MAP_TYPE_STACK);
    __uint(key_size, 0);
    __type(value, u32);
    // TODO: Let userspace configure the max depth of the stack
    __uint(max_entries, 1024 /* max depth */);
} stack_map SEC(".maps");

/*
 * Bitmap-like array encoding the syscalls profiles
*/
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u8[NOF_SYSCALLS]);
    __uint(max_entries, 0 /* placeholder */);
} syscalls_map SEC(".maps");

/*
 * Get PID of the child process
*/
SEC("uprobe//proc/self/exe:attach_tracer")
void BPF_UPROBE(attach_tracer) {
    target_task_id = bpf_get_current_pid_tgid();
}

/*
 * Add task to the tracee task set and efficiently initialize the syscall
 * bitmap
*/
static __always_inline u32 *add_tracee_task(struct task_struct *task,
                                            u32 *state_id) {
    u32 root_state_id = 0;
    long err;

    if (is_stacking) {
        err = bpf_map_push_elem(&stack_map, &root_state_id, 0);
        if (err) {
            bpf_printk("Error pushing root state onto the stack");
            return NULL;
        }
    }

    return bpf_task_storage_get(&tracee_map, task, state_id,
                                BPF_LOCAL_STORAGE_GET_F_CREATE);
}

/*
 * Enable tracing after the execution of execve for the child process finishes
 * successfully
*/
static int do_sys_exit_execve(struct trace_event_raw_sys_exit *ctx) {
    struct task_struct *task;
    u64 task_id;
    u32 root_state_id = 0, *success;
    
    if (wait_comm_init && target_task_id) {
        task = bpf_get_current_task_btf();
        task_id = ((u64)task->tgid << 32) + task->pid;
        if (target_task_id == task_id && !ctx->ret) {
            // Mark current task as a tracee
            success = add_tracee_task(task, &root_state_id);
            if (!success) {
                bpf_printk("Error adding task to the tracee task set");
                return 1;
            }

            // Clean target task to avoid tracing other tasks with the same
            // task identifier when the tracee exits (very unlikely, but still
            // possible)
            target_task_id = 0;
        }
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_execve")
int tracepoint__syscalls__sys_exit_execve(struct trace_event_raw_sys_exit *ctx) {
    return do_sys_exit_execve(ctx);
}

SEC("tracepoint/syscalls/sys_exit_execveat")
int tracepoint__syscalls__sys_exit_execveat(struct trace_event_raw_sys_exit *ctx) {
    return do_sys_exit_execve(ctx);
}

/*
 * Inherit tracee status from the parent task
*/
SEC("tp_btf/sched_process_fork")
int BPF_PROG(tracepoint__sched__sched_process_fork, struct task_struct *parent,
             struct task_struct *child) {
    u32 *state_id, *success;

    state_id = bpf_task_storage_get(&tracee_map, parent, NULL, 0);
    if (state_id /* is tracee */) {
        // TODO: In stacking mode we should inherit the parent process stack
        success = add_tracee_task(child, state_id);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }
    }

    return 0;
}

/*
 * NOTE: Disabling tracing on task exit is not necessary since when a task is
 * deleted, the entry for that task is automatically removed.
 * 
 * See: https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_TASK_STORAGE/
*/

static __always_inline bool valid_uid(uid_t uid) {
    return uid != INVALID_UID;
}

static bool to_trace(pid_t pid, pid_t tgid) {
    uid_t uid;

    /* filters */
    if (wait_comm_init)
        // When running the tracee as a child process we activate tracing
        // after the successful execution of execve
        return false;
    if (targ_tgid && targ_tgid != tgid)
        return false;
    if (targ_pid && targ_pid != pid)
        return false;
    if (valid_uid(targ_uid)) {
        uid = (uid_t)bpf_get_current_uid_gid();
        if (targ_uid != uid) {
            return false;
        }
    }
    return true;
}

/*
 * Generic trigger representing a one-way application state transition (i.e.,
 * the need to store syscalls in a separate filter).
 *
 * By allowing the application state to only move foreward (i.e., from lower
 * to higher state identifiers) we can then replicate the expected behavior of
 * seccomp. Specifically, we can generate syscall filters that go from broader
 * to stricter never allowing to acquire privileges by moving to the next filter
*/
SEC("uprobe.multi")
// SEC("uprobe")
int trigger_state_transition(struct pt_regs *ctx) {
    struct task_struct *task = bpf_get_current_task_btf();
    u32 *state_id, new_state_id, *success;

    state_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (state_id /* is tracee */) {
        new_state_id = bpf_get_attach_cookie(ctx) + 1 /* root filter */;

        if (new_state_id > *state_id) {
            bpf_printk("Transitioning application state from %d to %d",
                       *state_id, new_state_id);

            *state_id = new_state_id;
        }

        return 0;
    }
    
    if (to_trace(task->pid, task->tgid)) {
        new_state_id = bpf_get_attach_cookie(ctx) + 1;
        success = add_tracee_task(task, &new_state_id);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

        bpf_printk("Initializing application state to %d", new_state_id);

        return 0;
    }

    return 0;
}

/*
 * Generic trigger activating a new application state associated with the
 * scope of the function.
 *
 * This allows us to generate tighter syscalls filters bound to specific
 * functions, but does not replicate the expected behavior of seccomp. Indeed,
 * on function exit, we go back to the previous broader filter
*/
SEC("uprobe.multi")
// SEC("uprobe")
int trigger_enter_state_transition(struct pt_regs *ctx) {
    struct task_struct *task = bpf_get_current_task_btf();
    u32 *state_id, zero = 0, new_state_id, *success;
    long err;

    state_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (state_id /* is tracee */) {
        new_state_id = bpf_get_attach_cookie(ctx) + 1 /* root filter */;

        err = bpf_map_push_elem(&stack_map, &new_state_id, 0);
        if (err) {
            bpf_printk("Error pushing state %d onto the stack", new_state_id);
            return 1;
        }

        // Update application state if and only if the push operation is
        // successful
        *state_id = new_state_id;

        bpf_printk("Entering %d", new_state_id);

        return 0;
    }

    if (to_trace(task->pid, task->tgid)) {
        new_state_id = bpf_get_attach_cookie(ctx) + 1 /* root filter */;

        // Init application state to the root state
        state_id = add_tracee_task(task, &zero);
        if (!state_id) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

        err = bpf_map_push_elem(&stack_map, &new_state_id, 0);
        if (err) {
            bpf_printk("Error pushing state %d onto the stack", new_state_id);
            return 1;
        }

        // Update application state if and only if the push operation is
        // successful
        *state_id = new_state_id;

        bpf_printk("Entering %d", new_state_id);

        return 0;
    }

    return 0;
}

/*
 * Generic trigger exiting the application state associated with the scope of
 * the function.
 *
 * This allows us to generate tighter syscalls filters bound to specific
 * functions, but does not replicate the expected behavior of seccomp. Indeed,
 * on function exit, we go back to the previous broader filter
*/
SEC("uretprobe.multi")
// SEC("uretprobe")
int trigger_exit_state_transition(struct pt_regs *ctx) {
    struct task_struct *task = bpf_get_current_task_btf();
    u32 *state_id, zero = 0, curr_state_id, old_state_id, *success;
    long err;

    state_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (state_id /* is tracee */) {
        if (*state_id == 0)  {
            bpf_printk("Flow integrity error: popping root state");
            return 1;
        }

        err = bpf_map_peek_elem(&stack_map, &curr_state_id);
        if (err) {
            bpf_printk("Error peeking state from the stack");
            return 1;
        }

        if (*state_id != curr_state_id ||
                *state_id != bpf_get_attach_cookie(ctx) + 1) {
            bpf_printk("Flow integrity error: application state mismatch");
            return 1;
        }

        // Pop state from the stack if and only if flow integrity check are
        // passed
        err = bpf_map_pop_elem(&stack_map, &curr_state_id);
        if (err) {
            bpf_printk("Error popping state from the stack");
            return 1;
        }

        err = bpf_map_peek_elem(&stack_map, &old_state_id);
        if (err) {
            bpf_printk("Error peeking state from the stack");
            return 1;
        }

        *state_id = old_state_id;

        bpf_printk("Exiting %d (going back to %d)", curr_state_id,
                   old_state_id);

        return 0;
    }

    if (to_trace(task->pid, task->tgid)) {
        // We can only assume the previous state was the root state

        success = add_tracee_task(task, &zero);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

        bpf_printk("Exiting %d (assume going back to %d)",
                   bpf_get_attach_cookie(ctx) + 1, zero);

        return 0;
    }

    return 0;
}

static __always_inline int get_current_syscall_bitmap(u8** syscalls) {
    struct task_struct *task = bpf_get_current_task_btf();
    u32 *state_id, *success, root_state_id = 0;
    u64 task_id;

    state_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (state_id /* is tracee */) {
        *syscalls = bpf_map_lookup_elem(&syscalls_map, state_id);
        if (*syscalls) {
            return 0;
        }
    }

    if (to_trace(task->pid, task->tgid)) {
        success = add_tracee_task(task, &root_state_id);
        *syscalls = bpf_map_lookup_elem(&syscalls_map, &root_state_id);
        if (!success || !(*syscalls)) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }
        return 0;
    }

    return 0;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(tracepoint__syscalls__sys_enter, struct pt_regs *regs,
             long syscall_id) {
    u8 *syscalls;
    int err = get_current_syscall_bitmap(&syscalls);
    if (err) {
        return 1;
    }

    if (syscalls) {
        if (syscall_id >= 0 && syscall_id < NOF_SYSCALLS) {
            syscalls[syscall_id] = true;
        }
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
