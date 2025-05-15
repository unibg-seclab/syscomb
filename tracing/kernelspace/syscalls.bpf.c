/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "syscalls.h"

#define ENOENT 2

const volatile pid_t targ_pid = 0;
const volatile pid_t targ_tgid = 0;
const volatile uid_t targ_uid = INVALID_UID;
const volatile bool wait_comm_init = 0;

const volatile bool is_stacking = false;

__u64 target_task_id = 0;
__u32 tracee_cnt = 0;

/*
 * Keep track of the tasks to trace and references to their syscall profiles
*/
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, (BPF_F_NO_PREALLOC));
    __type(key, int);
    __type(value, u32);
} tracee_map SEC(".maps");

/*
 * Stack holding the syscall profile identifiers
*/
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(key_size, sizeof(int));
    __uint(value_size, sizeof(int));
    __uint(max_entries, 1 /* placeholder */);
    /* anonymous inner map */
    __array(values, struct {
        __uint(type, BPF_MAP_TYPE_STACK);
        __uint(key_size, 0);
        __type(value, u32);
        __uint(max_entries, 1 /* placeholder */);
    });
} stacks_map SEC(".maps");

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
static __always_inline u32 *add_tracee_task(struct task_struct *task, u32 *id) {
    struct bpf_map *stack_map, *parent_stack_map;
    u32 root_state_id = 0, tmp[MAX_STACK_DEPTH], *stack_id, *state_id;
    int i;
    long err;

    if (is_stacking) {
        // TODO: Acquire lock on the tracee_cnt

        stack_map = bpf_map_lookup_elem(&stacks_map, &tracee_cnt);
        if (!stack_map) {
            bpf_printk("Error retrieving stack %d", tracee_cnt);
            return NULL;
        }

        if (!id) {
            // New tracee
            // Init new stack map with root state
            err = bpf_map_push_elem(stack_map, &root_state_id, 0);
            if (err) {
                bpf_printk("Error pushing root state onto the stack");
                return NULL;
            }
        } else {
            // Inherit copy of the stack from the parent
            // Init new stack map with replica of the inherited stack

            // NOTE: This happens when the parent task executes fork/clone
            // syscalls, so we can safely change the parent stack without
            // repercussions with its syscall filtering

            parent_stack_map = bpf_map_lookup_elem(&stacks_map, id);
            if (!parent_stack_map) {
                bpf_printk("Error retrieving stack %d", *id);
                return NULL;
            }

            // Copy parent task stack to a temporary buffer
            for (i = 0; i < MAX_STACK_DEPTH; i++) {
                err = bpf_map_pop_elem(parent_stack_map, &tmp[i]);
                if (err) {
                    if (err != -ENOENT) {
                        bpf_printk("Error emptying the stack");
                        return NULL;
                    }

                    // NOTE: The bpf_map_pop_elem helper returns -ENOENT when the stack
                    // is empty, so we use it to exit early from the loop
                    break;
                }
            }

            // Fill parent and child task stacks from the temporary buffer
            while (i) {
                i--;

                err = bpf_map_push_elem(parent_stack_map, &tmp[i], 0);
                err |= bpf_map_push_elem(stack_map, &tmp[i], 0);
                if (err) {
                    bpf_printk("Error copying stack from parent to child");
                    return NULL;
                }
            }
        }

        stack_id = bpf_task_storage_get(&tracee_map, task, &tracee_cnt,
                                        BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (!stack_id) {
            return NULL;
        }

        tracee_cnt++;

        // TODO: Free lock on the tracee_cnt

        return stack_id;
    }

    state_id = (id ? id : &root_state_id); // default to root state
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
    u32 *success;
    
    if (wait_comm_init && target_task_id) {
        task = bpf_get_current_task_btf();
        task_id = ((u64)task->tgid << 32) + task->pid;
        if (target_task_id == task_id && !ctx->ret) {
            // Mark current task as a tracee
            success = add_tracee_task(task, NULL);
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
    u32 *id /* state/stack id */, *success;

    id = bpf_task_storage_get(&tracee_map, parent, NULL, 0);
    if (id /* is tracee */) {
        success = add_tracee_task(child, id);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }
    }

    return 0;
}

/*
 * Cleanup stack dedicated to the tracee task when operating in stacking mode
 *
 * NOTE: Disabling tracing on task exit is not necessary since when a task is
 * deleted, the entry for that task is automatically removed.
 * 
 * See: https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_TASK_STORAGE/
*/
SEC("tp_btf/sched_process_exit")
int BPF_PROG(tracepoint__sched__sched_process_exit, struct task_struct *task) {
    u32 *stack_id, tmp;
    struct bpf_map *stack_map;
    int i;
    long err;

    if (!is_stacking) {
        return 0;
    }

    // Retrieve the identifier of the stack
    stack_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (!stack_id) {
        return 0;
    }

    // Retrieve the stack map
    stack_map = bpf_map_lookup_elem(&stacks_map, stack_id);
    if (!stack_map) {
        bpf_printk("Error retrieving stack %d", *stack_id);
        return 1;
    }

    // TODO: Acquire lock on the tracee_cnt

    // Empty the stack map
    for (i = 0; i < MAX_STACK_DEPTH; i++) {
        err = bpf_map_pop_elem(stack_map, &tmp);
        if (err) {
            if (err != -ENOENT) {
                bpf_printk("Error emptying the stack");
                return 1;
            }

            // NOTE: The bpf_map_pop_elem helper returns -ENOENT when the stack
            // is empty, so we use it to exit early from the loop
            break;
        }
    }

    tracee_cnt--;

    // TODO: Free lock on the tracee_cnt

    return 0;
}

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
    u32 *stack_id, new_state_id, *success;
    struct bpf_map *stack_map;
    long err;

    stack_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (stack_id /* is tracee */) {
        stack_map = bpf_map_lookup_elem(&stacks_map, stack_id);
        if (!stack_map) {
            bpf_printk("Error retrieving stack %d", stack_id);
            return 1;
        }

        new_state_id = bpf_get_attach_cookie(ctx) + 1 /* root filter */;

        err = bpf_map_push_elem(stack_map, &new_state_id, 0);
        if (err) {
            bpf_printk("Error pushing state %d onto the stack", new_state_id);
            return 1;
        }

        bpf_printk("Entering %d", new_state_id);

        return 0;
    }

    if (to_trace(task->pid, task->tgid)) {
        // Init application state to the root state
        stack_id = add_tracee_task(task, NULL);
        if (!stack_id) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

        stack_map = bpf_map_lookup_elem(&stacks_map, stack_id);
        if (!stack_map) {
            bpf_printk("Error retrieving stack %d", stack_id);
            return 1;
        }

        new_state_id = bpf_get_attach_cookie(ctx) + 1 /* root filter */;

        err = bpf_map_push_elem(stack_map, &new_state_id, 0);
        if (err) {
            bpf_printk("Error pushing state %d onto the stack", new_state_id);
            return 1;
        }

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
    u32 *stack_id, curr_state_id, old_state_id, *success;
    struct bpf_map *stack_map;
    long err;

    stack_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (stack_id /* is tracee */) {
        stack_map = bpf_map_lookup_elem(&stacks_map, stack_id);
        if (!stack_map) {
            bpf_printk("Error retrieving stack %d", stack_id);
            return 1;
        }

        err = bpf_map_peek_elem(stack_map, &curr_state_id);
        if (err) {
            bpf_printk("Error peeking state from the stack");
            return 1;
        }

        // NOTE: The following flow integrity checks can be failed when tracing
        // existing processes
        // TODO: Handle these specific cases by logging the issue but without
        // the early return

        if (curr_state_id == 0 /* root state */) {
            bpf_printk("Flow integrity error: popping root state");
            return 1;
        }

        if (curr_state_id != bpf_get_attach_cookie(ctx) + 1) {
            bpf_printk("Flow integrity error: application state mismatch");
            return 1;
        }

        // Pop state from the stack if and only if flow integrity check are
        // passed
        err = bpf_map_pop_elem(stack_map, &curr_state_id);
        if (err) {
            bpf_printk("Error popping state from the stack");
            return 1;
        }

        err = bpf_map_peek_elem(stack_map, &old_state_id);
        if (err) {
            bpf_printk("Error peeking state from the stack");
            return 1;
        }

        bpf_printk("Exiting %d (going back to %d)", curr_state_id,
                   old_state_id);

        return 0;
    }

    if (to_trace(task->pid, task->tgid)) {
        // We can only assume the previous state was the root state

        success = add_tracee_task(task, NULL);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

        bpf_printk("Exiting %d (assume going back to 0)",
                   bpf_get_attach_cookie(ctx) + 1);

        return 0;
    }

    return 0;
}

static __always_inline int get_current_syscall_bitmap(u8** syscalls) {
    struct task_struct *task = bpf_get_current_task_btf();
    u32 *stack_id, curr_state_id, *state_id = NULL, *success, root_state_id = 0;
    struct bpf_map *stack_map;
    long err;

    if (is_stacking) {
        stack_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
        if (stack_id) {
            // Retrieve stack map of the current task
            stack_map = bpf_map_lookup_elem(&stacks_map, stack_id);
            if (!stack_map) {
                bpf_printk("Error retrieving stack %d", stack_id);
                return 1;
            }

            // Get application state from the top of the stack map
            err = bpf_map_peek_elem(stack_map, &curr_state_id);
            if (err) {
                bpf_printk("Error peeking state from the stack");
                return 1;
            }

            state_id = &curr_state_id;
        }
    } else {
        // Get application state from the tracee map
        state_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    }

    if (state_id /* is tracee */) {
        *syscalls = bpf_map_lookup_elem(&syscalls_map, state_id);
        if (*syscalls) {
            return 0;
        }
    }

    if (to_trace(task->pid, task->tgid)) {
        success = add_tracee_task(task, NULL);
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
