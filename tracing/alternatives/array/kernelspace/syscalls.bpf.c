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
const volatile uid_t targ_uid = 0;
const volatile uid_t wait_comm_init = 0;

pid_t targ_comm_pid = 0;
bool enable_comm_tracing = false;

bool syscalls[NOF_SYSCALLS];	// false by default

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, (BPF_F_NO_PREALLOC));
    __type(key, int);
    __type(value, bool);
} tracee_map SEC(".maps");

/*
 * Get PID of the child process
*/
SEC("uprobe//proc/self/exe:attach_tracer")
int BPF_UPROBE(attach_tracer) {
	targ_comm_pid = bpf_get_current_pid_tgid();
	return 0;
}

/*
 * Enable tracing after the execution of execve for the child process finishes
 * successfully
*/
int do_sys_exit_execve(struct trace_event_raw_sys_exit *ctx) {
	pid_t pid;
	struct task_struct *task;
	void *res;
	
	if (wait_comm_init && targ_comm_pid) {
		pid = bpf_get_current_pid_tgid();
		if (targ_comm_pid == pid && !ctx->ret) {
			enable_comm_tracing = true;
			// Mark current task as a tracee
			task = bpf_get_current_task_btf();
			res = bpf_task_storage_get(&tracee_map, task, NULL,
									   BPF_LOCAL_STORAGE_GET_F_CREATE);
			if (!res) {
				bpf_printk("Error creating task local storage");
			}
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
void BPF_PROG(tracepoint__sched__sched_process_fork,
			  struct task_struct *parent, struct task_struct *child) {
	void *is_tracee, *res;
	is_tracee = bpf_task_storage_get(&tracee_map, parent, NULL, 0);
    if (is_tracee) {
        res = bpf_task_storage_get(&tracee_map, child, NULL,
								   BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (!res) {
			bpf_printk("Error creating task local storage");
		}
	}
}

/*
 * Disable tracing of the current task. It is used on process exit to free
 * any tracing configuration associated with the pid of the process.
 */
SEC("tp_btf/sched_process_exit")
void BPF_PROG(delete_trace_on_exit, struct task_struct *child) {
	struct task_struct *task = bpf_get_current_task_btf();
	long err = bpf_task_storage_delete(&tracee_map, task);
	if (err) {
		bpf_printk("Error deleting task local storage");
	}
}

static __always_inline bool valid_uid(uid_t uid) {
	return uid != INVALID_UID;
}

static __always_inline bool trace_allowed(u32 tgid, u32 pid) {
	u32 uid;

	/* filters */
	if (wait_comm_init && (!targ_comm_pid || targ_comm_pid != pid ||
			!enable_comm_tracing))
		return false;
	if (targ_tgid && targ_tgid != tgid)
		return false;
	if ((targ_pid && targ_pid != pid))
		return false;
	if (valid_uid(targ_uid)) {
		uid = (u32)bpf_get_current_uid_gid();
		if (targ_uid != uid) {
			return false;
		}
	}
	return true;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int tracepoint__raw_syscalls__sys_enter(struct trace_event_raw_sys_enter *ctx) {
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	u64 id = bpf_get_current_pid_tgid();
	/* use kernel terminology here for tgid/pid: */
	u32 tgid = id >> 32;
	u32 pid = id;

	if (trace_allowed(tgid, pid)) {
		long id = ctx->id;
		if (id >= 0 && id < NOF_SYSCALLS) {
			syscalls[id] = true;
		}
	}

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
