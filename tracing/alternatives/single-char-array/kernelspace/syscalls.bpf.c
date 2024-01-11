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

// char syscalls[NOF_SYSCALLS];	// zero by default

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NOF_SYSCALLS);
	__type(key, u32);
	__type(value, char);
} syscalls_map SEC(".maps");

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
SEC("tracepoint/syscalls/sys_exit_execve")
int tracepoint__syscalls__sys_exit_execve(struct trace_event_raw_sys_exit *ctx)
{
	if (wait_comm_init && targ_comm_pid) {
		pid_t pid = bpf_get_current_pid_tgid();
		if (targ_comm_pid == pid && !ctx->ret) {
			enable_comm_tracing = true;
		}
	}
	return 0;
}

/*
 * Enable tracing after the execution of execve for the child process finishes
 * successfully
*/
SEC("tracepoint/syscalls/sys_exit_execveat")
int tracepoint__syscalls__sys_exit_execveat(struct trace_event_raw_sys_exit *ctx)
{
	if (wait_comm_init && targ_comm_pid) {
		pid_t pid = bpf_get_current_pid_tgid();
		if (targ_comm_pid == pid && !ctx->ret) {
			enable_comm_tracing = true;
		}
	}
	return 0;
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
int tracepoint__raw_syscalls__sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	/* use kernel terminology here for tgid/pid: */
	u32 tgid = id >> 32;
	u32 pid = id;

	if (trace_allowed(tgid, pid)) {
		// TODO: Consider using a bitmap instead of a bytemap
		long id = ctx->id;
		if (id >= 0 && id < NOF_SYSCALLS) {
			// syscalls[id] = 1;
			char value = 1;
			bpf_map_update_elem(&syscalls_map, &id, &value, BPF_ANY);
		}
	}

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
