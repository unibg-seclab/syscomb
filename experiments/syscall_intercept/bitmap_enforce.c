#include <libsyscall_intercept_hook_point.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syscall.h>
#include <errno.h>

#define NOF_SYSCALLS 512

static char* syscalls = 0;

int printf_no_intercept(int syscall_number) {
	char buffer[5];
	int len = snprintf(buffer, sizeof(buffer), "%d ", syscall_number);
	if (len > 0) {
		syscall_no_intercept(SYS_write, 1 /* stdout */, buffer, len);
	}
	return len;
}



static int
hook(long syscall_number,
			long arg0, long arg1,
			long arg2, long arg3,
			long arg4, long arg5,
			long *result)
{
	if(syscalls[syscall_number] == 1) {
		// Pass syscall to the kernel
		return 1;
	} else {
		return -EPERM;
	}

	//if (syscall_number == 231) {
	//	for (int i = 0; i < NOF_SYSCALLS; i++) {
	//		if (syscalls[i]) {
	//			printf_no_intercept(i);
	//		}
	//	}
	//}

	// Pass syscall to the kernel
	// return 1;
}

static __attribute__((constructor)) void
init(void)
{
	syscalls = malloc(NOF_SYSCALLS);
	syscalls = memset(syscalls, 0, NOF_SYSCALLS); // Deny all
	syscalls[1] = 1; 	// allow
	syscalls[39] = 1; 	// allow
	syscalls[231] = 1;	// allow
	syscalls[262] = 1;	// allow

	// Set up the callback function
	intercept_hook_point = hook;
}
