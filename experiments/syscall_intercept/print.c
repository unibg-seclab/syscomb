#include <libsyscall_intercept_hook_point.h>
#include <stdio.h>
#include <syscall.h>
#include <errno.h>

static int
hook(long syscall_number,
			long arg0, long arg1,
			long arg2, long arg3,
			long arg4, long arg5,
			long *result)
{
	// Print syscall number to stdout
	char buffer[5];
	int len = snprintf(buffer, sizeof(buffer), "%ld\n", syscall_number);
	if (len > 0) {
		syscall_no_intercept(SYS_write, 2 /* stderr */, buffer, len);
	}

	// Pass syscall to the kernel
	return 1;
}

static __attribute__((constructor)) void
init(void)
{
	// Set up the callback function
	intercept_hook_point = hook;
}
