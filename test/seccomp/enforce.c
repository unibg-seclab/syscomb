#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
    /* Block all non-matching syscalls */	
    scmp_filter_ctx ctx=seccomp_init(SCMP_ACT_ERRNO(EPERM));
    if (ctx==NULL) {
        perror("failed seccomp init");
        return 1;
    }

    /* Allow specific syscalls */
	int rc = 0;
	int syscall_numbers[] = {0, 1, 3, 9, 10, 11, 12, 17, 21, 39, 59, 158, 218, 228, 231, 257, 262, 273, 302, 318, 334};
	for (int i = 0; i < sizeof(syscall_numbers)/sizeof(syscall_numbers[0]); i++) {
		rc=seccomp_rule_add(ctx, SCMP_ACT_ALLOW, syscall_numbers[i], 0);
		if (rc<0) {
			perror("failed add rule");
			seccomp_release(ctx);
			return 1;
		}
	}

    /* Seccomp filter activation */    
    rc=seccomp_load(ctx);
    if (rc<0) {
        perror("failed seccomp load");
        seccomp_release(ctx);
        return 1;
    }
    /* Application logic here */
	execvp(argv[1], argv+1);

    seccomp_release(ctx);
    return 0;
}