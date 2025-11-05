#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>

#define NOF_SYSCALLS 512

int main (int argc, char *argv[]) {
	int status; 
	pid_t pid;
	struct user_regs_struct regs;
	int in_call = 0;
	char syscalls[NOF_SYSCALLS];

	memset(syscalls, 0, NOF_SYSCALLS);
	int syscall_numbers[] = {0, 1, 3, 9, 10, 11, 12, 17, 21, 39, 59, 158, 218, 228, 257, 262, 273, 302, 318, 334};
	for (int i = 0; i < sizeof(syscall_numbers)/sizeof(syscall_numbers[0]); i++) {
		syscalls[syscall_numbers[i]] = 1;
	}

	switch(pid = fork()) {
	case -1: 
		perror("fork");
		exit(1);
	case 0: /* in the child process */
		ptrace(PTRACE_TRACEME, 0, NULL, NULL);
		execvp(argv[1], argv+1);
	default: /* in the parent process */
		wait(&status);
		while(status == 1407) {
			ptrace(PTRACE_GETREGS, pid, NULL, &regs);
			if(!in_call) {
				if (!syscalls[regs.orig_rax]) {
					printf("Unauthorized System Call: %lld\n", regs.orig_rax);
					kill(pid, SIGKILL);
				}
				in_call = 1;
			}
			else {
				in_call = 0; 
			}
			ptrace(PTRACE_SYSCALL, pid, NULL, NULL); 
			wait(&status); 
		}
	}

	return 0; 
}