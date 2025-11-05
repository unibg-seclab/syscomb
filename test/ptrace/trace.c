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
				syscalls[regs.orig_rax] = 1;
				in_call = 1;
			}
			else {
				in_call = 0; 
			}
			ptrace(PTRACE_SYSCALL, pid, NULL, NULL); 
			wait(&status); 
		}
	}

	printf("Syscalls: ");
	for (int i = 0; i < NOF_SYSCALLS; i++) {
		if (syscalls[i]) {
			printf("%d ", i);
		}
	}
	printf("\n");
	fflush(stdout);

	return 0; 
}