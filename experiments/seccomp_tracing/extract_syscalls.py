import re
import subprocess
from collections import Counter

def get_audit_log_path():
    """
    Attempts to determine the path to the audit log file.
    """
    try:
        # Use ausearch to find the log path, it's more reliable
        result = subprocess.run(['sudo', 'ausearch', '-i', '-ts', 'today', '--raw'], capture_output=True, text=True, check=True)
        # The log path is often in the first line of ausearch's output
        first_line = result.stdout.split('\n')[0]
        match = re.search(r'file=(\S+)', first_line)
        if match:
            return match.group(1)
    except (subprocess.CalledProcessError, FileNotFoundError):
        # If ausearch fails, use the default path
        return '/var/log/audit/audit.log'

    return '/var/log/audit/audit.log'

def find_seccomp_denied_syscalls(log_path):
    """
    Parses the audit log file to find syscalls blocked by seccomp.
    """
    print(f"Analyzing log file: {log_path}...")
    
    # Regex to find AVC lines that contain seccomp and a syscall number
    # It looks for a pattern like: "type=AVC ... auid=... comm=... syscall=..."
    # Seccomp-enabled means the seccomp profile is active.
    # The AVC event type indicates a denial.
    seccomp_pattern = re.compile(r'type=AVC.*seccomp.*syscall=(\d+)')
    
    blocked_syscalls = []

    try:
        with open(log_path, 'r') as log_file:
            for line in log_file:
                match = seccomp_pattern.search(line)
                if match:
                    syscall_number = int(match.group(1))
                    blocked_syscalls.append(syscall_number)
    except FileNotFoundError:
        print(f"Error: The log file '{log_path}' was not found.")
        return

    if not blocked_syscalls:
        print("No seccomp-denied syscalls found in the log.")
        return

    # Map syscall numbers to their names
    syscall_names = {}
    try:
        # Get syscall names using 'ausyscall'
        result = subprocess.run(['ausyscall', '--dump'], capture_output=True, text=True, check=True)
        for line in result.stdout.split('\n'):
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0].isdigit():
                syscall_names[int(parts[0])] = parts[1]
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("Warning: ausyscall is not available. Only syscall numbers will be shown.")
    
    # Count the occurrences of each blocked syscall
    syscall_counts = Counter(blocked_syscalls)
    
    print("\n--- Summary of seccomp-denied syscalls ---")
    for syscall_number, count in syscall_counts.most_common():
        syscall_name = syscall_names.get(syscall_number, f"syscall_{syscall_number}")
        print(f"Syscall: {syscall_name} ({syscall_number}) - blocked {count} time(s)")

if __name__ == "__main__":
    log_file_path = get_audit_log_path()
    find_seccomp_denied_syscalls(log_file_path)
