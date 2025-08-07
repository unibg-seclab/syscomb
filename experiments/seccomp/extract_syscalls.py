import re
import subprocess
from collections import Counter
import os
import glob
import json

def get_audit_log_files():
    """
    Finds all audit log files, including rotated ones.
    Returns a list of file paths.
    """
    log_dir = '/var/log/audit'
    log_files = []

    if not os.path.isdir(log_dir):
        print(f"Error: The directory '{log_dir}' was not found.")
        return log_files
    
    log_files = glob.glob(os.path.join(log_dir, 'audit.log*'))

    if not log_files:
        print(f"No audit log files found in '{log_dir}'.")
    
    log_files.sort(reverse=True)
    
    return log_files

def get_syscall_names():
    """
    Retrieves a dictionary mapping syscall numbers to their names using 'ausyscall'.
    """
    syscall_names = {}
    try:
        result = subprocess.run(['ausyscall', '--dump'], capture_output=True, text=True, check=True)
        for line in result.stdout.split('\n'):
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0].isdigit():
                syscall_names[int(parts[0])] = parts[1]
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("Warning: 'ausyscall' is not available. Only syscall numbers will be shown in the output.")
    
    return syscall_names

def analyze_seccomp_logs(log_files, output_filename="traced_syscalls.json"):
    """
    Parses a list of audit log files, finds syscalls filtered by seccomp,
    and saves the results to a JSON file.
    """
    if not log_files:
        print("No log files to analyze.")
        return

    print("Analyzing the following log files:")
    for f in log_files:
        print(f"- {f}")
    
    seccomp_pattern = re.compile(r'type=SECCOMP.*syscall=(\d+)')
    all_filtered_syscalls = []

    for log_path in log_files:
        try:
            with open(log_path, 'r', errors='ignore') as log_file:
                for line in log_file:
                    match = seccomp_pattern.search(line)
                    if match:
                        syscall_number = int(match.group(1))
                        all_filtered_syscalls.append(syscall_number)
        except FileNotFoundError:
            print(f"Error: The log file '{log_path}' was not found. Skipping.")
        except PermissionError:
            print(f"Error: Permission denied for '{log_path}'. Please run the script with 'sudo'. Skipping.")
        except Exception as e:
            print(f"An unexpected error occurred while reading '{log_path}': {e}. Skipping.")

    if not all_filtered_syscalls:
        print("No syscalls filtered by SECCOMP found across all log files.")
        return

    syscall_names = get_syscall_names()
    syscall_counts = Counter(all_filtered_syscalls)
    
    output_data = {
        "total_filtered_syscalls": len(all_filtered_syscalls),
        "total_unique_syscalls": len(syscall_counts),
        "syscall_summary": []
    }
    
    for syscall_number, count in syscall_counts.most_common():
        syscall_name = syscall_names.get(syscall_number, f"syscall_{syscall_number}")
        output_data["syscall_summary"].append({
            "name": syscall_name,
            "number": syscall_number,
            "blocked_count": count
        })
        
    try:
        with open(output_filename, 'w') as json_file:
            json.dump(output_data, json_file, indent=4)
        print(f"\nReport successfully saved to '{output_filename}'.")
    except IOError as e:
        print(f"Error writing JSON file: {e}")

if __name__ == "__main__":
    log_file_list = get_audit_log_files()
    analyze_seccomp_logs(log_file_list)