import numpy as np
import re

FILES = ['bench_baseline.txt', 'bench_seccomp.txt', 'bench_tracing_duration.txt', 'bench_enforcing_duration.txt', 'bench_enforcing_e_duration.txt'] #, 'out/seccomp', 'out/enforcing', 'out/enforcing_errno']

def extract_and_process_latency_data(lines):
    latencies = []
   
    for line in lines:
        line = line.strip()
        if not re.match('^[0-9]\\.[0-9]+', line):
            continue

        parts = line.split(':')
        min_lat, max_lat = parts[0].split(' - ')

        count = int(parts[1].strip())
        min_lat = float(min_lat)
        max_lat = float(max_lat)

        latencies.extend(np.linspace(min_lat, max_lat, count))
            
    return np.array(latencies)

for file in FILES:
    with open(file) as f:
        latencies = extract_and_process_latency_data(f.readlines())
        p90 = np.percentile(latencies, 90)
        p95 = np.percentile(latencies, 95)
        p99 = np.percentile(latencies, 99)

        print(f'====================== {file}')
        print(f"Mean latency: {np.mean(latencies):.6f} s")
        print(f"P90 = \033[1m{p90:.6f} s\033[0m")
        print(f"P95 = \033[1m{p95:.6f} s\033[0m")
        print(f"P99 = \033[1m{p99:.6f} s\033[0m")