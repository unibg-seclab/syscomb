import sys
import json
import re
import os

def process_pgbench_output(output_files, name):
    """
    Processes pgbench output files and generates a JSON.

    Args:
        output_files (list): A list of paths to pgbench output files.
        name (str): The name to use for the "name" field in the JSON.

    Returns:
        str: A formatted JSON string.
    """
    results = {}
    for file_path in output_files:
        try:
            with open(file_path, 'r') as f:
                content = f.read()
                # Use regex to find the two specific lines
                avg_match = re.search(r'latency average = ([\d.]+) ms', content)
                stddev_match = re.search(r'latency stddev = ([\d.]+) ms', content)
                
                if avg_match and stddev_match:
                    avg_latency = float(avg_match.group(1))
                    stddev_latency = float(stddev_match.group(1))
                    results[os.path.basename(file_path)] = {
                        "latency_avg_ms": avg_latency,
                        "latency_stddev_ms": stddev_latency
                    }
                else:
                    results[os.path.basename(file_path)] = {
                        "error": "Could not find both latency average and stddev lines."
                    }
        except FileNotFoundError:
            results[os.path.basename(file_path)] = {
                "error": "File not found."
            }
        except Exception as e:
            results[os.path.basename(file_path)] = {
                "error": str(e)
            }
    
    final_output = {
        "name": name,
        "results": results
    }

    return json.dumps(final_output, indent=4)

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python script.py <name> <file1.txt> <file2.txt> ...")
        sys.exit(1)

    name_input = sys.argv[1]
    file_list = sys.argv[2:]

    json_output = process_pgbench_output(file_list, name_input)
    
    output_filename = "pgbench_results.json"
    with open(output_filename, 'w') as f:
        f.write(json_output)
    
    print(f"JSON output successfully written to {output_filename}")
