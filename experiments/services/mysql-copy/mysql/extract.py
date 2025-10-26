import sys
import json
import re
import os

def process_sysbench_output(output_files, name):
    """
    Processes Sysbench output files and generates a JSON.

    Args:
        output_files (list): A list of paths to Sysbench output files.
        name (str): The name to use for the "name" field in the JSON.

    Returns:
        str: A formatted JSON string.
    """
    results = {}
    for file_path in output_files:
        try:
            with open(file_path, 'r') as f:
                content = f.read()
                # Use regex to find the line with avg/stddev
                match = re.search(r'events \(avg/stddev\):\s+([\d.]+)/([\d.]+)', content)
                if match:
                    avg = float(match.group(1))
                    stddev = float(match.group(2))
                    results[os.path.basename(file_path)] = {
                        "events_avg": avg,
                        "events_stddev": stddev
                    }
                else:
                    results[os.path.basename(file_path)] = {
                        "error": "Could not find events (avg/stddev) line."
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

    json_output = process_sysbench_output(file_list, name_input)
    
    output_filename = "bench.json"
    with open(output_filename, 'w') as f:
        f.write(json_output)
    
    print(f"JSON output successfully written to {output_filename}")
