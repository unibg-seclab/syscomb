import sys
import json
import re
import os

def process_wrk_output(output_files, name):
    """
    Processes wrk output files and generates a JSON.

    Args:
        output_files (list): A list of paths to wrk output files.
        name (str): The name to use for the "name" field in the JSON.

    Returns:
        str: A formatted JSON string.
    """
    results = {}
    for file_path in output_files:
        try:
            with open(file_path, 'r') as f:
                content = f.read()
                
                # Regex to find latency statistics (Avg, Stdev, Max)
                latency_match = re.search(r'Latency\s+([\d.]+)([a-zA-Z]+)\s+([\d.]+)([a-zA-Z]+)\s+([\d.]+)([a-zA-Z]+)', content)
                
                # Regex to find requests per second
                rps_match = re.search(r'Requests/sec:\s+([\d.]+)', content)
                
                # Regex to find transfer rate
                transfer_match = re.search(r'Transfer/sec:\s+([\d.]+)([a-zA-Z]+/s)', content)

                if latency_match and rps_match:
                    avg_latency = float(latency_match.group(1))
                    avg_latency_unit = latency_match.group(2)
                    stddev_latency = float(latency_match.group(3))
                    stddev_latency_unit = latency_match.group(4)
                    
                    rps = float(rps_match.group(1))

                    result_data = {
                        "latency_avg": f"{avg_latency} {avg_latency_unit}",
                        "latency_stddev": f"{stddev_latency} {stddev_latency_unit}",
                        "requests_per_sec": rps
                    }
                    
                    if transfer_match:
                        transfer_rate = float(transfer_match.group(1))
                        transfer_unit = transfer_match.group(2)
                        result_data["transfer_per_sec"] = f"{transfer_rate} {transfer_unit}"
                    
                    results[os.path.basename(file_path)] = result_data
                else:
                    results[os.path.basename(file_path)] = {
                        "error": "Could not find key metrics (Latency or Requests/sec)."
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

    json_output = process_wrk_output(file_list, name_input)
    
    output_filename = "wrk_results.json"
    with open(output_filename, 'w') as f:
        f.write(json_output)
    
    print(f"JSON output successfully written to {output_filename}")
