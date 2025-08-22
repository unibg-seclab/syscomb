import sys
import re
import numpy as np
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages

def parse_sysbench_output(file_path):
    """
    Parses a sysbench output file to extract average and standard deviation
    of events.
    Returns a tuple (average, std_dev) or (None, None) if not found.
    """
    with open(file_path, 'r') as f:
        content = f.read()
        # Regex to find "events (avg/stddev): avg_value/std_dev_value"
        match = re.search(r'events \(avg/stddev\):\s+([\d.]+)/([\d.]+)', content)
        if match:
            avg = float(match.group(1))
            std_dev = float(match.group(2))
            return avg, std_dev
    return None, None

def create_bar_chart(data, labels, output_file):
    """
    Creates a grouped bar chart of average events with standard deviation
    and saves it to a PDF file.
    """
    if not data:
        print("No data to plot.")
        return

    # Unpack the data into separate lists for means and stds
    means = [item[0] for item in data]
    stds = [item[1] for item in data]

    # Plot settings
    n_groups = len(labels)
    fig, ax = plt.subplots(figsize=(10, 6))
    index = np.arange(n_groups)
    bar_width = 0.5
    opacity = 0.8
    
    # Define a list of colors
    colors = ['#1f77b4', '#ff7f0e', '#2ca02c'] # Blue, Orange, Green

    # Create the bars with different colors
    for i in range(n_groups):
        color = colors[i % len(colors)] # Cycle through the colors
        ax.bar(index[i], means[i], bar_width,
               alpha=opacity,
               color=color,
               yerr=stds[i],
               capsize=5,
               label=labels[i])

    # Customize the plot
    ax.set_xlabel('Input Files')
    ax.set_ylabel('Events per Second')
    ax.set_title('Sysbench Events per Second Comparison')
    ax.set_xticks(index)
    ax.set_xticklabels(labels)
    ax.legend()
    fig.tight_layout()

    # Save the chart to a PDF file
    pdf = PdfPages(output_file)
    pdf.savefig(fig)
    pdf.close()
    plt.close(fig)
    print(f"Chart successfully saved to {output_file}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python script_name.py file1.txt file2.txt ...")
        sys.exit(1)

    input_files = sys.argv[1:]
    all_data = []
    file_labels = []

    for file_path in input_files:
        try:
            avg, std_dev = parse_sysbench_output(file_path)
            if avg is not None and std_dev is not None:
                all_data.append((avg, std_dev))
                file_labels.append(file_path)
            else:
                print(f"Warning: 'events (avg/stddev)' data not found in file: {file_path}")
        except FileNotFoundError:
            print(f"Error: File not found: {file_path}")

    if all_data:
        output_pdf = "sysbench_comparison.pdf"
        create_bar_chart(all_data, file_labels, output_pdf)
