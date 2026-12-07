# Python SSH Log Analyzer

A lightweight command-line tool built with Python's standard library to parse SSH authentication logs, detect brute-force login attempts, and flag suspicious IP addresses based on a configurable failure threshold.

## Features

- **Regex-Based Log Parsing:** Extracts timestamps and source IP addresses from failed SSH login entries (`Failed password`), including repeated log entries.
- **IP Activity Aggregation:** Tracks total failed attempts, `first_seen`, and `last_seen` timestamps per IP address.
- **Configurable Alert Threshold:** Filters and reports only IP addresses that meet or exceed a specified number of failed attempts via CLI arguments (`--threshold`).
- **Zero External Dependencies:** Built using only Python standard libraries (`re`, `collections`, `argparse`).

## Project Structure

```text
python-log-analyzer/
├── analyzer.py                 # Main log analysis CLI script
├── sample_logs/
│   ├── auth_small.log          # Small mock log file for quick testing
│   └── auth_real.log           # Real-world OpenSSH dataset (from Loghub)
├── .gitignore
└── README.md
```

## Requirements

- Python 3.8 or higher

## Acknowledgments

- Real-world test log data (`auth_real.log`) sourced from the [Loghub OpenSSH dataset](https://github.com/logpai/loghub).

## Usage

Run the script from your terminal by passing the path to a log file:

```bash
python analyzer.py sample_logs/auth_small.log
```

### Custom Threshold

Use the `--threshold` flag to set the minimum number of failed login attempts required to flag an IP address (default is `5`):

```bash
python analyzer.py sample_logs/auth_real.log --threshold 3
```

### Example Output

```text
--- Security Log Analysis Report (Threshold >= 3) ---
IP Address: 52.80.34.196    | Failed Attempts: 5   | First_Seen: Dec 10 07:07:45 | Last_Seen: Dec 10 10:21:09
IP Address: 112.95.230.3    | Failed Attempts: 26  | First_Seen: Dec 10 07:27:52 | Last_Seen: Dec 10 07:28:51
IP Address: 183.62.140.253  | Failed Attempts: 286 | First_Seen: Dec 10 10:54:29 | Last_Seen: Dec 10 11:04:43
```