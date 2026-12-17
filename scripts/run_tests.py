import os
import re
import json
import subprocess
import time
import concurrent.futures
import socket
import sys
from datetime import datetime

BATCH_SIZE = 2
LOG_DIR = "logs"
RESULTS_FILE = "test_results.json"
HISTORY_FILE = "test_history.log"

def log_message(msg):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    formatted_msg = f"[{timestamp}] {msg}"
    print(formatted_msg)
    with open(HISTORY_FILE, "a") as f:
        f.write(formatted_msg + "\n")

def wait_for_port(url, timeout=90):
    port_match = re.search(r'localhost:(\d+)', url)
    if not port_match:
        return True
    port = int(port_match.group(1))
    start_time = time.time()
    while time.time() - start_time < timeout:
        try:
            with socket.create_connection(('localhost', port), timeout=1.0):
                time.sleep(2)
                return True
        except OSError:
            time.sleep(1.0)
    return False

def run_nosqlmap(url, method, data, scenario_id):
    out_dir = f"/tmp/nosqlmap_{scenario_id}"
    cmd = [
        "./target/release/nosqlmap",
        "-u", url,
        "-X", method,
        "--batch",
        "--level", "5",
        "--risk", "3",
        "--threads", "4",
        "--flush-session",
        "--output-dir", out_dir
    ]
    if data:
        cmd.extend(["--data", json.dumps(data), "-H", "Content-Type: application/json"])

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        output = result.stdout + result.stderr

        if result.returncode != 0 and "Potential NoSQL injection identified:" not in output:
             return "ERROR", output

        success_indicators = [
            "Potential NoSQL injection identified:",
            "--- Findings ---"
        ]

        found = any(ind in output for ind in success_indicators)
        return "FOUND" if found else "NOT_FOUND", output
    except subprocess.TimeoutExpired:
        return "ERROR", "TIMEOUT"
    except Exception as e:
        return "ERROR", str(e)

def test_single_config(scenario_id, config_type, config):
    if not wait_for_port(config['url']):
        return scenario_id, config_type, "ERROR", "Port timeout"

    time.sleep(1)
    status, output = run_nosqlmap(config['url'], config['method'], config['data'], f"{config_type}_{scenario_id}")
    return scenario_id, config_type, status, output

def main():
    os.makedirs(LOG_DIR, exist_ok=True)

    if not os.path.exists('test_configs.json'):
        log_message("Error: test_configs.json not found")
        sys.exit(1)

    with open('test_configs.json') as f:
        configs = json.load(f)

    all_scenarios = list(configs.keys())
    scenarios = [s for s in all_scenarios if not (s.startswith("es-") or s.startswith("cass-"))]
    scenarios.sort()

    current_results = {"TP": [], "FP": [], "TN": [], "FN": [], "NA": []}

    log_message(f"Starting test run: {len(scenarios)} scenarios, batches of {BATCH_SIZE}")

    for i in range(0, len(scenarios), BATCH_SIZE):
        batch = scenarios[i:i + BATCH_SIZE]
        log_message(f"Batch: {batch}")

        subprocess.run(["python3", "manage_services.py", "up"] + batch, capture_output=True, text=True)

        try:
            futures = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=BATCH_SIZE * 2) as executor:
                for s in batch:
                    v_conf = configs[s].get('vulnerable')
                    n_conf = configs[s].get('normal')
                    if v_conf:
                        futures.append(executor.submit(test_single_config, s, 'vuln', v_conf))
                    if n_conf:
                        futures.append(executor.submit(test_single_config, s, 'norm', n_conf))

                for future in concurrent.futures.as_completed(futures):
                    s, config_type, status, output = future.result()
                    full_name = f"{config_type}/{s}"

                    if status == "ERROR":
                        current_results["NA"].append(full_name)
                        log_message(f"[N/A] {full_name}")
                        with open(f"{LOG_DIR}/{config_type}_{s}_error.log", "w") as f: f.write(output)
                    elif config_type == 'vuln':
                        if status == "FOUND":
                            current_results["TP"].append(s)
                            log_message(f"[TP] {full_name}")
                        else:
                            current_results["FN"].append(s)
                            log_message(f"[FN] {full_name}")
                            with open(f"{LOG_DIR}/{s}_vuln_miss.log", "w") as f: f.write(output)
                    else:
                        if status == "FOUND":
                            current_results["FP"].append(s)
                            log_message(f"[FP] {full_name}")
                            with open(f"{LOG_DIR}/{s}_norm_fp.log", "w") as f: f.write(output)
                        else:
                            current_results["TN"].append(s)
                            log_message(f"[TN] {full_name}")
        finally:
            subprocess.run(["python3", "manage_services.py", "down"] + batch, capture_output=True)

    log_message("="*40)
    log_message("SUMMARY")
    log_message("="*40)
    log_message(f"TP: {len(current_results['TP'])}")
    log_message(f"TN: {len(current_results['TN'])}")
    log_message(f"FP: {len(current_results['FP'])}")
    log_message(f"FN: {len(current_results['FN'])}")
    log_message(f"N/A: {len(current_results['NA'])}")

    with open(RESULTS_FILE, 'w') as f:
        json.dump(current_results, f, indent=2)

if __name__ == '__main__':
    main()
