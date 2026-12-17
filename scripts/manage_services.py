import os
import sys
import subprocess
import concurrent.futures

def manage_single(path, action):
    if not os.path.exists(os.path.join(path, 'compose.yml')):
        return
    print(f"{action}ing {path}...")

    project_prefix = "vuln" if "vulnerable" in path else "norm"
    project_name = f"{project_prefix}-{os.path.basename(path)}"

    cmd = ["docker", "compose", "-p", project_name, action]
    if action == 'down':
        cmd.append("-v")
    elif action == 'up':
        cmd.append("-d")
        cmd.append("--no-build")
    subprocess.run(cmd, cwd=path, capture_output=True)

def manage(action, filters=None):
    base_dirs = ['services/vulnerable', 'services/normal']
    all_paths = []
    for base_dir in base_dirs:
        if not os.path.exists(base_dir):
            continue
        scenarios = sorted(os.listdir(base_dir))
        for scenario in scenarios:
            if filters and scenario not in filters:
                continue
            if not filters and (scenario.startswith("es-") or scenario.startswith("cass-")):
                continue
            path = os.path.join(base_dir, scenario)
            if os.path.isdir(path):
                all_paths.append(path)

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(manage_single, path, action) for path in all_paths]
        concurrent.futures.wait(futures)

if __name__ == '__main__':
    if len(sys.argv) < 2 or sys.argv[1] not in ['up', 'down', 'build']:
        print("Usage: ./manage_services.py [up|down|build] [scenario1 scenario2 ...]")
        sys.exit(1)

    action = sys.argv[1]
    filters = sys.argv[2:] if len(sys.argv) > 2 else None
    manage(action, filters)
