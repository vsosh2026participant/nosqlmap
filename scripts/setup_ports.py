import os
import re

def update_compose_files():
    base_dirs = ['services/vulnerable', 'services/normal']
    web_port_counter = 10000

    for base_dir in base_dirs:
        if not os.path.exists(base_dir):
            continue

        for scenario in sorted(os.listdir(base_dir)):
            scenario_dir = os.path.join(base_dir, scenario)
            if not os.path.isdir(scenario_dir):
                continue

            compose_path = os.path.join(scenario_dir, 'compose.yml')
            if not os.path.exists(compose_path):
                continue

            with open(compose_path, 'r') as f:
                lines = f.readlines()

            new_lines = []
            in_db_ports = False
            current_service = None

            for line in lines:
                stripped = line.strip()
                if not line.startswith(' ') and stripped.endswith(':'):
                    pass
                elif line.startswith('  ') and not line.startswith('   ') and stripped.endswith(':'):
                    current_service = stripped[:-1]

                if current_service == 'web' and 'ports:' in line:
                    new_lines.append(line)
                    continue

                if current_service == 'web' and '-' in line and ':' in line and '"' in line:
                    match = re.search(r'- "(\d+):(\d+)"', line)
                    if match:
                        internal_port = match.group(2)
                        new_lines.append(f'      - "{web_port_counter}:{internal_port}"\n')
                        web_port_counter += 1
                        continue

                if current_service in ['mongodb', 'redis', 'cassandra', 'elasticsearch']:
                    if 'ports:' in line:
                        in_db_ports = True
                        continue
                    if in_db_ports and line.strip().startswith('-'):
                        continue
                    if in_db_ports and not line.strip().startswith('-'):
                        in_db_ports = False

                new_lines.append(line)

            with open(compose_path, 'w') as f:
                f.writelines(new_lines)

if __name__ == '__main__':
    update_compose_files()
    print("Ports updated across all compose files.")
