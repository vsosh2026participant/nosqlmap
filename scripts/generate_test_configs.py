import os
import re
import json

def discover_endpoints(base_dirs):
    configs = {}

    for base_dir in base_dirs:
        is_vuln = 'vulnerable' in base_dir
        key_type = 'vulnerable' if is_vuln else 'normal'

        for scenario in os.listdir(base_dir):
            scenario_path = os.path.join(base_dir, scenario)
            if not os.path.isdir(scenario_path): continue

            server_js = os.path.join(scenario_path, 'server.js')
            compose_yml = os.path.join(scenario_path, 'compose.yml')

            if not os.path.exists(server_js) or not os.path.exists(compose_yml):
                continue

            port = 3000
            with open(compose_yml, 'r') as f:
                content = f.read()
                m = re.search(r'ports:\s*\n\s*- "(\d+):3000"', content)
                if m:
                    port = int(m.group(1))

            with open(server_js, 'r') as f:
                content = f.read()

            m = re.search(r'app\.(post|get)\([\'"]([^\'"]+)[\'"]', content)
            if not m: continue
            method = m.group(1).upper()
            path = m.group(2)

            path = re.sub(r':\w+', 'test', path)

            data = {}
            if method == 'POST':
                if 'req.body.query' in content: data = {"query": {"test": "test"}}
                elif 'req.body.filter' in content: data = {"filter": {"test": "test"}}
                elif 'req.body.conditions' in content: data = {"conditions": [{"test": "test"}]}
                elif '{ username, password } = req.body' in content or '{username, password} = req.body' in content:
                    data = {"username": "admin", "password": "password"}
                elif 'req.body.name' in content: data = {"name": "test"}
                elif 'req.body.schema' in content: data = {"schema": {"test": "test"}}
                elif 'req.body.code' in content: data = {"code": "return true;"}
                elif 'req.body.val' in content: data = {"val": "test"}
                elif 'req.body.tags' in content: data = {"tags": ["test"]}
                elif 'req.body.str' in content: data = {"str": '{"test":"test"}'}
                elif 'req.body.regex' in content: data = {"regex": "test"}
                elif 'req.body.key' in content: data = {"key": "test", "value": "test"}
                elif 'req.body.command' in content: data = {"command": "INFO"}
                elif 'req.body.scriptContent' in content: data = {"scriptContent": "return 1"}
                elif 'req.body.host' in content: data = {"host": "127.0.0.1", "port": "6379"}
                elif 'req.body.cmd' in content: data = {"cmd": "test"}
                elif 'req.body.userId' in content: data = {"userId": "1", "profileData": "test"}
                elif 'req.body.param' in content: data = {"param": "dir", "value": "/tmp"}
                else:
                    data = {"username": "admin", "password": "password", "query": {"test":"test"}}

            query_params = ""
            if method == 'GET':
                if 'req.query.username' in content or '{ username, password } = req.query' in content or '{username, password} = req.query' in content: query_params = "?username=admin&password=password"
                elif 'req.query.q' in content: query_params = "?q=test"
                elif 'req.query.name' in content: query_params = "?name=test"
                elif 'req.query.pattern' in content: query_params = "?pattern=test"
                elif 'req.query.user' in content: query_params = "?user=test"
                elif 'req.query.sortBy' in content: query_params = "?sortBy=test"
                elif 'req.query.search' in content or ('req.query' in content and 'search' in content): query_params = "?search=test"

            url = f"http://localhost:{port}{path}{query_params}"

            if scenario not in configs:
                configs[scenario] = {}

            configs[scenario][key_type] = {
                "url": url,
                "method": method,
                "data": data if method == 'POST' else None
            }

    return configs

configs = discover_endpoints(['services/vulnerable', 'services/normal'])
with open('test_configs.json', 'w') as f:
    json.dump(configs, f, indent=2)
print(f"Generated configs for {len(configs)} scenarios")
