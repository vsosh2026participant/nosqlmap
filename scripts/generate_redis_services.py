import os
import json

base_package_json = {
  "name": "nosqlmap-redis-service",
  "version": "1.0.0",
  "description": "Redis test service for nosqlmap",
  "main": "server.js",
  "scripts": {
    "start": "node server.js"
  },
  "dependencies": {
    "express": "^4.21.1",
    "redis": "^4.6.10"
  }
}

base_compose_yml = """services:
  web:
    image: {IMAGE_NAME}
    build: .
    volumes:
      - .:/app
    command: npm start
    ports:
      - "{PORT}:3000"
    depends_on:
      - redis
    environment:
      - REDIS_URL=redis://redis:6379
  redis:
    image: redis:7-alpine
    ports:
      - "{REDIS_PORT}:6379"
"""

base_server_js_vuln = """const express = require('express');
const { createClient } = require('redis');
const app = express();

app.use(express.json());

const client = createClient({ url: process.env.REDIS_URL || 'redis://redis:6379' });
client.on('error', (err) => console.log('Redis Client Error', err));

async function init() {
  await client.connect();
  await client.set('admin_session', 'super-secret-token');
  await client.set('user_bob', 'bob-data');
  console.log('Redis connected and seeded');
}
init();

{VULN_CODE}

const PORT = 3000;
app.listen(PORT, () => { console.log(`Vulnerable Redis app listening on port ${PORT}`); });
"""

base_server_js_norm = """const express = require('express');
const { createClient } = require('redis');
const app = express();

app.use(express.json());

const client = createClient({ url: process.env.REDIS_URL || 'redis://redis:6379' });
client.on('error', (err) => console.log('Redis Client Error', err));

async function init() {
  await client.connect();
  await client.set('admin_session', 'super-secret-token');
  await client.set('user_bob', 'bob-data');
  console.log('Redis connected and seeded');
}
init();

{NORM_CODE}

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure Redis app listening on port ${PORT}`); });
"""

scenarios = [
    {
        "id": "redis-02-eval-lua",
        "description": "Lua Script Injection via EVAL",
        "vuln_code": """app.post('/api/lua', async (req, res) => {
  const { key } = req.body;
  try {
    const script = `return redis.call('GET', '${key}')`;
    const result = await client.sendCommand(['EVAL', script, '0']);
    res.json({ result });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/lua', async (req, res) => {
  const { key } = req.body;
  try {
    const script = `return redis.call('GET', KEYS[1])`;
    const result = await client.sendCommand(['EVAL', script, '1', key]);
    res.json({ result });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "vuln_port": 10200,
        "norm_port": 10300,
        "redis_port": 63791
    },
    {
        "id": "redis-05-keys-leak",
        "description": "Data leak via KEYS *",
        "vuln_code": """app.get('/api/search', async (req, res) => {
  const pattern = req.query.pattern;
  try {
    const keys = await client.keys(pattern);
    res.json({ keys });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/search', async (req, res) => {
  const pattern = req.query.pattern;
  if (typeof pattern !== 'string' || pattern.includes('*') || pattern.includes('?')) {
    return res.status(400).json({ error: 'Wildcards not allowed' });
  }
  try {
    const keys = await client.keys(`user_${pattern}`);
    res.json({ keys });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 4002,
        "redis_port": 6402
    },
    {
        "id": "redis-01-crlf-ssrf",
        "description": "CRLF Injection leading to SSRF/Command Execution",
        "vuln_code": """app.post('/api/cache', async (req, res) => {
  const { key, value } = req.body;
  try {
    await client.set(key, value);
    res.json({ status: 'cached' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/cache', async (req, res) => {
  const { key, value } = req.body;
  if (typeof key !== 'string' || key.includes('\\r') || key.includes('\\n')) {
      return res.status(400).json({ error: 'Invalid key' });
  }
  try {
    await client.set(key, value);
    res.json({ status: 'cached' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 4003,
        "redis_port": 6403
    },
    {
        "id": "redis-06-config-set",
        "description": "Configuration modification via CONFIG SET",
        "vuln_code": """app.post('/api/admin/config', async (req, res) => {
  const { param, value } = req.body;
  try {
    await client.configSet(param, value);
    res.json({ status: 'updated' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/admin/config', async (req, res) => {
  return res.status(403).json({ error: 'Dynamic config changes disabled' });
});""",
        "port": 4004,
        "redis_port": 6404
    },
    {
        "id": "redis-07-cache-poisoning",
        "description": "Cache Poisoning via key manipulation",
        "vuln_code": """app.post('/api/user/profile', async (req, res) => {
  const { userId, profileData } = req.body;
  try {
    await client.set(`user_${userId}`, profileData);
    res.json({ status: 'saved' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/profile', async (req, res) => {
  const userId = 'fixed_session_id';
  const { profileData } = req.body;
  try {
    await client.set(`user_${userId}`, profileData);
    res.json({ status: 'saved' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 4005,
        "redis_port": 6405
    },
    {
        "id": "redis-03-flushall",
        "description": "Data destruction via FLUSHALL injection",
        "vuln_code": """app.post('/api/cache/clear', async (req, res) => {
  const { command } = req.body;
  try {
    if (command.includes("FLUSH")) {
         await client.sendCommand([command]);
    }
    res.json({ status: 'cleared' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/cache/clear', async (req, res) => {
  return res.status(403).json({ error: 'Manual cache clear disabled' });
});""",
        "port": 4006,
        "redis_port": 6406
    },
    {
        "id": "redis-04-script-load",
        "description": "Persistent Lua injection via SCRIPT LOAD",
        "vuln_code": """app.post('/api/script', async (req, res) => {
  const { scriptContent } = req.body;
  try {
    const sha = await client.sendCommand(['SCRIPT', 'LOAD', scriptContent]);
    res.json({ sha });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/script', async (req, res) => {
  return res.status(403).json({ error: 'Dynamic script loading disabled' });
});""",
        "port": 4007,
        "redis_port": 6407
    },
    {
        "id": "redis-08-slaveof",
        "description": "Replication hijacking via SLAVEOF",
        "vuln_code": """app.post('/api/cluster/join', async (req, res) => {
  const { host, port } = req.body;
  try {
    await client.sendCommand(['SLAVEOF', host, port]);
    res.json({ status: 'replicating' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/cluster/join', async (req, res) => {
  return res.status(403).json({ error: 'Cluster management disabled via API' });
});""",
        "port": 4008,
        "redis_port": 6408
    },
    {
        "id": "redis-09-dos-debug",
        "description": "Denial of Service via DEBUG SEGFAULT",
        "vuln_code": """app.post('/api/debug', async (req, res) => {
  const { cmd } = req.body;
  try {
    await client.sendCommand(['DEBUG', cmd]);
    res.json({ status: 'executed' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/debug', async (req, res) => {
  return res.status(403).json({ error: 'Debug commands disabled' });
});""",
        "port": 4009,
        "redis_port": 6409
    },
    {
        "id": "redis-10-info-leak",
        "description": "Information disclosure via INFO command",
        "vuln_code": """app.get('/api/health', async (req, res) => {
  const section = req.query.section || 'all';
  try {
    const info = await client.info(section);
    res.json({ info });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/health', async (req, res) => {
  try {
    res.json({ status: 'healthy', service: 'redis_cache' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 4010,
        "redis_port": 6410
    }
]

def create_service(base_dir, scenario, is_vuln):
    dir_name = os.path.join(base_dir, scenario['id'])
    os.makedirs(dir_name, exist_ok=True)

    with open(os.path.join(dir_name, 'package.json'), 'w') as f:
        json.dump(base_package_json, f, indent=2)

    prefix = "vuln" if is_vuln else "norm"
    image_name = f"{prefix}-{scenario['id']}"
    with open(os.path.join(dir_name, 'Dockerfile'), 'w') as df:
        df.write("FROM node:20-alpine\nWORKDIR /app\nCOPY package.json .\nRUN npm install\nCOPY . .\nCMD [\"npm\", \"start\"]\n")

    with open(os.path.join(dir_name, 'compose.yml'), 'w') as f:
        base_port = scenario.get('port', 4000)
        port = base_port if is_vuln else base_port + 1000
        base_redis_port = scenario.get('redis_port', 6400)
        redis_port = base_redis_port if is_vuln else base_redis_port + 1000
        f.write(base_compose_yml.format(PORT=port, REDIS_PORT=redis_port, IMAGE_NAME=image_name))

    with open(os.path.join(dir_name, 'server.js'), 'w') as f:
        if is_vuln:
            f.write(base_server_js_vuln.replace('{VULN_CODE}', scenario['vuln_code']))
        else:
            f.write(base_server_js_norm.replace('{NORM_CODE}', scenario['norm_code']))

def main():
    vuln_dir = 'services/vulnerable'
    norm_dir = 'services/normal'
    for i, scenario in enumerate(scenarios):
        if 'vuln_port' not in scenario:
            scenario['vuln_port'] = 12000 + i
        if 'norm_port' not in scenario:
            scenario['norm_port'] = 13000 + i
        if 'redis_port' not in scenario:
            scenario['redis_port'] = 14000 + i

        create_service(vuln_dir, scenario, is_vuln=True)
        create_service(norm_dir, scenario, is_vuln=False)
        print(f"Generated {scenario['id']} (Ports: {scenario['vuln_port']}/{scenario['norm_port']})")

if __name__ == '__main__':
    main()
