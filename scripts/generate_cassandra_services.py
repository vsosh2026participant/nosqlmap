import os
import json

base_package_json = {
  "name": "nosqlmap-cassandra-service",
  "version": "1.0.0",
  "description": "Cassandra test service for nosqlmap",
  "main": "server.js",
  "scripts": {
    "start": "node server.js"
  },
  "dependencies": {
    "express": "^4.21.1",
    "cassandra-driver": "^4.7.2"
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
      cassandra:
        condition: service_healthy
    environment:
      - CASSANDRA_CONTACT_POINTS=cassandra
  cassandra:
    image: cassandra:4.1
    ports:
      - "{CASSANDRA_PORT}:9042"
    environment:
      - CASSANDRA_CLUSTER_NAME=TestCluster
    healthcheck:
      test: ["CMD-SHELL", "[ $$(nodetool statusgossip) = running ]"]
      interval: 30s
      timeout: 10s
      retries: 5
"""

base_server_js_vuln = """const express = require('express');
const cassandra = require('cassandra-driver');
const app = express();

app.use(express.json());

const client = new cassandra.Client({
  contactPoints: [process.env.CASSANDRA_CONTACT_POINTS || 'cassandra'],
  localDataCenter: 'datacenter1'
});

async function init() {
  try {
    await client.execute("CREATE KEYSPACE IF NOT EXISTS testks WITH REPLICATION = { 'class' : 'SimpleStrategy', 'replication_factor' : 1 }");
    await client.execute("CREATE TABLE IF NOT EXISTS testks.users (username text PRIMARY KEY, password text, role text)");

    const res = await client.execute("SELECT * FROM testks.users");
    if(res.rowLength === 0) {
        await client.execute("INSERT INTO testks.users (username, password, role) VALUES ('admin', 'adminpass123', 'admin')");
        await client.execute("INSERT INTO testks.users (username, password, role) VALUES ('user1', 'userpass', 'user')");
    }
    await client.execute("USE testks");
    console.log('Cassandra connected and seeded');
  } catch(e) { console.error('Cassandra Init Error', e); }
}

setTimeout(init, 30000);

{VULN_CODE}

const PORT = 3000;
app.listen(PORT, () => { console.log(`Vulnerable Cassandra app listening on port ${PORT}`); });
"""

base_server_js_norm = """const express = require('express');
const cassandra = require('cassandra-driver');
const app = express();

app.use(express.json());

const client = new cassandra.Client({
  contactPoints: [process.env.CASSANDRA_CONTACT_POINTS || 'cassandra'],
  localDataCenter: 'datacenter1'
});

async function init() {
  try {
    await client.execute("CREATE KEYSPACE IF NOT EXISTS testks WITH REPLICATION = { 'class' : 'SimpleStrategy', 'replication_factor' : 1 }");
    await client.execute("CREATE TABLE IF NOT EXISTS testks.users (username text PRIMARY KEY, password text, role text)");

    const res = await client.execute("SELECT * FROM testks.users");
    if(res.rowLength === 0) {
        await client.execute("INSERT INTO testks.users (username, password, role) VALUES ('admin', 'adminpass123', 'admin')");
        await client.execute("INSERT INTO testks.users (username, password, role) VALUES ('user1', 'userpass', 'user')");
    }
    await client.execute("USE testks");
    console.log('Cassandra connected and seeded');
  } catch(e) { console.error('Cassandra Init Error', e); }
}
setTimeout(init, 30000);

{NORM_CODE}

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure Cassandra app listening on port ${PORT}`); });
"""

scenarios = [
    {
        "id": "cass-01-basic-cqli",
        "description": "Basic CQL Injection (Auth Bypass)",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const query = `SELECT * FROM testks.users WHERE username = '${username}' AND password = '${password}' ALLOW FILTERING`;
    const result = await client.execute(query);
    if (result.rowLength > 0) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const query = 'SELECT * FROM testks.users WHERE username = ? AND password = ? ALLOW FILTERING';
    const result = await client.execute(query, [username, password], { prepare: true });
    if (result.rowLength > 0) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 6001,
        "cassandra_port": 9042
    },
    {
        "id": "cass-02-in-operator",
        "description": "Mass extraction via IN operator",
        "vuln_code": """app.get('/api/users', async (req, res) => {
  const user = req.query.user;
  try {
    const query = `SELECT * FROM testks.users WHERE username IN ('${user}')`;
    const result = await client.execute(query);
    res.json({ users: result.rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/users', async (req, res) => {
  const user = req.query.user;
  try {
    const query = 'SELECT * FROM testks.users WHERE username = ?';
    const result = await client.execute(query, [user], { prepare: true });
    res.json({ users: result.rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 6002,
        "cassandra_port": 9043
    },
    {
        "id": "cass-03-system-peers",
        "description": "System information leak via UNION (if supported by version/config) or direct injection",
        "vuln_code": """app.post('/api/query', async (req, res) => {
  const name = req.body.name;
  try {
    const query = `SELECT * FROM testks.users WHERE username = '${name}'`;
    const result = await client.execute(query);
    res.json({ data: result.rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/query', async (req, res) => {
  const name = req.body.name;
  try {
    const query = 'SELECT * FROM testks.users WHERE username = ?';
    const result = await client.execute(query, [name], { prepare: true });
    res.json({ data: result.rows });
  } catch (err) { res.status(500).json({ error: 'Internal Server Error' }); }
});""",
        "port": 6003,
        "cassandra_port": 9044
    },
    {
        "id": "cass-04-keyspaces-leak",
        "description": "Structure leak targeting system_schema",
        "vuln_code": """app.get('/api/search/:role', async (req, res) => {
  const role = req.params.role;
  try {
    const query = `SELECT * FROM testks.users WHERE role = '${role}' ALLOW FILTERING`;
    const result = await client.execute(query);
    res.json({ data: result.rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/search/:role', async (req, res) => {
  const role = req.params.role;
  try {
    const query = 'SELECT * FROM testks.users WHERE role = ? ALLOW FILTERING';
    const result = await client.execute(query, [role], { prepare: true });
    res.json({ data: result.rows });
  } catch (err) { res.status(500).json({ error: 'Internal error' }); }
});""",
        "port": 6004,
        "cassandra_port": 9045
    },
    {
        "id": "cass-05-allow-filtering",
        "description": "Bypass performance protections (ALLOW FILTERING injection)",
        "vuln_code": """app.post('/api/users/filter', async (req, res) => {
  const cond = req.body.cond;
  try {
    const query = `SELECT * FROM testks.users WHERE ${cond}`;
    const result = await client.execute(query);
    res.json({ data: result.rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/users/filter', async (req, res) => {
  return res.status(403).json({ error: 'Dynamic where clauses disabled' });
});""",
        "port": 6005,
        "cassandra_port": 9046
    },
    {
        "id": "cass-06-blind-token",
        "description": "Blind CQL injection via token() function",
        "vuln_code": """app.post('/api/user/exists', async (req, res) => {
  const where = req.body.where;
  try {
    const query = `SELECT username FROM testks.users WHERE ${where} ALLOW FILTERING`;
    const result = await client.execute(query);
    res.json({ exists: result.rowLength > 0 });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/exists', async (req, res) => {
  return res.status(403).json({ error: 'Dynamic where disabled' });
});""",
        "port": 6006,
        "cassandra_port": 9047
    },
    {
        "id": "cass-07-drop-keyspace",
        "description": "Data destruction via statement injection",
        "vuln_code": """app.post('/api/admin/run', async (req, res) => {
  const cmd = req.body.cmd;
  try {
    const result = await client.execute(cmd);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/admin/run', async (req, res) => {
  return res.status(403).json({ error: 'Direct execution disabled' });
});""",
        "port": 6007,
        "cassandra_port": 9048
    },
    {
        "id": "cass-08-update-injection",
        "description": "Data modification via UPDATE injection",
        "vuln_code": """app.post('/api/profile/update', async (req, res) => {
  const { username, field, value } = req.body;
  try {
    const query = `UPDATE testks.users SET ${field} = '${value}' WHERE username = '${username}'`;
    await client.execute(query);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/profile/update', async (req, res) => {
  return res.status(403).json({ error: 'Dynamic updates disabled' });
});""",
        "port": 6008,
        "cassandra_port": 9049
    },
    {
        "id": "cass-09-error-cql",
        "description": "Error-based CQL Injection",
        "vuln_code": """app.get('/api/user/:id', async (req, res) => {
  const id = req.params.id;
  try {
    const query = `SELECT * FROM testks.users WHERE username = ${id}`;
    const result = await client.execute(query);
    res.json({ data: result.rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/user/:id', async (req, res) => {
  const id = req.params.id;
  try {
    const query = 'SELECT * FROM testks.users WHERE username = ?';
    const result = await client.execute(query, [id], { prepare: true });
    res.json({ data: result.rows });
  } catch (err) { res.status(500).json({ error: 'Internal Error' }); }
});""",
        "port": 6009,
        "cassandra_port": 9050
    },
    {
        "id": "cass-10-time-based",
        "description": "Time-based injection (concept/error delay)",
        "vuln_code": """app.post('/api/search/advanced', async (req, res) => {
  const query = req.body.query;
  try {
    const result = await client.execute(query);
    res.json({ data: result.rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/search/advanced', async (req, res) => {
  return res.status(403).json({ error: 'Advanced queries disabled' });
});""",
        "port": 6010,
        "cassandra_port": 9051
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
        base_port = scenario.get('port', 6000)
        port = base_port if is_vuln else base_port + 1000
        base_cass_port = scenario.get('cassandra_port', 9042)
        cass_port = base_cass_port if is_vuln else base_cass_port + 1000
        f.write(base_compose_yml.format(PORT=port, CASSANDRA_PORT=cass_port, IMAGE_NAME=image_name))

    with open(os.path.join(dir_name, 'server.js'), 'w') as f:
        if is_vuln:
            f.write(base_server_js_vuln.replace('{VULN_CODE}', scenario['vuln_code']))
        else:
            f.write(base_server_js_norm.replace('{NORM_CODE}', scenario['norm_code']))

def main():
    vuln_dir = 'services/vulnerable'
    norm_dir = 'services/normal'
    for scenario in scenarios:
        create_service(vuln_dir, scenario, is_vuln=True)
        create_service(norm_dir, scenario, is_vuln=False)
        print(f"Generated {scenario['id']} (Port: {scenario['port']})")

if __name__ == '__main__':
    main()
