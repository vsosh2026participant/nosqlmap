import os
import json

base_package_json = {
  "name": "nosqlmap-es-service",
  "version": "1.0.0",
  "description": "Elasticsearch test service for nosqlmap",
  "main": "server.js",
  "scripts": {
    "start": "node server.js"
  },
  "dependencies": {
    "express": "^4.21.1",
    "@elastic/elasticsearch": "^8.12.0"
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
      elasticsearch:
        condition: service_healthy
    environment:
      - ES_NODE=http://elasticsearch:9200
  elasticsearch:
    image: elasticsearch:8.12.0
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
    ports:
      - "{ES_PORT}:9200"
    healthcheck:
      test: ["CMD", "curl", "-s", "-f", "http://localhost:9200/_cat/health"]
      interval: 10s
      timeout: 5s
      retries: 10
"""

base_server_js_vuln = """const express = require('express');
const { Client } = require('@elastic/elasticsearch');
const app = express();

app.use(express.json());

const client = new Client({ node: process.env.ES_NODE || 'http://elasticsearch:9200' });

async function init() {
  try {
    const exists = await client.indices.exists({ index: 'users' });
    if (exists) await client.indices.delete({ index: 'users' });

    await client.indices.create({ index: 'users' });

    await client.index({ index: 'users', document: { username: 'admin', role: 'admin', secret: 'FLAG-es-123' } });
    await client.index({ index: 'users', document: { username: 'user1', role: 'user', secret: 'normal-user' } });

    await client.indices.refresh({ index: 'users' });
    console.log('ES connected and seeded');
  } catch(e) { console.error('ES Init Error', e); }
}
setTimeout(init, 5000);

{VULN_CODE}

const PORT = 3000;
app.listen(PORT, () => { console.log(`Vulnerable ES app listening on port ${PORT}`); });
"""

base_server_js_norm = """const express = require('express');
const { Client } = require('@elastic/elasticsearch');
const app = express();

app.use(express.json());

const client = new Client({ node: process.env.ES_NODE || 'http://elasticsearch:9200' });

async function init() {
  try {
    const exists = await client.indices.exists({ index: 'users' });
    if (exists) await client.indices.delete({ index: 'users' });

    await client.indices.create({ index: 'users' });

    await client.index({ index: 'users', document: { username: 'admin', role: 'admin', secret: 'FLAG-es-123' } });
    await client.index({ index: 'users', document: { username: 'user1', role: 'user', secret: 'normal-user' } });

    await client.indices.refresh({ index: 'users' });
    console.log('ES connected and seeded');
  } catch(e) { console.error('ES Init Error', e); }
}
setTimeout(init, 5000);

{NORM_CODE}

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure ES app listening on port ${PORT}`); });
"""

scenarios = [
    {
        "id": "es-01-query-dsl",
        "description": "Elasticsearch Query DSL Injection",
        "vuln_code": """app.post('/api/search', async (req, res) => {
  const queryBody = req.body.query;
  try {
    const result = await client.search({
      index: 'users',
      query: queryBody
    });
    res.json({ hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/search', async (req, res) => {
  const searchTerm = req.body.term;
  if (typeof searchTerm !== 'string') return res.status(400).json({error: 'Invalid'});
  try {
    const result = await client.search({
      index: 'users',
      query: { match: { username: searchTerm } }
    });
    res.json({ hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 5001,
        "es_port": 9201
    },
    {
        "id": "es-04-wildcard-leak",
        "description": "Wildcard injection for data exfiltration",
        "vuln_code": """app.get('/api/users/:name', async (req, res) => {
  const name = req.params.name;
  try {
    const result = await client.search({
      index: 'users',
      query: { wildcard: { username: name } }
    });
    res.json({ users: result.hits.hits.map(h => h._source) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/users/:name', async (req, res) => {
  const name = req.params.name;
  if (name.includes('*') || name.includes('?')) return res.status(400).json({error: 'Wildcards forbidden'});
  try {
    const result = await client.search({
      index: 'users',
      query: { term: { username: name } }
    });
    res.json({ users: result.hits.hits.map(h => h._source) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 5002,
        "es_port": 9202
    },
    {
        "id": "es-03-regex-query",
        "description": "Regex Query Injection",
        "vuln_code": """app.post('/api/search/regex', async (req, res) => {
  const queryBody = req.body.query;
  try {
    const result = await client.search({
      index: 'users',
      query: queryBody
    });
    res.json({ hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/search/regex', async (req, res) => {
  return res.status(403).json({ error: 'Regex queries are disabled for security reasons.' });
});""",
        "port": 5003,
        "es_port": 9203
    },
    {
        "id": "es-02-boolean-query",
        "description": "Boolean Query Manipulation",
        "vuln_code": """app.post('/api/search/bool', async (req, res) => {
  const userFilters = req.body.filters;
  try {
    const result = await client.search({
      index: 'users',
      query: userFilters
    });
    res.json({ hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/search/bool', async (req, res) => {
  const searchTerm = req.body.term;
  if (typeof searchTerm !== 'string') return res.status(400).json({error: 'Invalid'});
  try {
    const result = await client.search({
      index: 'users',
      query: { bool: { filter: [{ match: { role: 'user' } }], must: [{ match: { username: searchTerm } }] } }
    });
    res.json({ hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 5004,
        "es_port": 9204
    },
    {
        "id": "es-05-script-rce",
        "description": "Script Execution (RCE) via inline scripts",
        "vuln_code": """app.post('/api/compute', async (req, res) => {
  const scriptBody = req.body.script;
  try {
    const result = await client.search({
      index: 'users',
      query: scriptBody
    });
    res.json({ hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/compute', async (req, res) => {
  return res.status(403).json({ error: 'Inline scripts are disabled for security reasons.' });
});""",
        "port": 5005,
        "es_port": 9205
    },
    {
        "id": "es-06-painless-leak",
        "description": "Data leak via Painless Script",
        "vuln_code": """app.post('/api/custom-sort', async (req, res) => {
  const scriptSource = req.body.source;
  try {
    const result = await client.search({
      index: 'users',
      sort: {
        _script: {
          type: 'string',
          script: {
            lang: 'painless',
            source: scriptSource
          },
          order: 'asc'
        }
      }
    });
    res.json({ hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/custom-sort', async (req, res) => {
  return res.status(403).json({ error: 'Custom scripts are disabled.' });
});""",
        "port": 5006,
        "es_port": 9206
    },
    {
        "id": "es-07-size-dos",
        "description": "Denial of Service via Size limit bypass",
        "vuln_code": """app.post('/api/list', async (req, res) => {
  const query = req.body;
  try {
    const result = await client.search({
      index: 'users',
      ...query
    });
    res.json({ count: result.hits.total.value, hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/list', async (req, res) => {
  const size = Math.min(parseInt(req.body.size) || 10, 100);
  try {
    const result = await client.search({
      index: 'users',
      size: size,
      query: { match_all: {} }
    });
    res.json({ count: result.hits.total.value, hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 5007,
        "es_port": 9207
    },
    {
        "id": "es-08-query-string",
        "description": "Injection via Query String syntax",
        "vuln_code": """app.get('/api/query', async (req, res) => {
  const q = req.query.q;
  try {
    const result = await client.search({
      index: 'users',
      q: q
    });
    res.json({ hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/query', async (req, res) => {
  const q = req.query.q;
  if(typeof q !== 'string') return res.status(400).json({error: 'invalid'});
  try {
    const result = await client.search({
      index: 'users',
      query: { simple_query_string: { query: q, fields: ['username'] } }
    });
    res.json({ hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 5008,
        "es_port": 9208
    },
    {
        "id": "es-09-aggregation-leak",
        "description": "Data extraction via aggregation injection",
        "vuln_code": """app.post('/api/stats', async (req, res) => {
  const queryBody = req.body;
  try {
    const result = await client.search({
      index: 'users',
      ...queryBody
    });
    res.json({ aggregations: result.aggregations });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/stats', async (req, res) => {
  return res.status(403).json({ error: 'Dynamic aggregations are disabled.' });
});""",
        "port": 5009,
        "es_port": 9209
    },
    {
        "id": "es-10-mapping-leak",
        "description": "Index Mapping Leak via error or explicit endpoint",
        "vuln_code": """app.get('/api/debug/:endpoint', async (req, res) => {
  const endpoint = req.params.endpoint;
  try {
    const result = await client.transport.request({
      method: 'GET',
      path: `/${endpoint}`
    });
    res.json({ result: result.body });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/debug/:endpoint', async (req, res) => {
  return res.status(403).json({ error: 'Debug endpoints are disabled.' });
});""",
        "port": 5010,
        "es_port": 9210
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
        base_port = scenario.get('port', 5000)
        port = base_port if is_vuln else base_port + 1000
        base_es_port = scenario.get('es_port', 9200)
        es_port = base_es_port if is_vuln else base_es_port + 1000
        f.write(base_compose_yml.format(PORT=port, ES_PORT=es_port, IMAGE_NAME=image_name))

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
