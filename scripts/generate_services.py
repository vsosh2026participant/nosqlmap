import os
import json

base_package_json = {
  "name": "nosqlmap-test-service",
  "version": "1.0.0",
  "description": "Test service for nosqlmap",
  "main": "server.js",
  "scripts": {
    "start": "node server.js"
  },
  "dependencies": {
    "express": "^4.21.1",
    "mongoose": "^8.8.4"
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
      - mongodb
    environment:
      - MONGO_URI=mongodb://mongodb:27017/testdb
  mongodb:
    image: mongo:6
    ports:
      - "{MONGO_PORT}:27017"
"""

base_dockerfile = """FROM node:20-alpine
WORKDIR /app
COPY package.json .
RUN npm install
COPY . .
CMD ["npm", "start"]
"""

base_server_js_vuln = """const express = require('express');
const mongoose = require('mongoose');
const app = express();

app.use(express.json());

mongoose.connect(process.env.MONGO_URI || 'mongodb://mongodb:27017/testdb');

const UserSchema = new mongoose.Schema({
  username: String,
  password: { type: String, select: false },
  role: String,
  email: String,
  resetToken: String,
  balance: Number
});

const User = mongoose.model('User', UserSchema);

async function init() {
  await User.deleteMany({});
  await User.create([
    { username: 'admin', password: 'supersecretpassword123', role: 'admin', email: 'admin@local.host', resetToken: 'token-adm-99', balance: 1000000 },
    { username: 'guest', password: 'guestpassword', role: 'user', email: 'guest@local.host', resetToken: 'token-gst-11', balance: 0 },
    { username: 'target', password: 'targetpassword', role: 'user', email: 'target@local.host', resetToken: 'token-tgt-22', balance: 500 }
  ]);
  console.log('Test users created');
}
init();

{VULN_CODE}

const PORT = 3000;
app.listen(PORT, () => { console.log(`Vulnerable app listening on port ${PORT}`); });
"""

base_server_js_norm = """const express = require('express');
const mongoose = require('mongoose');
const app = express();

app.use(express.json());

mongoose.connect(process.env.MONGO_URI || 'mongodb://mongodb:27017/testdb');

const UserSchema = new mongoose.Schema({
  username: String,
  password: { type: String, select: false },
  role: String,
  email: String,
  resetToken: String,
  balance: Number
});

const User = mongoose.model('User', UserSchema);

async function init() {
  await User.deleteMany({});
  await User.create([
    { username: 'admin', password: 'supersecretpassword123', role: 'admin', email: 'admin@local.host', resetToken: 'token-adm-99', balance: 1000000 },
    { username: 'guest', password: 'guestpassword', role: 'user', email: 'guest@local.host', resetToken: 'token-gst-11', balance: 0 },
    { username: 'target', password: 'targetpassword', role: 'user', email: 'target@local.host', resetToken: 'token-tgt-22', balance: 500 }
  ]);
  console.log('Test users created');
}
init();

{NORM_CODE}

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure app listening on port ${PORT}`); });
"""

scenarios = [
    {
        "id": "mongo-01-auth-ne",
        "description": "Auth bypass using $ne: null",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error', message: 'Invalid credentials' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ status: 'error', message: 'Invalid input format' });
  }
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error', message: 'Invalid credentials' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "vuln_port": 10000,
        "norm_port": 10100,
        "mongo_port": 27017
    },
    {
        "id": "mongo-02-auth-gt",
        "description": "Auth bypass using $gt: ''",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error', message: 'Invalid credentials' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ status: 'error', message: 'Invalid input format' });
  }
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error', message: 'Invalid credentials' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "vuln_port": 10001,
        "norm_port": 10101,
        "mongo_port": 27018
    },
    {
        "id": "mongo-06-auth-in",
        "description": "Auth bypass using $in operator",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const users = await User.find({ username, password });
    if (users.length > 0) res.json({ status: 'success', username: users[0].username });
    else res.status(401).json({ status: 'error', message: 'Invalid credentials' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ status: 'error', message: 'Invalid input format' });
  }
  try {
    const users = await User.find({ username, password });
    if (users.length > 0) res.json({ status: 'success', username: users[0].username });
    else res.status(401).json({ status: 'error', message: 'Invalid credentials' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3003,
        "mongo_port": 27020
    },
    {
        "id": "mongo-16-extract-regex",
        "description": "Data extraction via Regex in search",
        "vuln_code": """app.post('/api/user/search', async (req, res) => {
  const query = req.body.query;
  try {
    const users = await User.find(query);
    res.json({ status: 'success', count: users.length, data: users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/search', async (req, res) => {
  const query = req.body.query;
  if (typeof query !== 'object' || Array.isArray(query) || query === null) {
      return res.status(400).json({ error: 'Invalid query' });
  }

  const safeQuery = {};
  if (typeof query.username === 'string') safeQuery.username = query.username;

  try {
    const users = await User.find(safeQuery);
    res.json({ status: 'success', count: users.length, data: users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3004,
        "mongo_port": 27021
    },
    {
        "id": "mongo-31-js-where",
        "description": "$where SSJS injection",
        "vuln_code": """app.post('/api/user/filter', async (req, res) => {
  const { filter } = req.body;
  try {
    const users = await User.find({ $where: filter });
    res.json({ status: 'success', data: users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/filter', async (req, res) => {
  return res.status(403).json({ error: '$where operator is disabled for security reasons.' });
});""",
        "port": 3005,
        "mongo_port": 27022
    },
    {
        "id": "mongo-03-auth-url",
        "description": "Auth bypass using URL parameters (Express req.query)",
        "vuln_code": """app.get('/api/login', async (req, res) => {
  const { username, password } = req.query;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/login', async (req, res) => {
  const { username, password } = req.query;
  if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Invalid input' });
  }
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3006,
        "mongo_port": 27023
    },
    {
        "id": "mongo-08-auth-or",
        "description": "Auth bypass using $or logic",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const conditions = req.body.conditions;
  try {
    const user = await User.findOne({ $or: conditions });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  return res.status(400).json({ error: 'Dynamic $or construction is disabled' });
});""",
        "port": 3007,
        "mongo_port": 27024
    },
    {
        "id": "mongo-12-auth-exists",
        "description": "Auth bypass using $exists",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Invalid input' });
  }
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3008,
        "mongo_port": 27025
    },
    {
        "id": "mongo-21-extract-where-blind",
        "description": "Blind data extraction via $where boolean inference",
        "vuln_code": """app.post('/api/check-user', async (req, res) => {
  const query = req.body.query;
  try {
    const user = await User.findOne(query);
    if (user) res.json({ exists: true });
    else res.json({ exists: false });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/check-user', async (req, res) => {
  const username = req.body.username;
  if (typeof username !== 'string') return res.status(400).json({ error: 'Invalid' });
  try {
    const user = await User.findOne({ username });
    if (user) res.json({ exists: true });
    else res.json({ exists: false });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3009,
        "mongo_port": 27026
    },
    {
        "id": "mongo-37-js-sleep",
        "description": "Time-based injection via sleep()",
        "vuln_code": """app.post('/api/search', async (req, res) => {
  const filter = req.body.filter;
  try {
    const users = await User.find({ $where: filter });
    res.json({ status: 'success', count: users.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/search', async (req, res) => {
  return res.status(403).json({ error: '$where is disabled' });
});""",
        "port": 3010,
        "mongo_port": 27027
    },
    {
        "id": "mongo-41-error-cast",
        "description": "Error-based injection (CastError)",
        "vuln_code": """app.get('/api/user/:id', async (req, res) => {
  try {
    const user = await User.findById(req.params.id);
    res.json({ status: 'success', user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});""",
        "norm_code": """app.get('/api/user/:id', async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ error: 'Invalid ID format' });
    }
    const user = await User.findById(req.params.id);
    res.json({ status: 'success', user });
  } catch (err) {
    res.status(500).json({ error: 'Internal server error' });
  }
});""",
        "port": 3011,
        "mongo_port": 27028
    },
    {
        "id": "mongo-62-auth-regex-anchor",
        "description": "Auth bypass using anchored regex",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Invalid input' });
  }
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3012,
        "mongo_port": 27029
    },
    {
        "id": "mongo-13-auth-type",
        "description": "Auth bypass using $type operator",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Invalid input' });
  }
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3013,
        "mongo_port": 27030
    },
    {
        "id": "mongo-38-js-busy-wait",
        "description": "Time-based injection via JS busy wait loop",
        "vuln_code": """app.post('/api/search', async (req, res) => {
  const filter = req.body.filter;
  try {
    const users = await User.find({ $where: filter });
    res.json({ status: 'success', count: users.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/search', async (req, res) => {
  return res.status(403).json({ error: '$where is disabled' });
});""",
        "port": 3014,
        "mongo_port": 27031
    },
    {
        "id": "mongo-46-mod-operator",
        "description": "Data extraction or bypass via $mod operator",
        "vuln_code": """app.post('/api/accounts', async (req, res) => {
  const query = req.body.query;
  try {
    const accounts = await User.find(query, 'username balance');
    res.json({ status: 'success', accounts });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/accounts', async (req, res) => {
  const minBalance = parseInt(req.body.minBalance);
  if (isNaN(minBalance)) return res.status(400).json({ error: 'Invalid number' });

  try {
    const accounts = await User.find({ balance: { $gte: minBalance } }, 'username balance');
    res.json({ status: 'success', accounts });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3015,
        "mongo_port": 27032
    },
    {
        "id": "mongo-07-auth-nin",
        "description": "Auth bypass using $nin operator",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Invalid input format' });
  }
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3016,
        "mongo_port": 27033
    },
    {
        "id": "mongo-10-auth-nor",
        "description": "Auth bypass using $nor logic",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const conditions = req.body.conditions;
  try {
    const user = await User.findOne({ $nor: conditions });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  return res.status(400).json({ error: 'Dynamic $nor construction is disabled' });
});""",
        "port": 3017,
        "mongo_port": 27034
    },
    {
        "id": "mongo-14-auth-not",
        "description": "Auth bypass using $not operator",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Invalid input format' });
  }
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success', username: user.username });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3018,
        "mongo_port": 27035
    },
    {
        "id": "mongo-17-extract-leak",
        "description": "Data leak via $ne returning whole collection",
        "vuln_code": """app.get('/api/users/:role', async (req, res) => {
  const role = req.params.role;
  try {
    let queryRole = role;
    try { queryRole = JSON.parse(role); } catch(e) {}

    const users = await User.find({ role: queryRole });
    res.json({ status: 'success', users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/users/:role', async (req, res) => {
  const role = req.params.role;
  if (typeof role !== 'string') return res.status(400).json({ error: 'Invalid type' });
  try {
    const users = await User.find({ role });
    res.json({ status: 'success', users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3019,
        "mongo_port": 27036
    },
    {
        "id": "mongo-18-extract-gt",
        "description": "Information disclosure via $gt empty string",
        "vuln_code": """app.post('/api/user/lookup', async (req, res) => {
  const query = req.body;
  try {
    const user = await User.findOne(query);
    if(user) res.json({ found: true, email: user.email });
    else res.json({ found: false });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/lookup', async (req, res) => {
  const username = req.body.username;
  if (typeof username !== 'string') return res.status(400).json({ error: 'Invalid' });
  try {
    const user = await User.findOne({ username });
    if(user) res.json({ found: true, email: user.email });
    else res.json({ found: false });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3020,
        "mongo_port": 27037
    },
    {
        "id": "mongo-22-extract-where-match",
        "description": "Blind extraction via $where and JS match()",
        "vuln_code": """app.post('/api/user/verify', async (req, res) => {
  const query = req.body.query;
  try {
    const user = await User.findOne(query);
    if (user) res.json({ verified: true });
    else res.json({ verified: false });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/verify', async (req, res) => {
  const token = req.body.token;
  if (typeof token !== 'string') return res.status(400).json({ error: 'Invalid' });
  try {
    const user = await User.findOne({ resetToken: token });
    if (user) res.json({ verified: true });
    else res.json({ verified: false });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3021,
        "mongo_port": 27038
    },
    {
        "id": "mongo-23-extract-where-length",
        "description": "Blind extraction via $where length check",
        "vuln_code": """app.post('/api/user/check', async (req, res) => {
  const query = req.body.query;
  try {
    const user = await User.findOne(query);
    res.json({ success: !!user });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/check', async (req, res) => {
  return res.status(403).json({ error: 'Direct query access denied' });
});""",
        "port": 3022,
        "mongo_port": 27039
    },
    {
        "id": "mongo-24-extract-where-keys",
        "description": "Structure leak via Object.keys in $where",
        "vuln_code": """app.post('/api/user/query', async (req, res) => {
  const filter = req.body.filter;
  try {
    const users = await User.find(filter, 'username role');
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/query', async (req, res) => {
  return res.status(403).json({ error: 'Direct query access denied' });
});""",
        "port": 3023,
        "mongo_port": 27040
    },
    {
        "id": "mongo-25-extract-size",
        "description": "Bypass length/array checks via $size",
        "vuln_code": """app.post('/api/items', async (req, res) => {
  const query = req.body.query;
  try {
    const items = await User.find(query);
    res.json({ count: items.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/items', async (req, res) => {
  return res.status(403).json({ error: 'Direct query access denied' });
});""",
        "port": 3024,
        "mongo_port": 27041
    },
    {
        "id": "mongo-32-js-quote-single",
        "description": "JS breakout via single quote",
        "vuln_code": """app.get('/api/search', async (req, res) => {
  const name = req.query.name;
  try {
    const users = await User.find({ $where: `this.username == '${name}'` });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/search', async (req, res) => {
  const name = req.query.name;
  try {
    const users = await User.find({ username: name });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3025,
        "mongo_port": 27042
    },
    {
        "id": "mongo-33-js-quote-double",
        "description": "JS breakout via double quote",
        "vuln_code": """app.get('/api/search', async (req, res) => {
  const name = req.query.name;
  try {
    const users = await User.find({ $where: `this.username == "${name}"` });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/search', async (req, res) => {
  const name = req.query.name;
  try {
    const users = await User.find({ username: name });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3026,
        "mongo_port": 27043
    },
    {
        "id": "mongo-34-js-comment",
        "description": "JS breakout with comments",
        "vuln_code": """app.post('/api/lookup', async (req, res) => {
  const name = req.body.name;
  try {
    const user = await User.findOne({ $where: `this.username == '${name}' && this.role == 'user'` });
    res.json({ user });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/lookup', async (req, res) => {
  const name = req.body.name;
  try {
    const user = await User.findOne({ username: name, role: 'user' });
    res.json({ user });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3027,
        "mongo_port": 27044
    },
    {
        "id": "mongo-42-error-unknown-op",
        "description": "Error-based injection (Unknown operator)",
        "vuln_code": """app.post('/api/query', async (req, res) => {
  const filter = req.body.filter;
  try {
    const data = await User.find(filter);
    res.json({ data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});""",
        "norm_code": """app.post('/api/query', async (req, res) => {
  return res.status(403).json({ error: 'Direct query access denied' });
});""",
        "port": 3028,
        "mongo_port": 27045
    },
    {
        "id": "mongo-44-null-byte-regex",
        "description": "Null byte injection in regex payload",
        "vuln_code": """app.get('/api/users', async (req, res) => {
  const search = req.query.search;
  try {
    const users = await User.find({ username: new RegExp(search) });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/users', async (req, res) => {
  const search = req.query.search;
  if(typeof search !== 'string') return res.status(400).json({error: 'invalid'});
  try {
    const safeString = search.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');
    const users = await User.find({ username: new RegExp(safeString) });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3029,
        "mongo_port": 27046
    },
    {
        "id": "mongo-04-auth-array",
        "description": "Auth bypass using array notation in query",
        "vuln_code": """app.get('/api/login', async (req, res) => {
  const { username, password } = req.query;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/login', async (req, res) => {
  const { username, password } = req.query;
  if(typeof username !== 'string' || typeof password !== 'string') return res.status(400).json({error: 'invalid'});
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3030,
        "mongo_port": 27047
    },
    {
        "id": "mongo-05-auth-type-juggle",
        "description": "Auth bypass via Type Juggling",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  let { username, password } = req.body;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if(typeof username !== 'string' || typeof password !== 'string') return res.status(400).json({error: 'invalid'});
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3031,
        "mongo_port": 27048
    },
    {
        "id": "mongo-09-auth-and",
        "description": "Auth bypass using $and logic injection",
        "vuln_code": """app.post('/api/auth', async (req, res) => {
  const query = req.body.query;
  try {
    const user = await User.findOne(query);
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/auth', async (req, res) => {
  return res.status(403).json({ error: 'Raw query injection disabled' });
});""",
        "port": 3032,
        "mongo_port": 27049
    },
    {
        "id": "mongo-11-auth-jwt",
        "description": "Auth bypass via NoSQLi in JWT payload",
        "vuln_code": """app.post('/api/verify-token', async (req, res) => {
  const payload = req.body.payload;
  try {
    const user = await User.findOne(payload);
    if (user) res.json({ verified: true });
    else res.json({ verified: false });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/verify-token', async (req, res) => {
  return res.status(403).json({ error: 'Direct payload query disabled' });
});""",
        "port": 3033,
        "mongo_port": 27050
    },
    {
        "id": "mongo-15-auth-xml",
        "description": "Auth bypass via XML to BSON parsing (Simulation)",
        "vuln_code": """app.post('/api/login/xml', async (req, res) => {
  const parsedObj = req.body;
  try {
    const user = await User.findOne(parsedObj);
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login/xml', async (req, res) => {
  return res.status(403).json({ error: 'XML login disabled' });
});""",
        "port": 3034,
        "mongo_port": 27051
    },
    {
        "id": "mongo-19-extract-binary-search",
        "description": "Data extraction via binary search ($lt/$gt)",
        "vuln_code": """app.post('/api/user/verify-balance', async (req, res) => {
  const query = req.body.query;
  try {
    const user = await User.findOne(query);
    res.json({ match: !!user });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/verify-balance', async (req, res) => {
  return res.status(403).json({ error: 'Direct query disabled' });
});""",
        "port": 3035,
        "mongo_port": 27052
    },
    {
        "id": "mongo-20-extract-token",
        "description": "Reset token extraction via regex",
        "vuln_code": """app.post('/api/reset-password/verify', async (req, res) => {
  const { resetToken } = req.body;
  try {
    const user = await User.findOne({ resetToken });
    res.json({ valid: !!user });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/reset-password/verify', async (req, res) => {
  const { resetToken } = req.body;
  if(typeof resetToken !== 'string') return res.status(400).json({error: 'invalid'});
  try {
    const user = await User.findOne({ resetToken });
    res.json({ valid: !!user });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3036,
        "mongo_port": 27053
    },
    {
        "id": "mongo-26-extract-expr",
        "description": "Data extraction via $expr operator",
        "vuln_code": """app.post('/api/query', async (req, res) => {
  const filter = req.body.filter;
  try {
    const users = await User.find(filter, 'username');
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/query', async (req, res) => {
  return res.status(403).json({ error: 'Direct query disabled' });
});""",
        "port": 3037,
        "mongo_port": 27054
    },
    {
        "id": "mongo-27-extract-match",
        "description": "Data extraction via aggregation $match",
        "vuln_code": """app.post('/api/stats', async (req, res) => {
  const matchFilter = req.body.filter;
  try {
    const stats = await User.aggregate([{ $match: matchFilter }, { $count: 'total' }]);
    res.json({ stats });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/stats', async (req, res) => {
  return res.status(403).json({ error: 'Dynamic aggregation disabled' });
});""",
        "port": 3038,
        "mongo_port": 27055
    },
    {
        "id": "mongo-28-extract-orderby",
        "description": "Blind extraction via sorting manipulation",
        "vuln_code": """app.post('/api/users/list', async (req, res) => {
  const sortParam = req.body.sort;
  try {
    const users = await User.find({}, 'username').sort(sortParam);
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/users/list', async (req, res) => {
  const sortParam = req.body.sort;
  if(typeof sortParam !== 'string') return res.status(400).json({error: 'invalid sort'});
  try {
    const users = await User.find({}, 'username').sort(sortParam);
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3039,
        "mongo_port": 27056
    },
    {
        "id": "mongo-29-extract-lookup",
        "description": "Data leak via $lookup injection in aggregate",
        "vuln_code": """app.post('/api/reports', async (req, res) => {
  const lookupPayload = req.body.lookup;
  try {
    if(!lookupPayload) return res.json({data: []});
    const data = await User.aggregate([lookupPayload]);
    res.json({ data });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/reports', async (req, res) => {
  return res.status(403).json({ error: 'Arbitrary aggregation disabled' });
});""",
        "port": 3040,
        "mongo_port": 27057
    },
    {
        "id": "mongo-30-extract-id-brute",
        "description": "Bruteforcing ObjectId via $lt/$gt",
        "vuln_code": """app.post('/api/user/exists', async (req, res) => {
  const query = req.body.query;
  try {
    const user = await User.findOne(query);
    res.json({ exists: !!user });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/exists', async (req, res) => {
  return res.status(403).json({ error: 'Direct query disabled' });
});""",
        "port": 3041,
        "mongo_port": 27058
    },
    {
        "id": "mongo-35-js-eval",
        "description": "Server-side JS execution via eval (simulated)",
        "vuln_code": """app.post('/api/eval', async (req, res) => {
  const code = req.body.code;
  try {
    const users = await User.find({ $where: code });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/eval', async (req, res) => {
  return res.status(403).json({ error: 'Eval is disabled' });
});""",
        "port": 3042,
        "mongo_port": 27059
    },
    {
        "id": "mongo-36-js-timeout",
        "description": "Server-side JS execution via setTimeout (simulated)",
        "vuln_code": """app.post('/api/timeout', async (req, res) => {
  const code = req.body.code;
  try {
    const users = await User.find({ $where: `function(){ ${code}; return true; }` });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/timeout', async (req, res) => {
  return res.status(403).json({ error: 'Timeout injection disabled' });
});""",
        "port": 3043,
        "mongo_port": 27060
    },
    {
        "id": "mongo-39-js-mapreduce",
        "description": "MapReduce function injection",
        "vuln_code": """app.post('/api/mapreduce', async (req, res) => {
  const mapFunc = req.body.map;
  try {
    const users = await User.find({ $where: mapFunc });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/mapreduce', async (req, res) => {
  return res.status(403).json({ error: 'MapReduce disabled' });
});""",
        "port": 3044,
        "mongo_port": 27061
    },
    {
        "id": "mongo-40-js-var-override",
        "description": "JS Variable override in $where",
        "vuln_code": """app.post('/api/check', async (req, res) => {
  const val = req.body.val;
  try {
    const users = await User.find({ $where: `var isAuthenticated = false; var input = '${val}'; return isAuthenticated;` });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/check', async (req, res) => {
  return res.status(403).json({ error: 'Where disabled' });
});""",
        "port": 3045,
        "mongo_port": 27062
    },
    {
        "id": "mongo-43-schema-bypass",
        "description": "Bypass $jsonSchema validation",
        "vuln_code": """app.post('/api/validate', async (req, res) => {
  const schema = req.body.schema;
  try {
    const users = await User.find(schema);
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/validate', async (req, res) => {
  return res.status(403).json({ error: 'Dynamic schema disabled' });
});""",
        "port": 3046,
        "mongo_port": 27063
    },
    {
        "id": "mongo-45-hpp",
        "description": "HTTP Parameter Pollution",
        "vuln_code": """app.get('/api/search', async (req, res) => {
  const q = req.query.q;
  try {
    const users = await User.find({ username: q });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/search', async (req, res) => {
  let q = req.query.q;
  if (Array.isArray(q)) q = q[0];
  if (typeof q !== 'string') return res.status(400).json({error: 'invalid'});
  try {
    const users = await User.find({ username: q });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3047,
        "mongo_port": 27064
    },
    {
        "id": "mongo-48-prototype-pollution",
        "description": "Prototype Pollution leading to NoSQLi",
        "vuln_code": """app.post('/api/merge', async (req, res) => {
  const payload = req.body;
  try {
    const query = {};
    Object.assign(query, payload);
    const users = await User.find(query);
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/merge', async (req, res) => {
  return res.status(403).json({ error: 'Merge disabled' });
});""",
        "port": 3048,
        "mongo_port": 27065
    },
    {
        "id": "mongo-50-dos-regex",
        "description": "Denial of Service via ReDoS",
        "vuln_code": """app.post('/api/regex', async (req, res) => {
  const reg = req.body.regex;
  try {
    const users = await User.find({ username: { $regex: reg } });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/regex', async (req, res) => {
  return res.status(403).json({ error: 'Dynamic regex disabled' });
});""",
        "port": 3049,
        "mongo_port": 27066
    },
    {
        "id": "mongo-63-auth-array-in",
        "description": "Auth bypass passing array to implicit $in",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if(typeof password !== 'string') return res.status(400).json({error: 'invalid'});
  try {
    const user = await User.findOne({ username, password });
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3050,
        "mongo_port": 27067
    },
    {
        "id": "mongo-64-extract-regex-blind",
        "description": "Blind extraction via Regex",
        "vuln_code": """app.post('/api/user/check', async (req, res) => {
  const query = req.body.query;
  try {
    const user = await User.findOne(query);
    res.json({ exists: !!user });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/check', async (req, res) => {
  return res.status(403).json({ error: 'Direct query disabled' });
});""",
        "port": 3051,
        "mongo_port": 27068
    },
    {
        "id": "mongo-65-extract-js-keys",
        "description": "Structure extraction via JS keys()",
        "vuln_code": """app.post('/api/user/filter', async (req, res) => {
  const filter = req.body.filter;
  try {
    const users = await User.find(filter);
    res.json({ count: users.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/filter', async (req, res) => {
  return res.status(403).json({ error: '$where disabled' });
});""",
        "port": 3052,
        "mongo_port": 27069
    },
    {
        "id": "mongo-66-extract-sort",
        "description": "Data leak via Sort object injection",
        "vuln_code": """app.get('/api/users', async (req, res) => {
  const sortBy = req.query.sortBy;
  try {
    let sortObj = {};
    if (sortBy) sortObj = JSON.parse(sortBy);
    const users = await User.find({}, 'username').sort(sortObj);
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/users', async (req, res) => {
  const sortBy = req.query.sortBy;
  let sortObj = { username: 1 };
  if (sortBy === 'role') sortObj = { role: 1 };
  try {
    const users = await User.find({}, 'username').sort(sortObj);
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3053,
        "mongo_port": 27070
    },
    {
        "id": "mongo-67-js-comment-bypass",
        "description": "JS breakout using comments",
        "vuln_code": """app.get('/api/search', async (req, res) => {
  const name = req.query.name;
  try {
    const users = await User.find({ $where: `this.username == '${name}'` });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.get('/api/search', async (req, res) => {
  const name = req.query.name;
  try {
    const users = await User.find({ username: name });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "port": 3054,
        "mongo_port": 27071
    },
    {
        "id": "mongo-68-error-type",
        "description": "Error-based via type mismatch",
        "vuln_code": """app.post('/api/user/info', async (req, res) => {
  const query = req.body;
  try {
    const user = await User.findOne(query);
    res.json({ user });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/info', async (req, res) => {
  return res.status(403).json({ error: 'Direct query disabled' });
});""",
        "port": 3055,
        "mongo_port": 27072
    },
    {
        "id": "mongo-69-mod-data",
        "description": "Data modification via unsanitized update",
        "vuln_code": """app.post('/api/user/update', async (req, res) => {
  const { query, update } = req.body;
  try {
    await User.updateMany(query, update);
    res.json({ status: 'success' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/update', async (req, res) => {
  return res.status(403).json({ error: 'Dynamic updates disabled' });
});""",
        "port": 3056,
        "mongo_port": 27073
    },
    {
        "id": "mongo-47-unicode-bypass",
        "description": "WAF bypass using Unicode escaped operators",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const query = req.body;
  try {
    const user = await User.findOne(query);
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  return res.status(403).json({ error: 'Direct query disabled' });
});""",
        "port": 3057,
        "mongo_port": 27074
    },
    {
        "id": "mongo-49-command-injection",
        "description": "Command injection via $where (simulated db.runCommand)",
        "vuln_code": """app.post('/api/run', async (req, res) => {
  const code = req.body.code;
  try {
    const result = await User.find({ $where: `function(){ ${code}; return true; }` });
    res.json({ result });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/run', async (req, res) => {
  return res.status(403).json({ error: 'Eval disabled' });
});""",
        "port": 3058,
        "mongo_port": 27075
    },
    {
        "id": "mongo-51-auth-eq",
        "description": "Auth bypass using $eq operator implicitly",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const query = req.body;
  try {
    const user = await User.findOne(query);
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  return res.status(403).json({ error: 'Direct query disabled' });
});""",
        "port": 3059,
        "mongo_port": 27076
    },
    {
        "id": "mongo-52-extract-all",
        "description": "Data leak via $all array operator",
        "vuln_code": """app.post('/api/search/tags', async (req, res) => {
  const tagsQuery = req.body.tags;
  try {
    const users = await User.find({ role: tagsQuery });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/search/tags', async (req, res) => {
  return res.status(403).json({ error: 'Disabled' });
});""",
        "port": 3060,
        "mongo_port": 27077
    },
    {
        "id": "mongo-53-extract-elemMatch",
        "description": "Data leak via $elemMatch operator",
        "vuln_code": """app.post('/api/search', async (req, res) => {
  const query = req.body.query;
  try {
    const users = await User.find(query);
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/search', async (req, res) => {
  return res.status(403).json({ error: 'Disabled' });
});""",
        "port": 3061,
        "mongo_port": 27078
    },
    {
        "id": "mongo-54-js-where-logic",
        "description": "JS Logic bypass in $where",
        "vuln_code": """app.post('/api/check', async (req, res) => {
  const filter = req.body.filter;
  try {
    const users = await User.find(filter);
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/check', async (req, res) => {
  return res.status(403).json({ error: 'Disabled' });
});""",
        "port": 3062,
        "mongo_port": 27079
    },
    {
        "id": "mongo-55-error-syntax",
        "description": "Error-based via broken JSON syntax",
        "vuln_code": """app.post('/api/raw', async (req, res) => {
  const str = req.body.str;
  try {
    const query = JSON.parse(str);
    const users = await User.find(query);
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/raw', async (req, res) => {
  return res.status(403).json({ error: 'Disabled' });
});""",
        "port": 3063,
        "mongo_port": 27080
    },
    {
        "id": "mongo-56-auth-regex-dos",
        "description": "Denial of Service via Regex in Auth",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const query = req.body;
  try {
    const user = await User.findOne(query);
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  return res.status(403).json({ error: 'Disabled' });
});""",
        "port": 3064,
        "mongo_port": 27081
    },
    {
        "id": "mongo-57-extract-where-blind-time",
        "description": "Time-based blind extraction via $where",
        "vuln_code": """app.post('/api/user/query', async (req, res) => {
  const filter = req.body.filter;
  try {
    const users = await User.find({ $where: filter });
    res.json({ count: users.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/user/query', async (req, res) => {
  return res.status(403).json({ error: 'Disabled' });
});""",
        "port": 3065,
        "mongo_port": 27082
    },
    {
        "id": "mongo-58-auth-bypass-mixed",
        "description": "Auth bypass using mixed operators",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const query = req.body;
  try {
    const user = await User.findOne(query);
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  return res.status(403).json({ error: 'Disabled' });
});""",
        "port": 3066,
        "mongo_port": 27083
    },
    {
        "id": "mongo-59-extract-regex-ignorecase",
        "description": "Data leak via regex ignore case",
        "vuln_code": """app.post('/api/search', async (req, res) => {
  const query = req.body.query;
  try {
    const users = await User.find(query);
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/search', async (req, res) => {
  return res.status(403).json({ error: 'Disabled' });
});""",
        "port": 3067,
        "mongo_port": 27084
    },
    {
        "id": "mongo-60-js-where-function",
        "description": "JS breakout via function definition",
        "vuln_code": """app.post('/api/filter', async (req, res) => {
  const filter = req.body.filter;
  try {
    const users = await User.find({ $where: filter });
    res.json({ users });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/filter', async (req, res) => {
  return res.status(403).json({ error: 'Disabled' });
});""",
        "port": 3068,
        "mongo_port": 27085
    },
    {
        "id": "mongo-61-auth-bypass-empty-array",
        "description": "Auth bypass passing empty arrays",
        "vuln_code": """app.post('/api/login', async (req, res) => {
  const query = req.body;
  try {
    const user = await User.findOne(query);
    if (user) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});""",
        "norm_code": """app.post('/api/login', async (req, res) => {
  return res.status(403).json({ error: 'Disabled' });
});""",
        "port": 3069,
        "mongo_port": 27086
    }
]

def create_service(base_dir, scenario, is_vuln):
    dir_name = os.path.join(base_dir, scenario['id'])
    os.makedirs(dir_name, exist_ok=True)

    prefix = "vuln" if is_vuln else "norm"
    image_name = f"{prefix}-{scenario['id']}"

    with open(os.path.join(dir_name, 'package.json'), 'w') as f:
        json.dump(base_package_json, f, indent=2)

    with open(os.path.join(dir_name, 'Dockerfile'), 'w') as f:
        f.write(base_dockerfile)

    with open(os.path.join(dir_name, 'compose.yml'), 'w') as f:
        base_port = scenario.get('port', 3000)
        port = base_port if is_vuln else base_port + 1000
        base_mongo_port = scenario.get('mongo_port', 27000)
        mongo_port = base_mongo_port if is_vuln else base_mongo_port + 1000
        f.write(base_compose_yml.format(
            PORT=port,
            MONGO_PORT=mongo_port,
            IMAGE_NAME=image_name
        ))

    with open(os.path.join(dir_name, 'server.js'), 'w') as f:
        if is_vuln:
            f.write(base_server_js_vuln.replace('{VULN_CODE}', scenario['vuln_code']))
        else:
            f.write(base_server_js_norm.replace('{NORM_CODE}', scenario['norm_code']))

def main():
    vuln_dir = 'services/vulnerable'
    norm_dir = 'services/normal'

    os.makedirs(vuln_dir, exist_ok=True)
    os.makedirs(norm_dir, exist_ok=True)

    for i, scenario in enumerate(scenarios):
        if 'vuln_port' not in scenario:
            scenario['vuln_port'] = 10000 + i
        if 'norm_port' not in scenario:
            scenario['norm_port'] = 11000 + i
        if 'mongo_port' not in scenario:
            scenario['mongo_port'] = 27017 + i

        create_service(vuln_dir, scenario, is_vuln=True)
        create_service(norm_dir, scenario, is_vuln=False)
        print(f"Generated {scenario['id']} (Ports: {scenario['vuln_port']}/{scenario['norm_port']})")

if __name__ == '__main__':
    main()
