const express = require('express');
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

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const query = 'SELECT * FROM testks.users WHERE username = ? AND password = ? ALLOW FILTERING';
    const result = await client.execute(query, [username, password], { prepare: true });
    if (result.rowLength > 0) res.json({ status: 'success' });
    else res.status(401).json({ status: 'error' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure Cassandra app listening on port ${PORT}`); });
