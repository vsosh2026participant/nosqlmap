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

app.post('/api/profile/update', async (req, res) => {
  const { username, field, value } = req.body;
  try {
    const query = `UPDATE testks.users SET ${field} = '${value}' WHERE username = '${username}'`;
    await client.execute(query);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

const PORT = 3000;
app.listen(PORT, () => { console.log(`Vulnerable Cassandra app listening on port ${PORT}`); });
