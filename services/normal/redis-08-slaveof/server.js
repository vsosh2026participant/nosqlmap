const express = require('express');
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

app.post('/api/cluster/join', async (req, res) => {
  return res.status(403).json({ error: 'Cluster management disabled via API' });
});

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure Redis app listening on port ${PORT}`); });
