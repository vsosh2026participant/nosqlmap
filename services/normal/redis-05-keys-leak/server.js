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

app.get('/api/search', async (req, res) => {
  const pattern = req.query.pattern;
  if (typeof pattern !== 'string' || pattern.includes('*') || pattern.includes('?')) {
    return res.status(400).json({ error: 'Wildcards not allowed' });
  }
  try {
    const keys = await client.keys(`user_${pattern}`);
    res.json({ keys });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure Redis app listening on port ${PORT}`); });
