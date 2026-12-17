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

app.post('/api/lua', async (req, res) => {
  const { key } = req.body;
  try {
    const script = `return redis.call('GET', KEYS[1])`;
    const result = await client.sendCommand(['EVAL', script, '1', key]);
    res.json({ result });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure Redis app listening on port ${PORT}`); });
