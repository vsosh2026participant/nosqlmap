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

app.post('/api/cache/clear', async (req, res) => {
  const { command } = req.body;
  try {
    if (command.includes("FLUSH")) {
         await client.sendCommand([command]);
    }
    res.json({ status: 'cleared' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

const PORT = 3000;
app.listen(PORT, () => { console.log(`Vulnerable Redis app listening on port ${PORT}`); });
