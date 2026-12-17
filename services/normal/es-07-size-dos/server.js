const express = require('express');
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

app.post('/api/list', async (req, res) => {
  const size = Math.min(parseInt(req.body.size) || 10, 100);
  try {
    const result = await client.search({
      index: 'users',
      size: size,
      query: { match_all: {} }
    });
    res.json({ count: result.hits.total.value, hits: result.hits.hits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure ES app listening on port ${PORT}`); });
