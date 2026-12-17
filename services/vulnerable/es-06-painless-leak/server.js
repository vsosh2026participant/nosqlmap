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

app.post('/api/custom-sort', async (req, res) => {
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
});

const PORT = 3000;
app.listen(PORT, () => { console.log(`Vulnerable ES app listening on port ${PORT}`); });
