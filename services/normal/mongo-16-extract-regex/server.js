const express = require('express');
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

app.post('/api/user/search', async (req, res) => {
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
});

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure app listening on port ${PORT}`); });
