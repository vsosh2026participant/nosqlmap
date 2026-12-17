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

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ status: 'error', message: 'Invalid input format' });
  }
  try {
    const users = await User.find({ username, password });
    if (users.length > 0) res.json({ status: 'success', username: users[0].username });
    else res.status(401).json({ status: 'error', message: 'Invalid credentials' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

const PORT = 3000;
app.listen(PORT, () => { console.log(`Secure app listening on port ${PORT}`); });
