import 'dotenv/config';
import express from 'express';
import mongoose from 'mongoose';

const app = express();
app.use(express.json());

app.get('/api/health', (req, res) => {
    res.json({ ok: true });
  });
  
await mongoose.connect(process.env.MONGO_URL);
console.log('Connected to MongoDB');

app.listen(process.env.PORT, () => {
  console.log(`Server running on http://localhost:${process.env.PORT}`);
});
