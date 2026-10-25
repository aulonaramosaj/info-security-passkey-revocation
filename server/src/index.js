import 'dotenv/config';
import express from 'express';
import mongoose from 'mongoose';
import cookieParser from 'cookie-parser';

const app = express();
app.use(express.json());
app.use(cookieParser());

app.get('/api/health', (req, res) => {
    res.json({ ok: true });
  });
  
await mongoose.connect(process.env.MONGO_URL);
console.log('Connected to MongoDB');

app.listen(process.env.PORT, () => {
  console.log(`Server running on http://localhost:${process.env.PORT}`);
});
