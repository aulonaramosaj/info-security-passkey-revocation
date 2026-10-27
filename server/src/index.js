import 'dotenv/config';
import express from 'express';
import mongoose from 'mongoose';
import cookieParser from 'cookie-parser';
import sessionRoutes from './routes/sessions.js';
import authRoutes from './routes/auth.js';
import passkeyRoutes from './routes/passkeys.js';
import passwordRoutes from './routes/password.js';

const app = express();
app.use(express.json());
app.use(cookieParser());

app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});

app.use('/api', sessionRoutes);

app.use('/api', authRoutes);

app.use('/api', passkeyRoutes);

app.use('/api', passwordRoutes);

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON body' });
  }
  console.error(error);
  res.status(500).json({ error: 'Something went wrong. Please try again.' });
});

await mongoose.connect(process.env.MONGO_URL);
console.log('Connected to MongoDB');

app.listen(process.env.PORT, () => {
  console.log(`Server running on http://localhost:${process.env.PORT}`);
});
