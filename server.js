'use strict';
try { process.loadEnvFile(); } catch { /* .env is optional */ }
const { createApp } = require('./src/app');

const PORT = Number(process.env.PORT) || 3000;
createApp().then((app) => {
  app.listen(PORT, () => console.log(`Legend Card Hub (secure) running at http://localhost:${PORT}`));
}).catch((e) => { console.error('Failed to start:', e); process.exit(1); });
