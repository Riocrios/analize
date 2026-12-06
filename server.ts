import express from 'express';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { DatabaseSync } from 'node:sqlite';
import { createServer as createViteServer } from 'vite';

const PORT = 3000;
const ROOT_DIR = process.cwd();
const DATA_DIR = path.join(ROOT_DIR, 'data');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const db = new DatabaseSync(path.join(DATA_DIR, 'lab.db'));

db.exec(`
  CREATE TABLE IF NOT EXISTS research_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    module TEXT NOT NULL,
    input_summary TEXT NOT NULL,
    result_summary TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    elapsed_ms REAL NOT NULL DEFAULT 0,
    operations INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS operation_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    level TEXT NOT NULL,
    source TEXT NOT NULL,
    message TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS benchmarks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    algorithm_id TEXT NOT NULL,
    range_bits INTEGER NOT NULL,
    operations INTEGER NOT NULL,
    elapsed_ms REAL NOT NULL,
    memory_bytes INTEGER NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0
  );
`);

function redactSecrets(text: string): string {
  // Never store raw 64-char hex private scalars when tagged as secret/private key
  return text.replace(/(priv(?:ate)?[_\s-]*key|scalar|k_recovered)\s*[:=]\s*(0x)?[0-9a-fA-F]{16,64}/gi, '$1=[REDACTED]');
}

let prevCpuInfo = os.cpus();

function computeCpuUsagePercent(): number {
  const current = os.cpus();
  let idleDelta = 0;
  let totalDelta = 0;
  for (let i = 0; i < current.length; i++) {
    const prev = prevCpuInfo[i] || current[i];
    const curr = current[i];
    const prevTotal = Object.values(prev.times).reduce((a, b) => a + b, 0);
    const currTotal = Object.values(curr.times).reduce((a, b) => a + b, 0);
    idleDelta += curr.times.idle - prev.times.idle;
    totalDelta += currTotal - prevTotal;
  }
  prevCpuInfo = current;
  if (totalDelta <= 0) return 0;
  return Math.max(0, Math.min(100, Number((((totalDelta - idleDelta) / totalDelta) * 100).toFixed(1))));
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  app.get('/api/telemetry', (_req, res) => {
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = totalMem - freeMem;
    const procMem = process.memoryUsage();
    const cpus = os.cpus();
    res.json({
      cpuUsagePercent: computeCpuUsagePercent(),
      cpuCores: cpus.length,
      cpuModel: cpus[0]?.model || 'x86_64 CPU',
      loadAvg1m: Number(os.loadavg()[0].toFixed(2)),
      hostRamTotalMb: Math.round(totalMem / (1024 * 1024)),
      hostRamUsedMb: Math.round(usedMem / (1024 * 1024)),
      processRssMb: Number((procMem.rss / (1024 * 1024)).toFixed(1)),
      processHeapMb: Number((procMem.heapUsed / (1024 * 1024)).toFixed(1)),
      gpuAvailable: false,
      gpuStatus: 'CUDA/GPU не виявлено (CPU BigInt Engine)',
      uptimeSeconds: Math.round(process.uptime()),
      platform: `${os.type()} ${os.arch()}`,
    });
  });

  app.get('/api/history', (_req, res) => {
    const rows = db.prepare('SELECT * FROM research_history ORDER BY id DESC LIMIT 100').all();
    res.json({ items: rows });
  });

  app.post('/api/history', (req, res) => {
    const { module, inputSummary, resultSummary, verified, elapsedMs, operations } = req.body ?? {};
    if (typeof module !== 'string' || typeof inputSummary !== 'string' || typeof resultSummary !== 'string') {
      res.status(400).json({ error: 'Invalid history payload' });
      return;
    }
    const createdAt = new Date().toISOString();
    const stmt = db.prepare(
      'INSERT INTO research_history (created_at, module, input_summary, result_summary, verified, elapsed_ms, operations) VALUES (?, ?, ?, ?, ?, ?, ?)'
    );
    const info = stmt.run(
      createdAt,
      module.slice(0, 80),
      redactSecrets(inputSummary).slice(0, 500),
      redactSecrets(resultSummary).slice(0, 1000),
      verified ? 1 : 0,
      Number(elapsedMs) || 0,
      Number(operations) || 0
    );
    res.json({ id: Number(info.lastInsertRowid), createdAt });
  });

  app.delete('/api/history', (_req, res) => {
    db.exec('DELETE FROM research_history');
    res.json({ cleared: true });
  });

  app.get('/api/logs', (_req, res) => {
    const rows = db.prepare('SELECT * FROM operation_logs ORDER BY id DESC LIMIT 200').all();
    res.json({ items: rows });
  });

  app.post('/api/logs', (req, res) => {
    const { level, source, message } = req.body ?? {};
    if (typeof level !== 'string' || typeof source !== 'string' || typeof message !== 'string') {
      res.status(400).json({ error: 'Invalid log payload' });
      return;
    }
    const createdAt = new Date().toISOString();
    const info = db
      .prepare('INSERT INTO operation_logs (created_at, level, source, message) VALUES (?, ?, ?, ?)')
      .run(createdAt, level.slice(0, 16), source.slice(0, 64), redactSecrets(message).slice(0, 1000));
    res.json({ id: Number(info.lastInsertRowid), createdAt });
  });

  app.delete('/api/logs', (_req, res) => {
    db.exec('DELETE FROM operation_logs');
    res.json({ cleared: true });
  });

  app.get('/api/benchmarks', (_req, res) => {
    const rows = db.prepare('SELECT * FROM benchmarks ORDER BY id DESC LIMIT 100').all();
    res.json({ items: rows });
  });

  app.post('/api/benchmarks', (req, res) => {
    const { algorithmId, rangeBits, operations, elapsedMs, memoryBytes, verified } = req.body ?? {};
    if (typeof algorithmId !== 'string') {
      res.status(400).json({ error: 'Invalid benchmark payload' });
      return;
    }
    const createdAt = new Date().toISOString();
    const info = db
      .prepare(
        'INSERT INTO benchmarks (created_at, algorithm_id, range_bits, operations, elapsed_ms, memory_bytes, verified) VALUES (?, ?, ?, ?, ?, ?, ?)'
      )
      .run(
        createdAt,
        algorithmId.slice(0, 64),
        Number(rangeBits) || 0,
        Number(operations) || 0,
        Number(elapsedMs) || 0,
        Number(memoryBytes) || 0,
        verified ? 1 : 0
      );
    res.json({ id: Number(info.lastInsertRowid), createdAt });
  });

  app.get('/api/desktop-bundle', (_req, res) => {
    const desktopDir = path.join(ROOT_DIR, 'lubuntu_desktop');
    const docsDir = path.join(ROOT_DIR, 'docs');
    const files: Array<{ name: string; content: string }> = [];

    const collect = (dir: string, prefix: string) => {
      if (!fs.existsSync(dir)) return;
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.name.startsWith('__') || entry.name === 'build') continue;
        const full = path.join(dir, entry.name);
        const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          collect(full, rel);
        } else if (entry.isFile()) {
          files.push({ name: rel, content: fs.readFileSync(full, 'utf-8') });
        }
      }
    };

    collect(desktopDir, 'lubuntu_desktop');
    collect(docsDir, 'docs');
    res.json({ files });
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`secp256k1 Research & Recovery Lab listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
