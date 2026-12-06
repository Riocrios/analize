import { AffinePoint } from '../crypto/secp256k1';

export type TabId =
  | 'dashboard'
  | 'address'
  | 'pubkey'
  | 'coordinates'
  | 'mathematics'
  | 'algorithms'
  | 'research'
  | 'benchmarks'
  | 'results'
  | 'settings';

export type NumberFormat = 'hex' | 'dec';

export interface TelemetryData {
  cpuUsagePercent: number;
  cpuCores: number;
  cpuModel: string;
  loadAvg1m: number;
  hostRamTotalMb: number;
  hostRamUsedMb: number;
  processRssMb: number;
  processHeapMb: number;
  gpuAvailable: boolean;
  gpuStatus: string;
  uptimeSeconds: number;
  platform: string;
}

export interface LogEntry {
  id: number;
  created_at: string;
  level: 'INFO' | 'VERIFY' | 'WARN' | 'ERROR';
  source: string;
  message: string;
}

export interface HistoryItem {
  id: number;
  created_at: string;
  module: string;
  input_summary: string;
  result_summary: string;
  verified: number;
  elapsed_ms: number;
  operations: number;
}

export interface BenchmarkRecord {
  id?: number;
  created_at?: string;
  algorithm_id: string;
  range_bits: number;
  operations: number;
  elapsed_ms: number;
  memory_bytes: number;
  verified: number;
}

export interface ActiveTarget {
  label: string;
  point: AffinePoint;
  source: string;
}

export interface VerificationResultRecord {
  id: string;
  timestamp: string;
  module: string;
  targetSummary: string;
  algorithm: string;
  operations: number;
  elapsedMs: number;
  verified: boolean;
  note: string;
  recoveredPreview?: string;
}

export const TAB_ITEMS: Array<{ id: TabId; label: string; shortDesc: string }> = [
  { id: 'dashboard', label: 'DASHBOARD', shortDesc: 'Огляд та телеметрія' },
  { id: 'address', label: 'ADDRESS ANALYZER', shortDesc: 'Base58 / Bech32 / P2TR' },
  { id: 'pubkey', label: 'PUBLIC KEY ANALYZER', shortDesc: 'SEC 02/03/04 декомпресія' },
  { id: 'coordinates', label: 'COORDINATE ANALYZER', shortDesc: 'Аналіз X, Y та файлів' },
  { id: 'mathematics', label: 'SECP256K1 MATHEMATICS', shortDesc: 'Поле F_p, група, ECDSA' },
  { id: 'algorithms', label: 'ALGORITHM LAB', shortDesc: '9 алгоритмів ECDLP' },
  { id: 'research', label: 'RESEARCH ENGINE', shortDesc: 'Nonce, LCG, гіпотези' },
  { id: 'benchmarks', label: 'BENCHMARKS', shortDesc: 'Порівняння складності' },
  { id: 'results', label: 'RESULTS', shortDesc: 'Звіти та експорт' },
  { id: 'settings', label: 'SETTINGS', shortDesc: 'Тести та пакет Lubuntu' },
];
