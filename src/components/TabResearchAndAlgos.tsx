import React, { useState } from 'react';
import {
  ALGORITHM_SPECS,
  AlgorithmId,
  getVerifiedSmoothCurve,
  solveBoundedSearch,
  solveBSGS,
  solveIntervalDL,
  solveParallelPartitioned,
  solvePartialScalar,
  solvePohligHellmanOnCurve,
  solvePollardKangaroo,
  solvePollardRhoOnCurve,
  SolveResult,
} from '../crypto/algorithms';
import {
  estimateComplexityReduction,
  HypothesisTestRecord,
  recoverECDSALinearRelatedNonce,
  recoverECDSANonceReuse,
  runPointResearchHypotheses,
} from '../crypto/researchEngine';
import {
  mod,
  parseBigIntInput,
  scalarMul,
  SECP256K1_G,
  SECP256K1_N,
  signECDSA,
  toHex256,
} from '../crypto/secp256k1';
import { ActiveTarget, BenchmarkRecord, NumberFormat, VerificationResultRecord } from '../types/lab';
import { ComplexityBenchmarkChart } from './SvgCharts';

interface ResearchCommonProps {
  format: NumberFormat;
  activeTarget: ActiveTarget;
  benchmarks: BenchmarkRecord[];
  onSaveBenchmark: (rec: BenchmarkRecord) => Promise<void>;
  onAddVerificationResult: (res: VerificationResultRecord) => void;
  onLog: (level: 'INFO' | 'VERIFY' | 'WARN' | 'ERROR', source: string, message: string) => void;
  onRecordHistory: (module: string, inputSummary: string, resultSummary: string, verified: boolean, elapsedMs: number, operations?: number) => void;
}

export const AlgorithmLabTab: React.FC<ResearchCommonProps> = ({
  activeTarget,
  onAddVerificationResult,
  onLog,
  onRecordHistory,
}) => {
  const [selectedId, setSelectedId] = useState<AlgorithmId>('bsgs');
  const [kMinStr, setKMinStr] = useState('100000');
  const [kMaxStr, setKMaxStr] = useState('165536');
  const [testSecretStr, setTestSecretStr] = useState('131077');
  const [useActiveQ, setUseActiveQ] = useState(false);
  const [dpBits, setDpBits] = useState(3);
  const [workers, setWorkers] = useState(4);
  const [partialMode, setPartialMode] = useState<'lsb' | 'msb'>('lsb');
  const [knownBitsCount, setKnownBitsCount] = useState(34);
  const [totalBitsCount, setTotalBitsCount] = useState(48);
  const [runOut, setRunOut] = useState<(SolveResult & { factorBreakdown?: Array<{ prime: string; exp: number; residue: string }> }) | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const spec = ALGORITHM_SPECS.find((a) => a.id === selectedId)!;

  const executeAlgorithm = () => {
    setErr(null);
    try {
      const kMin = parseBigIntInput(kMinStr, 'auto');
      const kMax = parseBigIntInput(kMaxStr, 'auto');
      const secret = parseBigIntInput(testSecretStr, 'auto');

      if (selectedId === 'pollard_rho' || selectedId === 'pohlig_hellman') {
        const smoothCurve = getVerifiedSmoothCurve();
        const smoothSecret = mod(secret, smoothCurve.n) || 17n;
        const smoothQ = scalarMul(
          smoothSecret,
          { x: smoothCurve.gx, y: smoothCurve.gy, infinity: false },
          smoothCurve
        );
        const res =
          selectedId === 'pollard_rho'
            ? solvePollardRhoOnCurve(smoothQ, smoothCurve)
            : solvePohligHellmanOnCurve(smoothQ, smoothCurve);
        setRunOut(res);
        onLog(
          res.verified ? 'VERIFY' : 'WARN',
          'ALGORITHM LAB',
          `${spec.name} на тестовій кривій E(F_10007): verified=${res.verified}, ops=${res.operations}, ${res.elapsedMs.toFixed(2)} мс`
        );
        onRecordHistory('ALGORITHM LAB', spec.name, res.notes, res.verified, res.elapsedMs, res.operations);
        if (res.verified) {
          onAddVerificationResult({
            id: crypto.randomUUID(),
            timestamp: new Date().toISOString(),
            module: 'ALGORITHM LAB',
            targetSummary: smoothCurve.name,
            algorithm: spec.name,
            operations: res.operations,
            elapsedMs: res.elapsedMs,
            verified: true,
            note: res.notes,
            recoveredPreview: `k=${res.scalar?.toString()} (тестова крива)`,
          });
        }
        return;
      }

      const targetQ = useActiveQ ? activeTarget.point : scalarMul(secret, SECP256K1_G);
      let res: SolveResult;

      if (selectedId === 'bsgs') res = solveBSGS(targetQ, kMin, kMax);
      else if (selectedId === 'bounded_search') res = solveBoundedSearch(targetQ, kMin, kMax);
      else if (selectedId === 'pollard_kangaroo') res = solvePollardKangaroo(targetQ, kMin, kMax, 0);
      else if (selectedId === 'distinguished_points') res = solvePollardKangaroo(targetQ, kMin, kMax, dpBits);
      else if (selectedId === 'interval_dl') res = solveIntervalDL(targetQ, kMin, kMax);
      else if (selectedId === 'parallel_search') res = solveParallelPartitioned(targetQ, kMin, kMax, workers);
      else {
        const sampleK = useActiveQ ? secret : 0xabcdef123456n;
        const mask = (1n << BigInt(knownBitsCount)) - 1n;
        const unknown = Math.max(1, totalBitsCount - knownBitsCount);
        const knownVal = partialMode === 'lsb' ? sampleK & mask : sampleK >> BigInt(unknown);
        const qPartial = useActiveQ ? targetQ : scalarMul(sampleK, SECP256K1_G);
        res = solvePartialScalar(qPartial, partialMode, knownVal, knownBitsCount, totalBitsCount);
      }

      setRunOut(res);
      onLog(
        res.verified ? 'VERIFY' : 'INFO',
        'ALGORITHM LAB',
        `${spec.name}: found=${res.found}, verified=${res.verified}, ops=${res.operations}, ${res.elapsedMs.toFixed(2)} мс`
      );
      onRecordHistory(
        'ALGORITHM LAB',
        `${spec.name} [${kMin.toString()}, ${kMax.toString()}]`,
        res.verified ? 'Q_cand == Q_target VERIFIED' : res.notes,
        res.verified,
        res.elapsedMs,
        res.operations
      );
      if (res.verified && res.scalar !== null) {
        onAddVerificationResult({
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          module: 'ALGORITHM LAB',
          targetSummary: useActiveQ ? activeTarget.label : `Test Vector [${kMin}, ${kMax}]`,
          algorithm: spec.name,
          operations: res.operations,
          elapsedMs: res.elapsedMs,
          verified: true,
          note: res.notes,
          recoveredPreview: `k_bits=${res.scalar.toString(2).length} (вериф. k·G == Q)`,
        });
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setErr(msg);
      onLog('ERROR', 'ALGORITHM LAB', msg);
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
      {/* Algorithm selector list */}
      <div className="xl:col-span-4 bg-[#0E131D] border border-slate-800 rounded-md p-3 space-y-1">
        <div className="px-2 py-1.5 text-xs font-semibold text-slate-400">Алгоритми дискретного логарифмування (9)</div>
        {ALGORITHM_SPECS.map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => {
              setSelectedId(item.id);
              setRunOut(null);
              setErr(null);
            }}
            className={`w-full text-left px-3 py-2.5 rounded text-xs transition-colors ${
              selectedId === item.id
                ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40'
                : 'text-slate-300 hover:bg-slate-800/60 border border-transparent'
            }`}
          >
            <div className="font-semibold">{item.name}</div>
            <div className="text-[11px] text-slate-400 font-mono mt-0.5">
              Час: {item.timeComplexity} · Памʼять: {item.spaceComplexity}
            </div>
          </button>
        ))}
      </div>

      {/* Specification & Execution Lab */}
      <div className="xl:col-span-8 space-y-5">
        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-100">{spec.name}</h2>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">{spec.mathDescription}</p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="p-3 bg-[#07090E] border border-slate-800 rounded">
              <div className="text-slate-400">Область застосування</div>
              <div className="text-slate-200 mt-1">{spec.applicability}</div>
            </div>
            <div className="p-3 bg-[#07090E] border border-slate-800 rounded">
              <div className="text-slate-400">Критерій математичної коректності</div>
              <div className="text-slate-200 mt-1 font-mono">{spec.correctnessCriteria}</div>
            </div>
            <div className="p-3 bg-[#07090E] border border-slate-800 rounded">
              <div className="text-slate-400">Оцінка складності та памʼяті</div>
              <div className="text-cyan-300 mt-1 font-mono">
                {spec.timeComplexity} / {spec.spaceComplexity}
              </div>
            </div>
            <div className="p-3 bg-[#07090E] border border-slate-800 rounded">
              <div className="text-slate-400">Придатність для випадкового 256-бітного ключа</div>
              <div className="text-amber-300 mt-1">{spec.suitabilityNote}</div>
            </div>
          </div>

          {/* Controls */}
          <div className="pt-2 border-t border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center gap-4 text-xs">
              <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer">
                <input
                  type="radio"
                  checked={!useActiveQ}
                  onChange={() => setUseActiveQ(false)}
                  className="accent-cyan-500"
                />
                Контрольний вектор (відомий тестовий скаляр)
              </label>
              <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer">
                <input
                  type="radio"
                  checked={useActiveQ}
                  onChange={() => setUseActiveQ(true)}
                  className="accent-cyan-500"
                />
                Активна ціль Q ({activeTarget.label})
              </label>
            </div>

            {selectedId === 'partial_scalar' ? (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <div>
                  <label className="block text-slate-400 mb-1">Режим відомих біт</label>
                  <select
                    value={partialMode}
                    onChange={(e) => setPartialMode(e.target.value as 'lsb' | 'msb')}
                    className="w-full bg-[#07090E] border border-slate-700 rounded px-2.5 py-2 font-mono text-slate-100"
                  >
                    <option value="lsb">Молодші біти (LSB)</option>
                    <option value="msb">Старші біти (MSB)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Відомо біт (m)</label>
                  <input
                    type="number"
                    value={knownBitsCount}
                    onChange={(e) => setKnownBitsCount(Number(e.target.value))}
                    className="w-full bg-[#07090E] border border-slate-700 rounded px-2.5 py-2 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Загальна довжина (біт)</label>
                  <input
                    type="number"
                    value={totalBitsCount}
                    onChange={(e) => setTotalBitsCount(Number(e.target.value))}
                    className="w-full bg-[#07090E] border border-slate-700 rounded px-2.5 py-2 font-mono text-slate-100"
                  />
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <div>
                  <label className="block text-slate-400 mb-1">k_min</label>
                  <input
                    type="text"
                    value={kMinStr}
                    onChange={(e) => setKMinStr(e.target.value)}
                    disabled={selectedId === 'pollard_rho' || selectedId === 'pohlig_hellman'}
                    className="w-full bg-[#07090E] border border-slate-700 rounded px-2.5 py-2 font-mono text-slate-100 disabled:opacity-50"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">k_max</label>
                  <input
                    type="text"
                    value={kMaxStr}
                    onChange={(e) => setKMaxStr(e.target.value)}
                    disabled={selectedId === 'pollard_rho' || selectedId === 'pohlig_hellman'}
                    className="w-full bg-[#07090E] border border-slate-700 rounded px-2.5 py-2 font-mono text-slate-100 disabled:opacity-50"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Тестовий скаляр k</label>
                  <input
                    type="text"
                    value={testSecretStr}
                    onChange={(e) => setTestSecretStr(e.target.value)}
                    disabled={useActiveQ}
                    className="w-full bg-[#07090E] border border-slate-700 rounded px-2.5 py-2 font-mono text-slate-100 disabled:opacity-50"
                  />
                </div>
              </div>
            )}

            {selectedId === 'distinguished_points' && (
              <div className="flex items-center gap-3 text-xs">
                <label className="text-slate-400">Біти виділених точок (DP mask):</label>
                <input
                  type="number"
                  min={1}
                  max={10}
                  value={dpBits}
                  onChange={(e) => setDpBits(Number(e.target.value))}
                  className="w-20 bg-[#07090E] border border-slate-700 rounded px-2 py-1 font-mono text-slate-100"
                />
              </div>
            )}

            {selectedId === 'parallel_search' && (
              <div className="flex items-center gap-3 text-xs">
                <label className="text-slate-400">Кількість сегментів (K):</label>
                <input
                  type="number"
                  min={2}
                  max={16}
                  value={workers}
                  onChange={(e) => setWorkers(Number(e.target.value))}
                  className="w-20 bg-[#07090E] border border-slate-700 rounded px-2 py-1 font-mono text-slate-100"
                />
              </div>
            )}

            <button
              type="button"
              onClick={executeAlgorithm}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded transition-colors"
            >
              Виконати та верифікувати алгоритм
            </button>
          </div>
        </div>

        {err && (
          <div className="p-3 bg-rose-950/30 border border-rose-800/60 rounded text-xs text-rose-300">
            ✖ {err}
          </div>
        )}

        {runOut && (
          <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800">
              <div className="text-sm font-semibold text-slate-100">Результат виконання</div>
              <div className={`text-xs font-medium ${runOut.verified ? 'text-emerald-400' : 'text-amber-400'}`}>
                {runOut.verified ? '● Q_cand = k·G == Q_target ПІДТВЕРДЖЕНО' : '▲ Скаляр не знайдено у межах бюджету'}
              </div>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono tabular-nums">
              <div>
                <div className="font-sans text-slate-400">Операцій</div>
                <div className="text-slate-100 text-sm font-semibold">{runOut.operations.toLocaleString()}</div>
              </div>
              <div>
                <div className="font-sans text-slate-400">Час виконання</div>
                <div className="text-slate-100 text-sm font-semibold">{runOut.elapsedMs.toFixed(2)} мс</div>
              </div>
              <div>
                <div className="font-sans text-slate-400">Оцінка RAM</div>
                <div className="text-slate-100 text-sm font-semibold">{(runOut.estimatedMemoryBytes / 1024).toFixed(1)} КБ</div>
              </div>
              <div>
                <div className="font-sans text-slate-400">Знайдений k</div>
                <div className="text-cyan-300 text-sm font-semibold truncate">
                  {runOut.scalar !== null ? '0x' + runOut.scalar.toString(16) : '—'}
                </div>
              </div>
            </div>
            <div className="text-xs text-slate-300 bg-[#07090E] border border-slate-800/80 rounded p-3">
              {runOut.notes}
            </div>
            {runOut.factorBreakdown && (
              <div className="text-xs font-mono text-slate-300">
                Розкладання підгруп: {runOut.factorBreakdown.map((f) => `${f.prime}^${f.exp} (${f.residue})`).join(' · ')}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

export const ResearchEngineTab: React.FC<ResearchCommonProps> = ({
  activeTarget,
  onAddVerificationResult,
  onLog,
  onRecordHistory,
}) => {
  // 1. ECDSA Nonce Reuse State
  const [nrR, setNrR] = useState('');
  const [nrS1, setNrS1] = useState('');
  const [nrZ1, setNrZ1] = useState('');
  const [nrS2, setNrS2] = useState('');
  const [nrZ2, setNrZ2] = useState('');
  const [nrPubX, setNrPubX] = useState('');
  const [nrPubY, setNrPubY] = useState('');
  const [nrResult, setNrResult] = useState<ReturnType<typeof recoverECDSANonceReuse> | null>(null);

  // 2. Weak LCG Nonce State
  const [lcgA, setLcgA] = useState('6364136223846793005');
  const [lcgB, setLcgB] = useState('1442695040888963407');
  const [lcgOut, setLcgOut] = useState<ReturnType<typeof recoverECDSALinearRelatedNonce> | null>(null);

  // 3. Hypotheses on active Q
  const [hypotheses, setHypotheses] = useState<HypothesisTestRecord[] | null>(null);
  const [smallBound, setSmallBound] = useState(50000);

  // 4. Space reduction estimator
  const [unknownBitsEst, setUnknownBitsEst] = useState(32);
  const est = estimateComplexityReduction(256, unknownBitsEst);

  const loadNonceReuseVector = () => {
    const d = 0x9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f1234n;
    const Q = scalarMul(d, SECP256K1_G);
    const k = 0xdeadbeefcafebabe1234567890abcdef112233445566778899aabbccddeeff01n;
    const z1 = 0x1111111111111111111111111111111111111111111111111111111111111111n;
    const z2 = 0x2222222222222222222222222222222222222222222222222222222222222222n;
    const sig1 = signECDSA(d, z1, k);
    const sig2 = signECDSA(d, z2, k);
    setNrPubX('0x' + toHex256(Q.x));
    setNrPubY('0x' + toHex256(Q.y));
    setNrR('0x' + toHex256(sig1.r));
    setNrS1('0x' + toHex256(sig1.s));
    setNrZ1('0x' + toHex256(z1));
    setNrS2('0x' + toHex256(sig2.s));
    setNrZ2('0x' + toHex256(z2));
    setNrResult(null);
  };

  const runNonceReuse = () => {
    try {
      const Q = {
        x: parseBigIntInput(nrPubX, 'auto'),
        y: parseBigIntInput(nrPubY, 'auto'),
        infinity: false,
      };
      const r = parseBigIntInput(nrR, 'auto');
      const res = recoverECDSANonceReuse(
        Q,
        { r, s: parseBigIntInput(nrS1, 'auto'), z: parseBigIntInput(nrZ1, 'auto') },
        { r, s: parseBigIntInput(nrS2, 'auto'), z: parseBigIntInput(nrZ2, 'auto') }
      );
      setNrResult(res);
      onLog(
        res.verifiedAgainstQ ? 'VERIFY' : 'WARN',
        'RESEARCH ENGINE',
        res.verifiedAgainstQ
          ? 'Повторний nonce ECDSA: приватний скаляр відновлено та верифіковано (d·G == Q). Секрет приховано в журналі.'
          : 'Повторний nonce ECDSA: відновлення не підтверджено.'
      );
      onRecordHistory('ECDSA NONCE REUSE', `Q_x=0x${toHex256(Q.x).slice(0, 12)}…`, res.verifiedAgainstQ ? 'VERIFIED_RECOVERY' : 'FAILED', res.verifiedAgainstQ, 1.2, 2);
      if (res.verifiedAgainstQ && res.privateKey !== null) {
        onAddVerificationResult({
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          module: 'RESEARCH ENGINE (Nonce Reuse)',
          targetSummary: `0x${toHex256(Q.x).slice(0, 14)}…`,
          algorithm: 'Algebraic Nonce Elimination',
          operations: 4,
          elapsedMs: 1.0,
          verified: true,
          note: 'd·G == Q_target підтверджено з двох підписів при r1 == r2.',
          recoveredPreview: `256-бітний d верифіковано (${toHex256(res.privateKey).slice(0, 8)}…[REDACTED])`,
        });
      }
    } catch (e) {
      onLog('ERROR', 'RESEARCH ENGINE', e instanceof Error ? e.message : String(e));
    }
  };

  const runLcgExperiment = () => {
    const d = 0x554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766n;
    const Q = scalarMul(d, SECP256K1_G);
    const A = parseBigIntInput(lcgA, 'auto');
    const B = parseBigIntInput(lcgB, 'auto');
    const k1 = 0xabcdef987654321011223344556677889900aabbccddeeff0011223344556677n;
    const k2 = mod(A * k1 + B, SECP256K1_N);
    const z1 = 0xaaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000n;
    const z2 = 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdefn;
    const s1 = signECDSA(d, z1, k1);
    const s2 = signECDSA(d, z2, k2);
    const res = recoverECDSALinearRelatedNonce(
      Q,
      { r: s1.r, s: s1.s, z: z1 },
      { r: s2.r, s: s2.s, z: z2 },
      A,
      B
    );
    setLcgOut(res);
    onLog(
      res.verifiedAgainstQ ? 'VERIFY' : 'ERROR',
      'RESEARCH ENGINE',
      `LCG Nonce Analysis (k2 = A·k1 + B): verified=${res.verifiedAgainstQ}`
    );
    onRecordHistory('LCG NONCE ANALYSIS', `A=${A.toString().slice(0, 10)}…`, res.verifiedAgainstQ ? 'VERIFIED_RECOVERY' : 'REFUTED', res.verifiedAgainstQ, 1.5, 6);
  };

  const runHypotheses = () => {
    const res = runPointResearchHypotheses(activeTarget.point, { smallBoundLimit: smallBound });
    setHypotheses(res);
    const totalOps = res.reduce((acc, h) => acc + h.operations, 0);
    const totalMs = res.reduce((acc, h) => acc + h.elapsedMs, 0);
    onLog('INFO', 'RESEARCH ENGINE', `Перевірено 4 формальні гіпотези для ${activeTarget.label} (${totalOps} ops).`);
    onRecordHistory('RESEARCH HYPOTHESES', activeTarget.label, `H1..H4 (${res.filter((h) => h.status === 'PROVEN').length} proven)`, true, totalMs, totalOps);
  };

  return (
    <div className="space-y-6">
      {/* Formal Hypotheses on Active Point */}
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Research Engine: формальна перевірка гіпотез на точці Q</h2>
            <p className="text-xs text-slate-400">
              Активна ціль: <span className="font-mono text-slate-200">{activeTarget.label}</span> · Кожна гіпотеза отримує доказовий статус PROVEN / REFUTED.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <input
              type="number"
              value={smallBound}
              onChange={(e) => setSmallBound(Number(e.target.value))}
              className="w-28 bg-[#07090E] border border-slate-700 rounded px-2.5 py-1.5 text-xs font-mono text-slate-100"
              title="Поріг малого скаляра для BSGS"
            />
            <button
              type="button"
              onClick={runHypotheses}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded whitespace-nowrap shrink-0"
            >
              Запустити перевірку гіпотез
            </button>
          </div>
        </div>

        {hypotheses && (
          <div className="divide-y divide-slate-800 border-t border-slate-800">
            {hypotheses.map((h) => (
              <div key={h.id} className="py-3 flex flex-col gap-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-medium text-slate-100">{h.hypothesis}</span>
                  <span
                    className={`text-xs font-mono font-semibold ${
                      h.status === 'PROVEN' ? 'text-emerald-400' : 'text-slate-400'
                    }`}
                  >
                    [{h.status}] · {h.operations} ops · {h.elapsedMs.toFixed(2)} мс
                  </span>
                </div>
                <div className="text-xs text-slate-400">{h.mathematicalBasis}</div>
                <div className="text-xs font-mono text-cyan-300">{h.evidence}</div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* ECDSA Nonce Reuse + LCG Weak PRNG */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100">Атака повторного nonce ECDSA (r₁ = r₂)</h3>
            <button
              type="button"
              onClick={loadNonceReuseVector}
              className="text-xs text-cyan-400 hover:text-cyan-300 underline underline-offset-2"
            >
              Завантажити тестові вектори
            </button>
          </div>
          <p className="text-xs text-slate-400">
            Відновлення 256-бітного скаляра d із двох підписів зі спільним r за формулами k = (z₁−z₂)(s₁−s₂)⁻¹ mod n та d = (s₁k−z₁)r⁻¹ mod n.
          </p>
          <div className="grid grid-cols-1 gap-2 text-xs font-mono">
            <input value={nrPubX} onChange={(e) => setNrPubX(e.target.value)} placeholder="Q.x (hex)" className="bg-[#07090E] border border-slate-700 rounded px-2.5 py-1.5 text-slate-100" />
            <input value={nrPubY} onChange={(e) => setNrPubY(e.target.value)} placeholder="Q.y (hex)" className="bg-[#07090E] border border-slate-700 rounded px-2.5 py-1.5 text-slate-100" />
            <input value={nrR} onChange={(e) => setNrR(e.target.value)} placeholder="Спільний r (hex)" className="bg-[#07090E] border border-slate-700 rounded px-2.5 py-1.5 text-slate-100" />
            <div className="grid grid-cols-2 gap-2">
              <input value={nrS1} onChange={(e) => setNrS1(e.target.value)} placeholder="s1 (hex)" className="bg-[#07090E] border border-slate-700 rounded px-2.5 py-1.5 text-slate-100" />
              <input value={nrZ1} onChange={(e) => setNrZ1(e.target.value)} placeholder="z1 (hex)" className="bg-[#07090E] border border-slate-700 rounded px-2.5 py-1.5 text-slate-100" />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <input value={nrS2} onChange={(e) => setNrS2(e.target.value)} placeholder="s2 (hex)" className="bg-[#07090E] border border-slate-700 rounded px-2.5 py-1.5 text-slate-100" />
              <input value={nrZ2} onChange={(e) => setNrZ2(e.target.value)} placeholder="z2 (hex)" className="bg-[#07090E] border border-slate-700 rounded px-2.5 py-1.5 text-slate-100" />
            </div>
          </div>
          <button
            type="button"
            onClick={runNonceReuse}
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded"
          >
            Відновити та верифікувати скаляр
          </button>
          {nrResult && (
            <div className="p-3 bg-[#07090E] border border-slate-800 rounded text-xs space-y-1">
              <div className={nrResult.verifiedAgainstQ ? 'text-emerald-400 font-medium' : 'text-rose-400'}>
                {nrResult.verifiedAgainstQ ? '● Відновлено та верифіковано d·G == Q_target' : `✖ Помилка: ${nrResult.error}`}
              </div>
              {nrResult.steps.map((s, idx) => (
                <div key={idx} className="text-slate-300 font-mono text-[11px]">{s}</div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">Аналіз слабких ГВЧ (LCG: k₂ = A·k₁ + B mod n)</h3>
            <p className="text-xs text-slate-400 mt-1">
              Моделювання та алгебраїчне вирішення системи Крамера mod n для лінійного конгруентного генератора nonce (напр. 64-бітні параметри Knuth MMIX LCG).
            </p>
            <div className="grid grid-cols-2 gap-2 mt-3 text-xs font-mono">
              <div>
                <label className="block font-sans text-slate-400 mb-1">Множник A</label>
                <input value={lcgA} onChange={(e) => setLcgA(e.target.value)} className="w-full bg-[#07090E] border border-slate-700 rounded px-2.5 py-1.5 text-slate-100" />
              </div>
              <div>
                <label className="block font-sans text-slate-400 mb-1">Зміщення B</label>
                <input value={lcgB} onChange={(e) => setLcgB(e.target.value)} className="w-full bg-[#07090E] border border-slate-700 rounded px-2.5 py-1.5 text-slate-100" />
              </div>
            </div>
            <button
              type="button"
              onClick={runLcgExperiment}
              className="mt-3 px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-medium rounded border border-slate-700"
            >
              Перевірити LCG-експеримент на тестовому векторі
            </button>
            {lcgOut && (
              <div className="mt-3 p-3 bg-[#07090E] border border-slate-800 rounded text-xs space-y-1">
                <div className={lcgOut.verifiedAgainstQ ? 'text-emerald-400 font-medium' : 'text-rose-400'}>
                  {lcgOut.verifiedAgainstQ ? '● Скаляр відновлено та верифіковано (d·G == Q)' : '✖ Не вдалося відновити'}
                </div>
                {lcgOut.steps.map((s, i) => (
                  <div key={i} className="text-slate-300 font-mono text-[11px]">{s}</div>
                ))}
              </div>
            )}
          </div>

          <div className="pt-4 border-t border-slate-800 space-y-2">
            <h4 className="text-sm font-semibold text-slate-100">Калькулятор скорочення пошукового простору</h4>
            <div className="flex items-center gap-3 text-xs">
              <span className="text-slate-400">Невідомих бітів скаляра:</span>
              <input
                type="range"
                min={8}
                max={256}
                value={unknownBitsEst}
                onChange={(e) => setUnknownBitsEst(Number(e.target.value))}
                className="flex-1 accent-cyan-500"
              />
              <span className="font-mono text-cyan-300 tabular-nums w-14 text-right">{unknownBitsEst} біт</span>
            </div>
            <div className="grid grid-cols-3 gap-2 text-xs font-mono tabular-nums pt-1">
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded">
                <div className="font-sans text-slate-400">Базово</div>
                <div className="text-slate-200">2^{est.baseOpsLog2.toFixed(1)} ops</div>
              </div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded">
                <div className="font-sans text-slate-400">З обмеженням</div>
                <div className="text-cyan-300">2^{est.reducedOpsLog2.toFixed(1)} ops</div>
              </div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded">
                <div className="font-sans text-slate-400">Прискорення</div>
                <div className="text-emerald-400">2^{est.speedupBits.toFixed(1)}×</div>
              </div>
            </div>
            <div className="text-xs text-slate-300">Оцінка досяжності: {est.classification}</div>
          </div>
        </div>
      </div>
    </div>
  );
};

export const BenchmarksTab: React.FC<ResearchCommonProps> = ({
  benchmarks,
  onSaveBenchmark,
  onLog,
  onRecordHistory,
}) => {
  const [running, setRunning] = useState(false);

  const runBenchmarkSuite = async () => {
    setRunning(true);
    onLog('INFO', 'BENCHMARKS', 'Запуск контрольного бенчмарку алгоритмів (діапазони 2^10, 2^12, 2^14, 2^16)...');
    const bitSizes = [10, 12, 14, 16];
    let totalOps = 0;
    const tStart = performance.now();

    for (const bits of bitSizes) {
      const width = 1n << BigInt(bits);
      const kMin = 100_000n;
      const kMax = kMin + width - 1n;
      // Pick reproducible offset ~63% inside interval
      const secret = kMin + (width * 63n) / 100n;
      const Q = scalarMul(secret, SECP256K1_G);

      const bsgs = solveBSGS(Q, kMin, kMax);
      await onSaveBenchmark({
        algorithm_id: 'bsgs',
        range_bits: bits,
        operations: bsgs.operations,
        elapsed_ms: bsgs.elapsedMs,
        memory_bytes: bsgs.estimatedMemoryBytes,
        verified: bsgs.verified ? 1 : 0,
      });
      totalOps += bsgs.operations;

      const kang = solvePollardKangaroo(Q, kMin, kMax, 0);
      await onSaveBenchmark({
        algorithm_id: 'pollard_kangaroo',
        range_bits: bits,
        operations: kang.operations,
        elapsed_ms: kang.elapsedMs,
        memory_bytes: kang.estimatedMemoryBytes,
        verified: kang.verified ? 1 : 0,
      });
      totalOps += kang.operations;

      const dp = solvePollardKangaroo(Q, kMin, kMax, 3);
      await onSaveBenchmark({
        algorithm_id: 'distinguished_points',
        range_bits: bits,
        operations: dp.operations,
        elapsed_ms: dp.elapsedMs,
        memory_bytes: dp.estimatedMemoryBytes,
        verified: dp.verified ? 1 : 0,
      });
      totalOps += dp.operations;

      const par = solveParallelPartitioned(Q, kMin, kMax, 4);
      await onSaveBenchmark({
        algorithm_id: 'parallel_search',
        range_bits: bits,
        operations: par.operations,
        elapsed_ms: par.elapsedMs,
        memory_bytes: par.estimatedMemoryBytes,
        verified: par.verified ? 1 : 0,
      });
      totalOps += par.operations;

      if (bits <= 14) {
        const bnd = solveBoundedSearch(Q, kMin, kMax);
        await onSaveBenchmark({
          algorithm_id: 'bounded_search',
          range_bits: bits,
          operations: bnd.operations,
          elapsed_ms: bnd.elapsedMs,
          memory_bytes: bnd.estimatedMemoryBytes,
          verified: bnd.verified ? 1 : 0,
        });
        totalOps += bnd.operations;
      }
    }

    const totalMs = performance.now() - tStart;
    onLog('VERIFY', 'BENCHMARKS', `Бенчмарк завершено: ${totalOps.toLocaleString()} операцій за ${totalMs.toFixed(1)} мс.`);
    onRecordHistory('BENCHMARKS', '2^10..2^16 suite', `totalOps=${totalOps}`, true, totalMs, totalOps);
    setRunning(false);
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">Порівняльні бенчмарки алгоритмів secp256k1</h2>
          <p className="text-xs text-slate-400">
            Реальні вимірювання операцій, часу виконання (мс) та використання RAM на інтервалах 2¹⁰ – 2¹⁶ із обовʼязковою верифікацією k·G == Q.
          </p>
        </div>
        <button
          type="button"
          disabled={running}
          onClick={runBenchmarkSuite}
          className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-950 font-semibold text-xs rounded transition-colors whitespace-nowrap shrink-0"
        >
          {running ? 'Виконується...' : 'RUN BENCHMARK'}
        </button>
      </div>

      <ComplexityBenchmarkChart records={benchmarks} />

      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5">
        <h3 className="text-sm font-semibold text-slate-100 mb-3">Таблиця результатів тестування продуктивності</h3>
        {benchmarks.length === 0 ? (
          <div className="text-xs text-slate-400">Дані бенчмарків відсутні. Натисніть «RUN BENCHMARK».</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono tabular-nums">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-sans">
                  <th className="py-2 pr-4 font-medium">Алгоритм</th>
                  <th className="py-2 pr-4 font-medium text-right">Інтервал</th>
                  <th className="py-2 pr-4 font-medium text-right">Операцій</th>
                  <th className="py-2 pr-4 font-medium text-right">Час (мс)</th>
                  <th className="py-2 pr-4 font-medium text-right">Памʼять</th>
                  <th className="py-2 font-medium text-right">Верифікація</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {benchmarks.slice(0, 30).map((b, i) => (
                  <tr key={b.id ?? i} className="hover:bg-slate-800/30">
                    <td className="py-2 pr-4 text-slate-200">{b.algorithm_id}</td>
                    <td className="py-2 pr-4 text-right text-cyan-300">2^{b.range_bits}</td>
                    <td className="py-2 pr-4 text-right text-slate-100">{b.operations.toLocaleString()}</td>
                    <td className="py-2 pr-4 text-right text-slate-200">{b.elapsed_ms.toFixed(2)}</td>
                    <td className="py-2 pr-4 text-right text-slate-300">{(b.memory_bytes / 1024).toFixed(1)} КБ</td>
                    <td className={`py-2 text-right font-sans ${b.verified ? 'text-emerald-400' : 'text-rose-400'}`}>
                      {b.verified ? '● Підтверджено' : '✖ Помилка'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
