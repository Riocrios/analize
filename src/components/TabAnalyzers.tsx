import React, { useState } from 'react';
import {
  AffinePoint,
  analyzePointAlgebra,
  modInv,
  modPow,
  modSqrtSecp256k1,
  parseBigIntInput,
  parsePublicKey,
  pointAdd,
  pointDouble,
  pointNegate,
  scalarMul,
  SECP256K1_BETA,
  SECP256K1_G,
  SECP256K1_GX,
  SECP256K1_GY,
  SECP256K1_LAMBDA,
  SECP256K1_N,
  SECP256K1_P,
  serializeCompressed,
  serializeUncompressed,
  signECDSA,
  toHex256,
  verifyECDSA,
} from '../crypto/secp256k1';
import {
  decodeBitcoinAddress,
  DecodedAddressInfo,
  deriveAddressesFromPoint,
  DerivedAddressBundle,
  bech32Encode,
  hexToBytes,
} from '../crypto/bitcoinAddress';
import { analyzeBatchCoordinates, BatchAnalysisReport, BatchPointEntry } from '../crypto/researchEngine';
import { ActiveTarget, NumberFormat } from '../types/lab';
import { EllipticCurvePlot } from './SvgCharts';

interface AnalyzerCommonProps {
  format: NumberFormat;
  activeTarget: ActiveTarget;
  onSetActiveTarget: (target: ActiveTarget) => void;
  onLog: (level: 'INFO' | 'VERIFY' | 'WARN' | 'ERROR', source: string, message: string) => void;
  onRecordHistory: (module: string, inputSummary: string, resultSummary: string, verified: boolean, elapsedMs: number, operations?: number) => void;
}

const fmtBigInt = (val: bigint, format: NumberFormat) =>
  format === 'hex' ? '0x' + toHex256(val) : val.toString(10);

export const AddressAnalyzerTab: React.FC<AnalyzerCommonProps> = ({
  format,
  onSetActiveTarget,
  onLog,
  onRecordHistory,
}) => {
  const [address, setAddress] = useState('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH');
  const [decoded, setDecoded] = useState<DecodedAddressInfo | null>(() =>
    decodeBitcoinAddress('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH')
  );
  const [error, setError] = useState<string | null>(null);

  const sampleTaproot = bech32Encode('bc', 1, hexToBytes(toHex256(SECP256K1_G.x)));

  const handleAnalyze = (inputAddr = address) => {
    const t0 = performance.now();
    try {
      const info = decodeBitcoinAddress(inputAddr);
      setDecoded(info);
      setError(null);
      const elapsed = performance.now() - t0;
      onLog('VERIFY', 'ADDRESS ANALYZER', `Декодовано ${info.type} (${info.encoding}) · Контрольна сума валідна`);
      onRecordHistory(
        'ADDRESS ANALYZER',
        inputAddr.trim(),
        `${info.type} · ${info.network} · payload=${info.payloadHex.slice(0, 16)}…`,
        info.checksumValid,
        elapsed,
        1
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      setDecoded(null);
      onLog('ERROR', 'ADDRESS ANALYZER', msg);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5">
        <h2 className="text-base font-semibold text-slate-100 mb-1">Аналізатор Bitcoin-адрес</h2>
        <p className="text-xs text-slate-400 mb-4">
          Декодування Base58Check (P2PKH / P2SH), Bech32 (P2WPKH / P2WSH) та Bech32m (Taproot P2TR), перевірка контрольної суми та екстракція x-only точки secp256k1 для Taproot.
        </p>

        <div className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            placeholder="Введіть Bitcoin-адресу (1..., 3..., bc1q..., bc1p...)"
            className="flex-1 bg-[#07090E] border border-slate-700 focus:border-cyan-500 rounded px-3 py-2 text-sm font-mono text-slate-100 outline-none"
          />
          <button
            type="button"
            onClick={() => handleAnalyze(address)}
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded transition-colors whitespace-nowrap shrink-0"
          >
            ANALYZE
          </button>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <span>Контрольні приклади:</span>
          <button
            type="button"
            onClick={() => {
              const v = '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH';
              setAddress(v);
              handleAnalyze(v);
            }}
            className="text-cyan-400 hover:text-cyan-300 underline underline-offset-2 font-mono"
          >
            P2PKH (k=1)
          </button>
          <span aria-hidden="true">·</span>
          <button
            type="button"
            onClick={() => {
              const v = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
              setAddress(v);
              handleAnalyze(v);
            }}
            className="text-cyan-400 hover:text-cyan-300 underline underline-offset-2 font-mono"
          >
            Bech32 (k=1)
          </button>
          <span aria-hidden="true">·</span>
          <button
            type="button"
            onClick={() => {
              setAddress(sampleTaproot);
              handleAnalyze(sampleTaproot);
            }}
            className="text-cyan-400 hover:text-cyan-300 underline underline-offset-2 font-mono"
          >
            Taproot P2TR (x=G_x)
          </button>
        </div>

        {error && (
          <div className="mt-4 p-3 bg-rose-950/30 border border-rose-800/60 rounded text-xs text-rose-300">
            ✖ Помилка валідації адреси: {error}
          </div>
        )}
      </div>

      {decoded && (
        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <div className="text-xs text-slate-400">Результат декодування</div>
              <div className="text-sm font-mono text-slate-100 break-all mt-0.5">{decoded.address}</div>
            </div>
            <div className="text-xs font-medium text-emerald-400">
              ● Контрольна сума {decoded.encoding} валідна
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div>
              <div className="text-slate-400 mb-1">Тип скрипта</div>
              <div className="font-mono text-slate-100 text-sm font-semibold">{decoded.type}</div>
            </div>
            <div>
              <div className="text-slate-400 mb-1">Мережа / Кодування</div>
              <div className="font-mono text-slate-100 text-sm">
                {decoded.network} · {decoded.encoding}
                {decoded.witnessVersion !== null ? ` (v${decoded.witnessVersion})` : ''}
              </div>
            </div>
            <div>
              <div className="text-slate-400 mb-1">Пряма точка secp256k1 з адреси</div>
              <div className={`font-medium text-sm ${decoded.publicKeyRecoverableFromAddressAlone ? 'text-emerald-400' : 'text-amber-400'}`}>
                {decoded.publicKeyRecoverableFromAddressAlone
                  ? '● Доступна (Taproot x-only)'
                  : '▲ Прихована криптографічним хешем'}
              </div>
            </div>
          </div>

          <div>
            <div className="text-xs text-slate-400 mb-1">Payload (Hash160 / Witness Program)</div>
            <div className="p-2.5 bg-[#07090E] border border-slate-800 rounded font-mono text-xs text-cyan-300 break-all">
              0x{decoded.payloadHex}
            </div>
          </div>

          <div className="p-3 bg-[#07090E] border border-slate-800/80 rounded text-xs text-slate-300 leading-relaxed">
            <span className="font-semibold text-slate-200">Математичне обґрунтування: </span>
            {decoded.mathematicalNote}
          </div>

          {decoded.taprootPoint && (
            <div className="pt-2 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800">
              <div className="text-xs font-mono text-slate-300 truncate max-w-2xl">
                Точка Taproot: X = {fmtBigInt(decoded.taprootPoint.x, format).slice(0, 32)}… · Y (even) = {fmtBigInt(decoded.taprootPoint.y, format).slice(0, 32)}…
              </div>
              <button
                type="button"
                onClick={() => {
                  onSetActiveTarget({
                    label: `Taproot ${decoded.address.slice(0, 12)}…`,
                    point: decoded.taprootPoint!,
                    source: 'ADDRESS ANALYZER',
                  });
                  onLog('INFO', 'ADDRESS ANALYZER', `Точку з адреси ${decoded.address.slice(0, 14)}… встановлено активною ціллю Q.`);
                }}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-cyan-300 text-xs font-medium rounded border border-slate-700 whitespace-nowrap shrink-0"
              >
                Встановити як активну ціль Q
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export const PublicKeyAnalyzerTab: React.FC<AnalyzerCommonProps> = ({
  format,
  onSetActiveTarget,
  onLog,
  onRecordHistory,
}) => {
  const [pubHex, setPubHex] = useState(
    '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
  );
  const [parsed, setParsed] = useState<ReturnType<typeof parsePublicKey> | null>(() =>
    parsePublicKey('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
  );
  const [addrs, setAddrs] = useState<DerivedAddressBundle | null>(() =>
    deriveAddressesFromPoint(SECP256K1_G)
  );
  const [error, setError] = useState<string | null>(null);

  const runParse = (val = pubHex) => {
    const t0 = performance.now();
    try {
      const p = parsePublicKey(val);
      const a = deriveAddressesFromPoint(p.point);
      setParsed(p);
      setAddrs(a);
      setError(null);
      const elapsed = performance.now() - t0;
      onLog('VERIFY', 'PUBLIC KEY ANALYZER', `Валідний ${p.format} SEC-ключ · n·Q = O підтверджено`);
      onRecordHistory(
        'PUBLIC KEY ANALYZER',
        val.trim().slice(0, 26) + '…',
        `format=${p.format} · P2PKH=${a.p2pkhCompressed}`,
        p.groupOrderValid,
        elapsed,
        1
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      setParsed(null);
      setAddrs(null);
      onLog('ERROR', 'PUBLIC KEY ANALYZER', msg);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5">
        <h2 className="text-base font-semibold text-slate-100 mb-1">Аналізатор публічного ключа SEC</h2>
        <p className="text-xs text-slate-400 mb-4">
          Введіть стиснений (02/03, 33 байти), нестиснений (04, 65 байтів) або x-only (32 байти) ключ для декомпресії, перевірки кривої та деривації адрес Bitcoin.
        </p>
        <div className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={pubHex}
            onChange={(e) => setPubHex(e.target.value)}
            placeholder="02..., 03..., або 04..."
            className="flex-1 bg-[#07090E] border border-slate-700 focus:border-cyan-500 rounded px-3 py-2 text-xs font-mono text-slate-100 outline-none"
          />
          <button
            type="button"
            onClick={() => runParse(pubHex)}
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded transition-colors whitespace-nowrap shrink-0"
          >
            ANALYZE
          </button>
          <button
            type="button"
            onClick={() => {
              runParse(pubHex);
              if (parsed) {
                onSetActiveTarget({
                  label: `PubKey ${parsed.compressedHex.slice(0, 12)}…`,
                  point: parsed.point,
                  source: 'PUBLIC KEY ANALYZER',
                });
              }
            }}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 font-medium text-xs rounded border border-slate-700 transition-colors whitespace-nowrap shrink-0"
          >
            VALIDATE POINT
          </button>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-400">
          <span>Контрольні ключі:</span>
          <button
            type="button"
            onClick={() => {
              const k2 = serializeCompressed(scalarMul(2n, SECP256K1_G));
              setPubHex(k2);
              runParse(k2);
            }}
            className="text-cyan-400 hover:text-cyan-300 underline underline-offset-2 font-mono"
          >
            2·G (Compressed)
          </button>
          <span aria-hidden="true">·</span>
          <button
            type="button"
            onClick={() => {
              const k12345 = serializeUncompressed(scalarMul(12345n, SECP256K1_G));
              setPubHex(k12345);
              runParse(k12345);
            }}
            className="text-cyan-400 hover:text-cyan-300 underline underline-offset-2 font-mono"
          >
            12345·G (Uncompressed)
          </button>
        </div>

        {error && (
          <div className="mt-4 p-3 bg-rose-950/30 border border-rose-800/60 rounded text-xs text-rose-300">
            ✖ {error}
          </div>
        )}
      </div>

      {parsed && addrs && (
        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div className="text-xs text-slate-300">
              Формат: <span className="font-mono font-semibold text-slate-100">{parsed.format}</span> · Порядок групи n:{' '}
              <span className="text-emerald-400 font-medium">● n·Q = O підтверджено</span>
            </div>
            <button
              type="button"
              onClick={() => {
                onSetActiveTarget({
                  label: `PubKey ${parsed.compressedHex.slice(0, 12)}…`,
                  point: parsed.point,
                  source: 'PUBLIC KEY ANALYZER',
                });
                onLog('INFO', 'PUBLIC KEY ANALYZER', 'Точку встановлено як активну ціль Q.');
              }}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-cyan-300 text-xs font-medium rounded border border-slate-700 whitespace-nowrap shrink-0"
            >
              Передати в Coordinate / Algorithm Lab
            </button>
          </div>

          <div className="grid grid-cols-1 gap-3 text-xs font-mono">
            <div>
              <div className="font-sans text-slate-400 mb-1">Координата X ({format.toUpperCase()})</div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded text-slate-100 break-all">
                {fmtBigInt(parsed.point.x, format)}
              </div>
            </div>
            <div>
              <div className="font-sans text-slate-400 mb-1">Координата Y ({format.toUpperCase()})</div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded text-slate-100 break-all">
                {fmtBigInt(parsed.point.y, format)}
              </div>
            </div>
            <div>
              <div className="font-sans text-slate-400 mb-1">Compressed SEC (33 bytes)</div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded text-cyan-300 break-all">
                {parsed.compressedHex}
              </div>
            </div>
            <div>
              <div className="font-sans text-slate-400 mb-1">Uncompressed SEC (65 bytes)</div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded text-slate-300 break-all">
                {parsed.uncompressedHex}
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
            <div className="p-3 bg-[#07090E] border border-slate-800/80 rounded">
              <div className="font-sans text-slate-400 mb-1">P2PKH (Compressed)</div>
              <div className="text-slate-100 break-all">{addrs.p2pkhCompressed}</div>
            </div>
            <div className="p-3 bg-[#07090E] border border-slate-800/80 rounded">
              <div className="font-sans text-slate-400 mb-1">P2WPKH (Bech32)</div>
              <div className="text-slate-100 break-all">{addrs.p2wpkhBech32}</div>
            </div>
            <div className="p-3 bg-[#07090E] border border-slate-800/80 rounded">
              <div className="font-sans text-slate-400 mb-1">P2SH-P2WPKH</div>
              <div className="text-slate-100 break-all">{addrs.p2shP2wpkh}</div>
            </div>
            <div className="p-3 bg-[#07090E] border border-slate-800/80 rounded">
              <div className="font-sans text-slate-400 mb-1">Hash160 (Compressed)</div>
              <div className="text-slate-300 break-all">{addrs.hash160CompressedHex}</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export const CoordinateAnalyzerTab: React.FC<AnalyzerCommonProps> = ({
  format,
  activeTarget,
  onSetActiveTarget,
  onLog,
  onRecordHistory,
}) => {
  const [xInput, setXInput] = useState(() => fmtBigInt(activeTarget.point.x, format));
  const [yInput, setYInput] = useState(() => fmtBigInt(activeTarget.point.y, format));
  const [localFmt, setLocalFmt] = useState<NumberFormat>(format);
  const [analysis, setAnalysis] = useState<ReturnType<typeof analyzePointAlgebra> | null>(() =>
    analyzePointAlgebra(activeTarget.point)
  );
  const [error, setError] = useState<string | null>(null);
  const [batchReport, setBatchReport] = useState<BatchAnalysisReport | null>(null);

  const handleValidate = () => {
    const t0 = performance.now();
    try {
      const x = parseBigIntInput(xInput, localFmt);
      const y = parseBigIntInput(yInput, localFmt);
      const pt: AffinePoint = { x, y, infinity: false };
      const alg = analyzePointAlgebra(pt);
      setAnalysis(alg);
      setError(null);
      const elapsed = performance.now() - t0;
      if (alg.groupOrderValid) {
        onSetActiveTarget({
          label: `Point (${toHex256(x).slice(0, 8)}…)`,
          point: pt,
          source: 'COORDINATE ANALYZER',
        });
        onLog('VERIFY', 'COORDINATE ANALYZER', 'Точка (X, Y) валідна: y² ≡ x³ + 7 mod p та n·Q = O.');
      } else {
        onLog('WARN', 'COORDINATE ANALYZER', 'Точка НЕ належить кривій secp256k1 або має хибний порядок.');
      }
      onRecordHistory(
        'COORDINATE ANALYZER',
        `X=0x${toHex256(x).slice(0, 12)}…`,
        alg.groupOrderValid ? 'VALID_ON_CURVE' : 'OFF_CURVE',
        alg.groupOrderValid,
        elapsed,
        1
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      setAnalysis(null);
      onLog('ERROR', 'COORDINATE ANALYZER', msg);
    }
  };

  const handleLoadActive = () => {
    setXInput(fmtBigInt(activeTarget.point.x, localFmt));
    setYInput(fmtBigInt(activeTarget.point.y, localFmt));
    setAnalysis(analyzePointAlgebra(activeTarget.point));
    setError(null);
  };

  const handleBatchUpload = async (file: File) => {
    const text = await file.text();
    processBatchText(text, file.name);
  };

  const processBatchText = (text: string, sourceName: string) => {
    const entries: BatchPointEntry[] = [];
    try {
      const trimmed = text.trim();
      if (trimmed.startsWith('[')) {
        const arr = JSON.parse(trimmed) as Array<{ label?: string; x: string; y: string }>;
        arr.forEach((row, idx) => {
          entries.push({
            id: String(idx + 1),
            label: row.label || `Row_${idx + 1}`,
            point: {
              x: parseBigIntInput(String(row.x), 'auto'),
              y: parseBigIntInput(String(row.y), 'auto'),
              infinity: false,
            },
          });
        });
      } else {
        const lines = trimmed.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
        lines.forEach((line, idx) => {
          const parts = line.split(/[,\t;]+/).map((s) => s.trim());
          if (parts.length >= 2) {
            const hasLabel = parts.length >= 3;
            const label = hasLabel ? parts[0] : `Pt_${idx + 1}`;
            const xStr = hasLabel ? parts[1] : parts[0];
            const yStr = hasLabel ? parts[2] : parts[1];
            entries.push({
              id: String(idx + 1),
              label,
              point: {
                x: parseBigIntInput(xStr, 'auto'),
                y: parseBigIntInput(yStr, 'auto'),
                infinity: false,
              },
            });
          }
        });
      }
      const report = analyzeBatchCoordinates(entries);
      setBatchReport(report);
      onLog(
        'INFO',
        'COORDINATE ANALYZER',
        `Батч "${sourceName}": ${report.validPoints}/${report.totalPoints} валідних точок, виявлено ${report.findings.length} математичних звʼязків.`
      );
      onRecordHistory(
        'BATCH COORDINATE SCAN',
        `${sourceName} (${entries.length} pts)`,
        `valid=${report.validPoints}, findings=${report.findings.length}`,
        true,
        report.elapsedMs,
        entries.length
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(`Помилка парсингу файлу координат: ${msg}`);
      onLog('ERROR', 'COORDINATE ANALYZER', msg);
    }
  };

  const loadSampleBatch = () => {
    const k0 = 0x12345678n;
    const p1 = scalarMul(k0, SECP256K1_G);
    const p2 = scalarMul(k0 + 17n, SECP256K1_G);
    const p3 = pointNegate(p1);
    const alg1 = analyzePointAlgebra(p1);
    const csv = [
      `K_Base,0x${toHex256(p1.x)},0x${toHex256(p1.y)}`,
      `K_Plus_17,0x${toHex256(p2.x)},0x${toHex256(p2.y)}`,
      `K_Negated,0x${toHex256(p3.x)},0x${toHex256(p3.y)}`,
      `K_GLV_Lambda,0x${toHex256(alg1.glvLambda1Point.x)},0x${toHex256(alg1.glvLambda1Point.y)}`,
      `Invalid_OffCurve,0x01,0x01`,
    ].join('\n');
    processBatchText(csv, 'sample_dataset.csv');
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Аналізатор координат (X, Y)</h2>
            <p className="text-xs text-slate-400">
              Перевірка рівняння y² ≡ x³ + 7 mod p, порядку групи, симетрій −Q та GLV-орбіт із точністю довільної довжини.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1 bg-[#07090E] border border-slate-800 rounded p-0.5">
              {(['hex', 'dec'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => {
                    setLocalFmt(m);
                    try {
                      const x = parseBigIntInput(xInput, localFmt);
                      const y = parseBigIntInput(yInput, localFmt);
                      setXInput(fmtBigInt(x, m));
                      setYInput(fmtBigInt(y, m));
                    } catch {
                      // keep text if unparseable
                    }
                  }}
                  className={`px-2.5 py-1 text-xs font-mono rounded transition-colors ${
                    localFmt === m ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {m.toUpperCase()}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={handleLoadActive}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 rounded border border-slate-700 whitespace-nowrap shrink-0"
            >
              Завантажити активну Q
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Координата X ({localFmt.toUpperCase()})</label>
            <input
              type="text"
              value={xInput}
              onChange={(e) => setXInput(e.target.value)}
              className="w-full bg-[#07090E] border border-slate-700 focus:border-cyan-500 rounded px-3 py-2 text-xs font-mono text-slate-100 outline-none"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Координата Y ({localFmt.toUpperCase()})</label>
            <input
              type="text"
              value={yInput}
              onChange={(e) => setYInput(e.target.value)}
              className="w-full bg-[#07090E] border border-slate-700 focus:border-cyan-500 rounded px-3 py-2 text-xs font-mono text-slate-100 outline-none"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={handleValidate}
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded transition-colors whitespace-nowrap shrink-0"
          >
            VALIDATE POINT
          </button>
          <button
            type="button"
            onClick={handleValidate}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 font-medium text-xs rounded border border-slate-700 transition-colors whitespace-nowrap shrink-0"
          >
            ANALYZE
          </button>
        </div>

        {error && (
          <div className="p-3 bg-rose-950/30 border border-rose-800/60 rounded text-xs text-rose-300">
            ✖ {error}
          </div>
        )}
      </div>

      {analysis && (
        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div className="text-sm font-semibold text-slate-100">Алгебраїчні інваріанти точки</div>
            <div className={`text-xs font-medium ${analysis.groupOrderValid ? 'text-emerald-400' : 'text-rose-400'}`}>
              {analysis.groupOrderValid
                ? '● Точка належить secp256k1 (y² - x³ - 7 ≡ 0 mod p, n·Q = O)'
                : '✖ Точка НЕ належить кривій secp256k1'}
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
            <div>
              <div className="text-slate-400">Залишок (y² − x³ − 7) mod p</div>
              <div className="font-mono text-slate-100 mt-1 truncate">
                {analysis.equationResidual === 0n ? '0 (точна тотожність)' : '0x' + analysis.equationResidual.toString(16).slice(0, 18) + '…'}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Довжина (X / Y біт)</div>
              <div className="font-mono text-slate-100 mt-1 tabular-nums">
                {analysis.xBitLength} / {analysis.yBitLength} біт
              </div>
            </div>
            <div>
              <div className="text-slate-400">Вага Геммінґа (X / Y)</div>
              <div className="font-mono text-slate-100 mt-1 tabular-nums">
                {analysis.xHammingWeight} / {analysis.yHammingWeight} одиниць
              </div>
            </div>
            <div>
              <div className="text-slate-400">Парність Y / X∈QR_p</div>
              <div className="font-mono text-slate-100 mt-1">
                {analysis.yParity} · {analysis.xIsQuadraticResidueModP ? 'X ∈ QR(F_p)' : 'X ∉ QR(F_p)'}
              </div>
            </div>
          </div>

          <div className="space-y-2 text-xs font-mono">
            <div>
              <div className="font-sans text-slate-400 mb-1">Інверсія точки −Q = (x, p − y)</div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded text-slate-300 break-all">
                Y_neg = {fmtBigInt(analysis.negatedPoint.y, localFmt)}
              </div>
            </div>
            <div>
              <div className="font-sans text-slate-400 mb-1">GLV-супутник φ(Q) = (β·x mod p, y) = λ·Q</div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded text-cyan-300 break-all">
                X_φ = {fmtBigInt(analysis.glvLambda1Point.x, localFmt)}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Batch Coordinate File Loader */}
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">Пакетний аналіз наборів координат із файлів (CSV / JSON / TXT)</h3>
            <p className="text-xs text-slate-400">
              Перевіряє валідність кожної точки, виявляє інверсні пари −Q, GLV-еквівалентності та послідовні зміщення Q_j − Q_i = Δ·G.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={loadSampleBatch}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300 rounded border border-slate-700 whitespace-nowrap shrink-0"
            >
              Тестовий батч (5 точок)
            </button>
            <label className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded cursor-pointer whitespace-nowrap shrink-0">
              Завантажити файл
              <input
                type="file"
                accept=".csv,.json,.txt"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) handleBatchUpload(file);
                }}
              />
            </label>
          </div>
        </div>

        {batchReport && (
          <div className="space-y-3 pt-2 border-t border-slate-800">
            <div className="flex flex-wrap items-center gap-4 text-xs font-mono text-slate-300 tabular-nums">
              <span>Усього: {batchReport.totalPoints}</span>
              <span className="text-emerald-400">Валідних: {batchReport.validPoints}</span>
              <span className="text-rose-400">Поза кривою: {batchReport.invalidPoints.length}</span>
              <span>Звʼязків: {batchReport.findings.length}</span>
              <span className="text-slate-400">Час: {batchReport.elapsedMs.toFixed(2)} мс</span>
            </div>

            {batchReport.findings.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2 pr-3 font-medium">Тип звʼязку</th>
                      <th className="py-2 pr-3 font-medium">Точка A</th>
                      <th className="py-2 pr-3 font-medium">Точка B</th>
                      <th className="py-2 font-medium">Математичний опис</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {batchReport.findings.map((f, i) => (
                      <tr key={i} className="hover:bg-slate-800/30">
                        <td className="py-2 pr-3 font-mono text-cyan-300">{f.type}</td>
                        <td className="py-2 pr-3 font-mono text-slate-200">{f.pointA}</td>
                        <td className="py-2 pr-3 font-mono text-slate-200">{f.pointB}</td>
                        <td className="py-2 text-slate-300">{f.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {batchReport.invalidPoints.length > 0 && (
              <div className="text-xs text-rose-300 font-mono">
                Відхилені точки: {batchReport.invalidPoints.map((p) => `${p.label} (${p.reason})`).join('; ')}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

export const MathematicsTab: React.FC<AnalyzerCommonProps> = ({
  format,
  onSetActiveTarget,
  onLog,
}) => {
  const [scalarInput, setScalarInput] = useState('7');
  const [scalarResult, setScalarResult] = useState<AffinePoint>(() => scalarMul(7n, SECP256K1_G));
  const [modA, setModA] = useState('123456789');
  const [modExp, setModExp] = useState('65537');
  const [modResult, setModResult] = useState<{ inv: string; pow: string; sqrt: string } | null>(null);
  const [ecdsaPriv, setEcdsaPriv] = useState('0x1e99423a4ed27608a15a2616a2b0e9e52ced330ac530edcc32c8ffc6a526aedd');
  const [ecdsaHash, setEcdsaHash] = useState('0x4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a');
  const [ecdsaNonce, setEcdsaNonce] = useState('0x7a1a7e52797fc8caaa435d2a4dace39158504bf204f1a545b5171d5748e81d0d');
  const [ecdsaOut, setEcdsaOut] = useState<{ r: string; s: string; valid: boolean } | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const computeScalar = () => {
    try {
      const k = parseBigIntInput(scalarInput, 'auto');
      const pt = scalarMul(k, SECP256K1_G);
      setScalarResult(pt);
      setErr(null);
      onLog('INFO', 'MATHEMATICS', `Обчислено Q = k·G (секрет приховано).`);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  const computeModular = () => {
    try {
      const a = parseBigIntInput(modA, 'auto');
      const e = parseBigIntInput(modExp, 'auto');
      const inv = modInv(a, SECP256K1_P);
      const pow = modPow(a, e, SECP256K1_P);
      const sq = modSqrtSecp256k1(a);
      setModResult({
        inv: fmtBigInt(inv, format),
        pow: fmtBigInt(pow, format),
        sqrt: sq !== null ? fmtBigInt(sq, format) : 'Не існує (квадратичний нелишок mod p)',
      });
      setErr(null);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  const computeEcdsa = () => {
    try {
      const d = parseBigIntInput(ecdsaPriv, 'auto');
      const z = parseBigIntInput(ecdsaHash, 'auto');
      const k = parseBigIntInput(ecdsaNonce, 'auto');
      const sig = signECDSA(d, z, k);
      const pub = scalarMul(d, SECP256K1_G);
      const ok = verifyECDSA(pub, z, sig.r, sig.s);
      setEcdsaOut({ r: toHex256(sig.r), s: toHex256(sig.s), valid: ok });
      setErr(null);
      onLog('VERIFY', 'MATHEMATICS', `ECDSA підпис згенеровано та перевірено (verify=${ok}).`);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  const doubleRes = pointDouble(scalarResult);
  const addGRes = pointAdd(scalarResult, SECP256K1_G);
  const negRes = pointNegate(scalarResult);

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Curve Constants */}
        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-3">
          <h2 className="text-base font-semibold text-slate-100">Точні параметри кривої secp256k1</h2>
          <p className="text-xs text-slate-400">
            Усі операції виконуються у цілочисельній арифметиці довільної точності (BigInt) без жодних floating-point типів.
          </p>
          <div className="space-y-2 text-xs font-mono">
            {[
              ['Поле p = 2²⁵⁶ − 2³² − 977', toHex256(SECP256K1_P)],
              ['Порядок групи n (просте, h=1)', toHex256(SECP256K1_N)],
              ['Базова точка G_x', toHex256(SECP256K1_GX)],
              ['Базова точка G_y', toHex256(SECP256K1_GY)],
              ['GLV λ (λ² + λ + 1 ≡ 0 mod n)', toHex256(SECP256K1_LAMBDA)],
              ['GLV β (β³ ≡ 1 mod p)', toHex256(SECP256K1_BETA)],
            ].map(([label, hex]) => (
              <div key={label} className="p-2 bg-[#07090E] border border-slate-800/80 rounded">
                <div className="font-sans text-slate-400 mb-0.5">{label}</div>
                <div className="text-slate-200 break-all">0x{hex}</div>
              </div>
            ))}
          </div>
        </div>

        <EllipticCurvePlot highlightMultiple={7} />
      </div>

      {err && (
        <div className="p-3 bg-rose-950/30 border border-rose-800/60 rounded text-xs text-rose-300">
          ✖ {err}
        </div>
      )}

      {/* Scalar Multiplication & Point Arithmetic */}
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">Калькулятор точок групи (Q = k·G, 2Q, Q + G, −Q)</h3>
            <p className="text-xs text-slate-400">Проективні якобіанові координати (X, Y, Z) для скалярного множення.</p>
          </div>
          <button
            type="button"
            onClick={() => {
              onSetActiveTarget({
                label: 'Custom k·G',
                point: scalarResult,
                source: 'SECP256K1 MATHEMATICS',
              });
            }}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300 rounded border border-slate-700 whitespace-nowrap shrink-0"
          >
            Встановити Q як активну ціль
          </button>
        </div>

        <div className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={scalarInput}
            onChange={(e) => setScalarInput(e.target.value)}
            placeholder="Скаляр k (DEC або 0xHEX)"
            className="flex-1 bg-[#07090E] border border-slate-700 focus:border-cyan-500 rounded px-3 py-2 text-xs font-mono text-slate-100 outline-none"
          />
          <button
            type="button"
            onClick={computeScalar}
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded whitespace-nowrap shrink-0"
          >
            Обчислити Q = k·G
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
          <div className="p-3 bg-[#07090E] border border-slate-800 rounded">
            <div className="font-sans text-slate-400 mb-1">Q = k·G (Compressed)</div>
            <div className="text-cyan-300 break-all">{scalarResult.infinity ? 'POINT_AT_INFINITY' : serializeCompressed(scalarResult)}</div>
          </div>
          <div className="p-3 bg-[#07090E] border border-slate-800 rounded">
            <div className="font-sans text-slate-400 mb-1">Point Doubling: 2·Q</div>
            <div className="text-slate-200 break-all">{doubleRes.infinity ? 'O' : serializeCompressed(doubleRes)}</div>
          </div>
          <div className="p-3 bg-[#07090E] border border-slate-800 rounded">
            <div className="font-sans text-slate-400 mb-1">Point Addition: Q + G</div>
            <div className="text-slate-200 break-all">{addGRes.infinity ? 'O' : serializeCompressed(addGRes)}</div>
          </div>
          <div className="p-3 bg-[#07090E] border border-slate-800 rounded">
            <div className="font-sans text-slate-400 mb-1">Point Negation: −Q</div>
            <div className="text-slate-200 break-all">{negRes.infinity ? 'O' : serializeCompressed(negRes)}</div>
          </div>
        </div>
      </div>

      {/* Modular Arithmetic & ECDSA */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-100">Модульна арифметика у F_p</h3>
          <div className="grid grid-cols-2 gap-3">
            <input
              type="text"
              value={modA}
              onChange={(e) => setModA(e.target.value)}
              placeholder="Число a"
              className="bg-[#07090E] border border-slate-700 rounded px-3 py-2 text-xs font-mono text-slate-100 outline-none"
            />
            <input
              type="text"
              value={modExp}
              onChange={(e) => setModExp(e.target.value)}
              placeholder="Степінь e"
              className="bg-[#07090E] border border-slate-700 rounded px-3 py-2 text-xs font-mono text-slate-100 outline-none"
            />
          </div>
          <button
            type="button"
            onClick={computeModular}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-medium rounded border border-slate-700"
          >
            Обчислити a⁻¹ mod p, a^e mod p, √a mod p
          </button>
          {modResult && (
            <div className="space-y-2 text-xs font-mono pt-2">
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded break-all">
                <span className="text-slate-400">a⁻¹ mod p: </span>{modResult.inv}
              </div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded break-all">
                <span className="text-slate-400">a^e mod p: </span>{modResult.pow}
              </div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded break-all">
                <span className="text-slate-400">√a mod p: </span>{modResult.sqrt}
              </div>
            </div>
          )}
        </div>

        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-100">Генератор та верифікатор векторів ECDSA</h3>
          <div className="space-y-2">
            <input
              type="text"
              value={ecdsaPriv}
              onChange={(e) => setEcdsaPriv(e.target.value)}
              placeholder="Тестовий скаляр d"
              className="w-full bg-[#07090E] border border-slate-700 rounded px-3 py-1.5 text-xs font-mono text-slate-100 outline-none"
            />
            <input
              type="text"
              value={ecdsaHash}
              onChange={(e) => setEcdsaHash(e.target.value)}
              placeholder="Хеш повідомлення z"
              className="w-full bg-[#07090E] border border-slate-700 rounded px-3 py-1.5 text-xs font-mono text-slate-100 outline-none"
            />
            <input
              type="text"
              value={ecdsaNonce}
              onChange={(e) => setEcdsaNonce(e.target.value)}
              placeholder="Тестовий nonce k"
              className="w-full bg-[#07090E] border border-slate-700 rounded px-3 py-1.5 text-xs font-mono text-slate-100 outline-none"
            />
          </div>
          <button
            type="button"
            onClick={computeEcdsa}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-medium rounded border border-slate-700"
          >
            Підписати та верифікувати ECDSA
          </button>
          {ecdsaOut && (
            <div className="space-y-1.5 text-xs font-mono pt-1">
              <div className="text-emerald-400 font-sans font-medium">
                {ecdsaOut.valid ? '● Верифікація підпису ECDSA пройдена' : '✖ Підпис недійсний'}
              </div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded break-all">r: 0x{ecdsaOut.r}</div>
              <div className="p-2 bg-[#07090E] border border-slate-800 rounded break-all">s: 0x{ecdsaOut.s}</div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
