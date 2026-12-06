import React, { useMemo, useState } from 'react';
import { BenchmarkRecord } from '../types/lab';

/**
 * Interactive SVG visualization of y^2 = x^3 + 7 over R (smooth curve geometry)
 * alongside discrete points k*G on the finite field toy analog E(F_97): y^2 = x^3 + 7 mod 97.
 */
export const EllipticCurvePlot: React.FC<{ highlightMultiple?: number }> = ({
  highlightMultiple = 5,
}) => {
  const [mode, setMode] = useState<'discrete' | 'real'>('discrete');
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  // Exact discrete points of y^2 = x^3 + 7 mod 97 generated from G_97
  const discreteData = useMemo(() => {
    const p = 97;
    const mod = (a: number, m: number) => ((a % m) + m) % m;
    const modInv = (a: number, m: number) => {
      let t = 0, newT = 1, r = m, newR = mod(a, m);
      while (newR !== 0) {
        const q = Math.floor(r / newR);
        [t, newT] = [newT, t - q * newT];
        [r, newR] = [newR, r - q * newR];
      }
      return t < 0 ? t + m : t;
    };
    const addPt = (p1: [number, number] | null, p2: [number, number] | null): [number, number] | null => {
      if (!p1) return p2;
      if (!p2) return p1;
      if (p1[0] === p2[0]) {
        if (mod(p1[1] + p2[1], p) === 0) return null;
        const lam = mod((3 * p1[0] * p1[0]) * modInv(2 * p1[1], p), p);
        const x3 = mod(lam * lam - 2 * p1[0], p);
        const y3 = mod(lam * (p1[0] - x3) - p1[1], p);
        return [x3, y3];
      }
      const lam = mod((p2[1] - p1[1]) * modInv(p2[0] - p1[0], p), p);
      const x3 = mod(lam * lam - p1[0] - p2[0], p);
      const y3 = mod(lam * (p1[0] - x3) - p1[1], p);
      return [x3, y3];
    };

    const allPoints: Array<[number, number]> = [];
    for (let x = 0; x < p; x++) {
      const rhs = mod(x * x * x + 7, p);
      for (let y = 0; y < p; y++) {
        if ((y * y) % p === rhs) allPoints.push([x, y]);
      }
    }

    // Pick generator (first non-trivial point)
    const G: [number, number] = [1, 18]; // 1^3 + 7 = 8; 18^2 = 324 ≡ 33? Let's pick exact from allPoints
    const gPt = allPoints.find(([x, y]) => (y * y) % p === (x * x * x + 7) % p && y !== 0) || [1, 1];
    const trail: Array<{ k: number; pt: [number, number] }> = [];
    let cur: [number, number] | null = gPt;
    for (let k = 1; k <= 20; k++) {
      if (!cur) break;
      trail.push({ k, pt: cur });
      cur = addPt(cur, gPt);
    }
    return { p, allPoints, trail, G };
  }, []);

  // Real curve y = +/- sqrt(x^3 + 7) for x in [-1.9129, 3.2]
  const realPaths = useMemo(() => {
    const xMin = -Math.cbrt(7);
    const xMax = 3.2;
    const steps = 160;
    const upper: string[] = [];
    const lower: string[] = [];
    const mapX = (x: number) => 44 + ((x + 2.5) / 6.0) * 432;
    const mapY = (y: number) => 135 - (y / 7.5) * 108;

    for (let i = 0; i <= steps; i++) {
      const x = xMin + ((xMax - xMin) * i) / steps;
      const val = Math.max(0, x * x * x + 7);
      const y = Math.sqrt(val);
      const sx = mapX(x).toFixed(1);
      const syU = mapY(y).toFixed(1);
      const syL = mapY(-y).toFixed(1);
      upper.push(`${i === 0 ? 'M' : 'L'} ${sx} ${syU}`);
      lower.push(`${i === 0 ? 'M' : 'L'} ${sx} ${syL}`);
    }
    return {
      upper: upper.join(' '),
      lower: lower.join(' '),
      mapX,
      mapY,
    };
  }, []);

  const hovered = hoveredIdx !== null ? discreteData.trail[hoveredIdx] : null;

  return (
    <div className="bg-[#0E131D] border border-slate-800 rounded-md p-4">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
        <div>
          <h4 className="text-sm font-semibold text-slate-100">
            Геометрія та дискретне розсіяння кривої y² = x³ + 7
          </h4>
          <p className="text-xs text-slate-400">
            {mode === 'discrete'
              ? 'Проєкція траєкторії k·G над скінченним полем F_97 (ілюстрація псевдовипадковості ECDLP)'
              : 'Неперервна крива над ℝ з операцією додавання хордою P + Q + R = O'}
          </p>
        </div>
        <div className="flex items-center gap-1 bg-[#07090E] border border-slate-800 rounded p-0.5">
          <button
            type="button"
            onClick={() => setMode('discrete')}
            className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              mode === 'discrete' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Поле F_97 (ECDLP)
          </button>
          <button
            type="button"
            onClick={() => setMode('real')}
            className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              mode === 'real' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Крива над ℝ
          </button>
        </div>
      </div>

      <div className="relative">
        <svg viewBox="0 0 520 270" className="w-full h-64 bg-[#07090E] border border-slate-800/80 rounded cursor-crosshair">
          {/* Grid lines */}
          {[0, 1, 2, 3, 4].map((g) => {
            const y = 26 + g * 54;
            return <line key={`hy-${g}`} x1="44" y1={y} x2="496" y2={y} stroke="#1E293B" strokeWidth="1" />;
          })}
          {[0, 1, 2, 3, 4, 5].map((g) => {
            const x = 44 + g * 90;
            return <line key={`vx-${g}`} x1={x} y1="20" x2={x} y2="246" stroke="#1E293B" strokeWidth="1" />;
          })}

          {mode === 'discrete' ? (
            <>
              {/* Symmetry line y = p/2 */}
              <line x1="44" y1="133" x2="496" y2="133" stroke="#334155" strokeDasharray="4 4" strokeWidth="1" />
              <text x="48" y="128" fill="#64748B" fontSize="9" fontFamily="JetBrains Mono">
                y = p/2 (вісь симетрії ±Q)
              </text>

              {/* All points in E(F_97) */}
              {discreteData.allPoints.map(([x, y], i) => {
                const cx = 44 + (x / 96) * 452;
                const cy = 242 - (y / 96) * 218;
                return <circle key={i} cx={cx} cy={cy} r="2" fill="#334155" />;
              })}

              {/* Trajectory lines 1G -> 2G -> ... */}
              {discreteData.trail.slice(0, highlightMultiple).map((item, idx, arr) => {
                if (idx === 0) return null;
                const prev = arr[idx - 1];
                const x1 = 44 + (prev.pt[0] / 96) * 452;
                const y1 = 242 - (prev.pt[1] / 96) * 218;
                const x2 = 44 + (item.pt[0] / 96) * 452;
                const y2 = 242 - (item.pt[1] / 96) * 218;
                return (
                  <line
                    key={`seg-${item.k}`}
                    x1={x1}
                    y1={y1}
                    x2={x2}
                    y2={y2}
                    stroke="#06B6D4"
                    strokeOpacity="0.45"
                    strokeWidth="1.2"
                  />
                );
              })}

              {/* Highlighted scalar multiples */}
              {discreteData.trail.slice(0, highlightMultiple).map((item, idx) => {
                const cx = 44 + (item.pt[0] / 96) * 452;
                const cy = 242 - (item.pt[1] / 96) * 218;
                const isLast = idx === highlightMultiple - 1;
                return (
                  <g
                    key={`pt-${item.k}`}
                    onMouseEnter={() => setHoveredIdx(idx)}
                    onMouseLeave={() => setHoveredIdx(null)}
                  >
                    <circle
                      cx={cx}
                      cy={cy}
                      r={isLast ? 5.5 : 4}
                      fill={isLast ? '#F59E0B' : '#06B6D4'}
                      stroke="#07090E"
                      strokeWidth="1.5"
                    />
                    <text x={cx + 7} y={cy - 5} fill="#CBD5E1" fontSize="9.5" fontFamily="JetBrains Mono">
                      {item.k}G
                    </text>
                  </g>
                );
              })}

              {/* Axes labels */}
              <text x="12" y="28" fill="#64748B" fontSize="9" fontFamily="JetBrains Mono">
                96
              </text>
              <text x="18" y="244" fill="#64748B" fontSize="9" fontFamily="JetBrains Mono">
                0
              </text>
              <text x="482" y="260" fill="#64748B" fontSize="9" fontFamily="JetBrains Mono">
                x=96
              </text>
            </>
          ) : (
            <>
              {/* Axes */}
              <line x1="44" y1="135" x2="496" y2="135" stroke="#475569" strokeWidth="1" />
              <line x1={realPaths.mapX(0)} y1="20" x2={realPaths.mapX(0)} y2="246" stroke="#475569" strokeWidth="1" />
              {/* Curve branches */}
              <path d={realPaths.upper} fill="none" stroke="#06B6D4" strokeWidth="2" />
              <path d={realPaths.lower} fill="none" stroke="#06B6D4" strokeWidth="2" />
              {/* Chord illustration P(-1.2, 2.296), Q(1.0, 2.828) -> -R */}
              {(() => {
                const px = realPaths.mapX(-1.2);
                const py = realPaths.mapY(Math.sqrt((-1.2) ** 3 + 7));
                const qx = realPaths.mapX(1.0);
                const qy = realPaths.mapY(Math.sqrt(8));
                return (
                  <g>
                    <line x1={px - 25} y1={py - 6} x2={qx + 40} y2={qy + 9} stroke="#F59E0B" strokeDasharray="4 3" strokeWidth="1.3" />
                    <circle cx={px} cy={py} r="4.5" fill="#F59E0B" />
                    <text x={px - 14} y={py - 9} fill="#FDE68A" fontSize="10" fontFamily="JetBrains Mono">P</text>
                    <circle cx={qx} cy={qy} r="4.5" fill="#10B981" />
                    <text x={qx + 7} y={qy - 7} fill="#A7F3D0" fontSize="10" fontFamily="JetBrains Mono">Q</text>
                  </g>
                );
              })()}
            </>
          )}
        </svg>

        {hovered && mode === 'discrete' && (
          <div className="mt-2 text-xs font-mono text-cyan-300 tabular-nums">
            Точка {hovered.k}·G = ({hovered.pt[0]}, {hovered.pt[1]}) mod 97 · Симетрична точка -{hovered.k}·G = ({hovered.pt[0]}, {97 - hovered.pt[1]})
          </div>
        )}
      </div>
    </div>
  );
};

export const ComplexityBenchmarkChart: React.FC<{ records: BenchmarkRecord[] }> = ({ records }) => {
  const [hovered, setHovered] = useState<BenchmarkRecord | null>(null);

  const grouped = useMemo(() => {
    const algos = ['bsgs', 'pollard_kangaroo', 'distinguished_points', 'bounded_search', 'parallel_search'];
    const colors: Record<string, string> = {
      bsgs: '#06B6D4',
      pollard_kangaroo: '#10B981',
      distinguished_points: '#3B82F6',
      bounded_search: '#F59E0B',
      parallel_search: '#A855F7',
    };
    const labels: Record<string, string> = {
      bsgs: 'BSGS',
      pollard_kangaroo: 'Kangaroo',
      distinguished_points: 'DP Kangaroo',
      bounded_search: 'Bounded',
      parallel_search: 'Parallel (4x)',
    };

    const bitsList = Array.from(new Set(records.map((r) => r.range_bits))).sort((a, b) => a - b);
    const maxOps = Math.max(10, ...records.map((r) => r.operations));
    return { algos, colors, labels, bitsList, maxOps };
  }, [records]);

  if (records.length === 0) {
    return (
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-6 text-center text-sm text-slate-400">
        Запустіть бенчмарк («RUN BENCHMARK»), щоб побудувати графік емпіричної складності операцій та часу виконання.
      </div>
    );
  }

  const minBits = Math.min(...grouped.bitsList);
  const maxBits = Math.max(minBits + 1, ...grouped.bitsList);
  const mapX = (bits: number) => 56 + ((bits - minBits) / (maxBits - minBits)) * 432;
  const maxLog = Math.log10(grouped.maxOps + 1);
  const mapY = (ops: number) => 228 - (Math.log10(ops + 1) / Math.max(1, maxLog)) * 195;

  return (
    <div className="bg-[#0E131D] border border-slate-800 rounded-md p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div>
          <h4 className="text-sm font-semibold text-slate-100">
            Емпіричне порівняння складності (логарифмічна шкала log₁₀ операцій)
          </h4>
          <p className="text-xs text-slate-400">
            O(√W) методи (BSGS, Kangaroo) проти лінійного перебору O(W) залежно від ширини інтервалу 2^b
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs">
          {grouped.algos.map((alg) => (
            <span key={alg} className="inline-flex items-center gap-1.5 text-slate-300 font-mono">
              <span className="w-2.5 h-0.5 inline-block" style={{ backgroundColor: grouped.colors[alg] }} />
              {grouped.labels[alg]}
            </span>
          ))}
        </div>
      </div>

      <svg viewBox="0 0 520 260" className="w-full h-64 bg-[#07090E] border border-slate-800/80 rounded">
        {[0, 1, 2, 3, 4].map((i) => {
          const y = 33 + i * 48.75;
          const val = Math.pow(10, maxLog * (1 - i / 4));
          return (
            <g key={i}>
              <line x1="56" y1={y} x2="488" y2={y} stroke="#1E293B" strokeWidth="1" />
              <text x="8" y={y + 3} fill="#64748B" fontSize="9" fontFamily="JetBrains Mono">
                {val >= 1000 ? `${(val / 1000).toFixed(0)}k` : val.toFixed(0)}
              </text>
            </g>
          );
        })}

        {grouped.bitsList.map((b) => {
          const x = mapX(b);
          return (
            <g key={b}>
              <line x1={x} y1="25" x2={x} y2="228" stroke="#1E293B" strokeWidth="1" />
              <text x={x - 10} y="246" fill="#94A3B8" fontSize="9.5" fontFamily="JetBrains Mono">
                2^{b}
              </text>
            </g>
          );
        })}

        {grouped.algos.map((alg) => {
          const pts = records
            .filter((r) => r.algorithm_id === alg)
            .sort((a, b) => a.range_bits - b.range_bits);
          if (pts.length === 0) return null;
          const path = pts
            .map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${mapX(p.range_bits).toFixed(1)} ${mapY(p.operations).toFixed(1)}`)
            .join(' ');
          return (
            <g key={alg}>
              <path d={path} fill="none" stroke={grouped.colors[alg]} strokeWidth="2" />
              {pts.map((p, idx) => (
                <circle
                  key={idx}
                  cx={mapX(p.range_bits)}
                  cy={mapY(p.operations)}
                  r="4"
                  fill={grouped.colors[alg]}
                  stroke="#07090E"
                  strokeWidth="1.5"
                  className="cursor-pointer"
                  onMouseEnter={() => setHovered(p)}
                  onMouseLeave={() => setHovered(null)}
                />
              ))}
            </g>
          );
        })}
      </svg>

      {hovered && (
        <div className="mt-2 text-xs font-mono text-slate-300 tabular-nums">
          {hovered.algorithm_id} · інтервал 2^{hovered.range_bits} · {hovered.operations.toLocaleString()} операцій ·{' '}
          {hovered.elapsed_ms.toFixed(2)} мс · {(hovered.memory_bytes / 1024).toFixed(1)} КБ
        </div>
      )}
    </div>
  );
};
