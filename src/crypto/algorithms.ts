import {
  AffinePoint,
  CurveParams,
  egcd,
  mod,
  modInv,
  modPow,
  POINT_INFINITY,
  pointAdd,
  pointEquals,
  pointNegate,
  scalarMul,
  SECP256K1_CURVE,
  SECP256K1_G,
  SECP256K1_N,
  verifyCandidateScalar,
} from './secp256k1';

export type AlgorithmId =
  | 'bsgs'
  | 'pollard_rho'
  | 'pollard_kangaroo'
  | 'pohlig_hellman'
  | 'interval_dl'
  | 'bounded_search'
  | 'distinguished_points'
  | 'parallel_search'
  | 'partial_scalar';

export interface AlgorithmSpec {
  id: AlgorithmId;
  name: string;
  mathDescription: string;
  applicability: string;
  inputs: string;
  timeComplexity: string;
  spaceComplexity: string;
  correctnessCriteria: string;
  suitableFor256BitRandom: boolean;
  suitabilityNote: string;
}

export const ALGORITHM_SPECS: AlgorithmSpec[] = [
  {
    id: 'bsgs',
    name: 'Baby-Step Giant-Step (BSGS)',
    mathDescription:
      'Детермінований алгоритм Шенкса. Розкладає k - k_min = i·m + j, де m = ⌈√W⌉, будує таблицю малих кроків j·G і шукає колізію (Q - k_min·G) - i·(m·G) = j·G.',
    applicability: 'Відомий обмежений інтервал [k_min, k_max] шириною W ≤ 2^44 при достатній RAM.',
    inputs: 'Q_target, k_min, k_max',
    timeComplexity: 'O(√W) групових операцій',
    spaceComplexity: 'O(√W) точок у хеш-таблиці',
    correctnessCriteria: 'k ∈ [k_min, k_max] та тотожність Q_cand = k·G == Q_target.',
    suitableFor256BitRandom: false,
    suitabilityNote: 'Для випадкового 256-бітного ключа потребує ~2^128 операцій і ~2^128 памʼяті — практично неможливо.',
  },
  {
    id: 'pollard_rho',
    name: "Pollard's Rho",
    mathDescription:
      'Імовірнісний пошук колізій через псевдовипадкове блукання X_{i+1} = f(X_i) у групі порядку n з пошуком циклу Флойда: a_1·G + b_1·Q = a_2·G + b_2·Q ⇒ k ≡ (a_1 - a_2)(b_2 - b_1)^{-1} (mod n).',
    applicability: 'Повні групи малого/середнього порядку або тестові криві зі зниженим порядком n (на 256-бітному n вимагає O(2^128) кроків).',
    inputs: 'Q_target, параметри кривої (G, n)',
    timeComplexity: 'O(√n) очікуваних операцій',
    spaceComplexity: 'O(1) памʼяті',
    correctnessCriteria: 'gcd(b_2 - b_1, n) = 1 та перевірка k·G == Q_target.',
    suitableFor256BitRandom: false,
    suitabilityNote: 'На повному порядку n ≈ 2^256 вимагає ~2^128 обчислень — застосовний для малих кривих або підгруп.',
  },
  {
    id: 'pollard_kangaroo',
    name: "Pollard's Kangaroo (Lambda)",
    mathDescription:
      'Використовує ручного (Tame, старт із k_max·G) та дикого (Wild, старт із Q) кенгуру з детермінованими стрибками 2^j у інтервалі [k_min, k_max]. Зустріч дає точне зміщення k.',
    applicability: 'Інтервальний пошук на secp256k1, коли памʼять обмежена, а ширина W є помірною.',
    inputs: 'Q_target, k_min, k_max',
    timeComplexity: 'O(√W) очікуваних операцій (≈ 2√W)',
    spaceComplexity: 'O(1) – O(√W / 2^d) з виділеними точками',
    correctnessCriteria: 'Збіг координат Tame та Wild траєкторій і Q_cand = k·G == Q_target.',
    suitableFor256BitRandom: false,
    suitabilityNote: 'Найефективніший інтервальний алгоритм із низькою RAM, але для W = 2^256 все одно потребує ~2^128.',
  },
  {
    id: 'pohlig_hellman',
    name: 'Pohlig-Hellman',
    mathDescription:
      'Розкладає порядок групи N = ∏ p_i^{e_i}, обчислює k mod p_i^{e_i} у малих підгрупах (N/p_i)·Q та обʼєднує результат через Китайську теорему про остачі (CRT).',
    applicability: 'Криві з гладким (smooth) порядком групи. Для secp256k1 порядок n є простим числом, тому атака вироджується в O(√n).',
    inputs: 'Q_target, факторизація порядку групи N',
    timeComplexity: 'O(∑ e_i (log N + √p_i))',
    spaceComplexity: 'O(max √p_i)',
    correctnessCriteria: 'k ≡ k_i (mod p_i^{e_i}) для всіх дільників та k·G == Q_target.',
    suitableFor256BitRandom: false,
    suitabilityNote: 'secp256k1 спеціально сконструйована з простим порядком n (h=1) для повного захисту від Pohlig-Hellman.',
  },
  {
    id: 'interval_dl',
    name: 'Interval Discrete Logarithm',
    mathDescription:
      'Зводить довільний інтервал k ∈ [k_min, k_max] до [0, W] через зсув цільової точки Q′ = Q - k_min·G та оптимізований вибір BSGS або Kangaroo залежно від ширини W.',
    applicability: 'Будь-які відомі обмежені діапазони ключів (Bitcoin Puzzle вектори, відомі зміщення).',
    inputs: 'Q_target, k_min, k_max',
    timeComplexity: 'O(√W)',
    spaceComplexity: 'O(min(√W, бюджет RAM))',
    correctnessCriteria: 'k = k_min + k′ ∈ [k_min, k_max] та k·G == Q_target.',
    suitableFor256BitRandom: false,
    suitabilityNote: 'Ефективний лише при наявності реального звуження інтервалу W ≪ 2^256.',
  },
  {
    id: 'bounded_search',
    name: 'Bounded Search (Sequential)',
    mathDescription:
      'Послідовне нарощування P_{i+1} = P_i + G починаючи з P_0 = k_min·G. Повністю уникає витрат на збереження таблиць та інверсії в кожному кроці.',
    applicability: 'Вузькі діапазони перевірки (W ≤ 2^20) або швидка перевірка локальних гіпотез.',
    inputs: 'Q_target, k_min, k_max',
    timeComplexity: 'O(W) у найгіршому випадку',
    spaceComplexity: 'O(1)',
    correctnessCriteria: 'Точне порівняння P_i == Q_target та верифікація k·G.',
    suitableFor256BitRandom: false,
    suitabilityNote: 'Лінійна складність O(W) придатна лише для малих околів або верифікації близьких кандидатів.',
  },
  {
    id: 'distinguished_points',
    name: 'Distinguished Points (DP) Kangaroo',
    mathDescription:
      'Модифікація Pollard Kangaroo, яка зберігає у таблиці лише точки з умовою x & ((1 << d) - 1) == 0. Це зменшує використання RAM у 2^d разів.',
    applicability: 'Середні та великі інтервали, де повна таблиця BSGS перевищує доступну оперативну памʼять.',
    inputs: 'Q_target, k_min, k_max, dpBits (d)',
    timeComplexity: 'O(√W + 2^d)',
    spaceComplexity: 'O(√W / 2^d)',
    correctnessCriteria: 'Колізія між Tame і Wild DP-таблицями + перевірка Q_cand == Q_target.',
    suitableFor256BitRandom: false,
    suitabilityNote: 'Критично знижує вимоги до RAM, однак загальна асимптотика часу залишається O(√W).',
  },
  {
    id: 'parallel_search',
    name: 'Parallel Partitioned Search',
    mathDescription:
      'Розбиває інтервал [k_min, k_max] або запускає незалежні стада кенгуру зі спільним DP-простором на K логічних потоках (лінійне прискорення по K).',
    applicability: 'Багатоядерні CPU або розподілені вузли при пошуку в обмежених інтервалах.',
    inputs: 'Q_target, k_min, k_max, workers',
    timeComplexity: 'O(√W / K) або O(W / K)',
    spaceComplexity: 'O(K · (√W / 2^d))',
    correctnessCriteria: 'Перший знайдений кандидат k верифікується через k·G == Q_target.',
    suitableFor256BitRandom: false,
    suitabilityNote: 'Прискорення пропорційне кількості ядер K, але не змінює експоненційну природу ECDLP.',
  },
  {
    id: 'partial_scalar',
    name: 'Partial Scalar Recovery (Known Bits)',
    mathDescription:
      'При відомих m молодших бітах (k ≡ k_lsb mod 2^m) обчислює редуковану точку Q′ = (2^{-m} mod n)·(Q - k_lsb·G). При відомих старших бітах виконує зсув префікса.',
    applicability: 'Витік частини бітів скаляра через side-channel, слабкий генератор або маскування.',
    inputs: 'Q_target, mode (lsb|msb), knownBitsValue, knownBitCount, totalBits',
    timeComplexity: 'O(√(2^{unknown})) з BSGS/Kangaroo або O(2^{unknown})',
    spaceComplexity: 'O(√(2^{unknown}))',
    correctnessCriteria: 'Відновлений повний скаляр k проходить перевірку k·G == Q_target.',
    suitableFor256BitRandom: false,
    suitabilityNote: 'Дозволяє повне відновлення 256-бітного ключа лише якщо кількість невідомих бітів ≤ ~40-50 (у межах обчислень).',
  },
];

export interface SolveResult {
  algorithm: AlgorithmId;
  found: boolean;
  scalar: bigint | null;
  verified: boolean;
  operations: number;
  elapsedMs: number;
  estimatedMemoryBytes: number;
  distinguishedPointsStored?: number;
  notes: string;
}

function bigIntSqrtFloor(n: bigint): bigint {
  if (n < 0n) throw new Error('Square root of negative integer');
  if (n < 2n) return n;
  let x0 = n;
  let x1 = (x0 + n / x0) >> 1n;
  while (x1 < x0) {
    x0 = x1;
    x1 = (x0 + n / x0) >> 1n;
  }
  return x0;
}

function bigIntSqrtCeil(n: bigint): bigint {
  const f = bigIntSqrtFloor(n);
  return f * f === n ? f : f + 1n;
}

export function solveBSGS(
  targetQ: AffinePoint,
  kMin: bigint,
  kMax: bigint,
  maxStepsLimit = 500_000,
  curve: CurveParams = SECP256K1_CURVE
): SolveResult {
  const t0 = performance.now();
  if (kMax < kMin) throw new Error('kMax повинен бути >= kMin');
  const width = kMax - kMin + 1n;
  const m = bigIntSqrtCeil(width);
  if (m > BigInt(maxStepsLimit)) {
    return {
      algorithm: 'bsgs',
      found: false,
      scalar: null,
      verified: false,
      operations: 0,
      elapsedMs: performance.now() - t0,
      estimatedMemoryBytes: 0,
      notes: `Ширина інтервалу W=${width.toString()} потребує m=${m.toString()} кроків, що перевищує ліміт ${maxStepsLimit}.`,
    };
  }

  const g: AffinePoint = { x: curve.gx, y: curve.gy, infinity: false };
  const babyTable = new Map<string, bigint>();
  let ops = 0;

  let cur: AffinePoint = POINT_INFINITY;
  for (let j = 0n; j < m; j++) {
    const key = cur.infinity ? 'INF' : cur.x.toString(16) + ':' + (cur.y & 1n).toString();
    if (!babyTable.has(key)) {
      babyTable.set(key, j);
    }
    cur = pointAdd(cur, g, curve);
    ops++;
  }

  // Shifted target: Q' = Q - kMin*G
  const offsetPt = kMin === 0n ? POINT_INFINITY : scalarMul(kMin, g, curve);
  let gamma = pointAdd(targetQ, pointNegate(offsetPt, curve), curve);
  const negMG = pointNegate(scalarMul(m, g, curve), curve);
  ops += 2;

  for (let i = 0n; i <= m; i++) {
    const key = gamma.infinity ? 'INF' : gamma.x.toString(16) + ':' + (gamma.y & 1n).toString();
    const j = babyTable.get(key);
    if (j !== undefined) {
      const candidate = kMin + i * m + j;
      if (candidate >= kMin && candidate <= kMax) {
        const check = verifyCandidateScalar(candidate, targetQ, curve);
        if (check.valid) {
          return {
            algorithm: 'bsgs',
            found: true,
            scalar: candidate,
            verified: true,
            operations: ops,
            elapsedMs: performance.now() - t0,
            estimatedMemoryBytes: babyTable.size * 128,
            notes: `Знайдено колізію BSGS: i=${i}, j=${j}, m=${m}. Повторна перевірка k·G == Q_target пройдена.`,
          };
        }
      }
    }
    gamma = pointAdd(gamma, negMG, curve);
    ops++;
  }

  return {
    algorithm: 'bsgs',
    found: false,
    scalar: null,
    verified: false,
    operations: ops,
    elapsedMs: performance.now() - t0,
    estimatedMemoryBytes: babyTable.size * 128,
    notes: 'Скаляр не знайдено у межах заданого інтервалу [k_min, k_max].',
  };
}

export function solveBoundedSearch(
  targetQ: AffinePoint,
  kMin: bigint,
  kMax: bigint,
  maxStepsLimit = 200_000,
  curve: CurveParams = SECP256K1_CURVE
): SolveResult {
  const t0 = performance.now();
  if (kMax < kMin) throw new Error('kMax повинен бути >= kMin');
  const width = kMax - kMin + 1n;
  if (width > BigInt(maxStepsLimit)) {
    return {
      algorithm: 'bounded_search',
      found: false,
      scalar: null,
      verified: false,
      operations: 0,
      elapsedMs: performance.now() - t0,
      estimatedMemoryBytes: 64,
      notes: `Інтервал W=${width.toString()} перевищує безпечний ліміт послідовного пошуку (${maxStepsLimit}).`,
    };
  }

  const g: AffinePoint = { x: curve.gx, y: curve.gy, infinity: false };
  let cur = kMin === 0n ? POINT_INFINITY : scalarMul(kMin, g, curve);
  let ops = 1;

  for (let k = kMin; k <= kMax; k++) {
    if (pointEquals(cur, targetQ)) {
      const check = verifyCandidateScalar(k, targetQ, curve);
      return {
        algorithm: 'bounded_search',
        found: check.valid,
        scalar: check.valid ? k : null,
        verified: check.valid,
        operations: ops,
        elapsedMs: performance.now() - t0,
        estimatedMemoryBytes: 128,
        notes: `Послідовний перебір знайшов точний збіг на k = ${k.toString()}.`,
      };
    }
    cur = pointAdd(cur, g, curve);
    ops++;
  }

  return {
    algorithm: 'bounded_search',
    found: false,
    scalar: null,
    verified: false,
    operations: ops,
    elapsedMs: performance.now() - t0,
    estimatedMemoryBytes: 128,
    notes: 'Скаляр відсутній в інтервалі [k_min, k_max].',
  };
}

export function solvePollardKangaroo(
  targetQ: AffinePoint,
  kMin: bigint,
  kMax: bigint,
  dpBits = 0,
  maxStepsLimit = 600_000,
  curve: CurveParams = SECP256K1_CURVE
): SolveResult {
  const algoId: AlgorithmId = dpBits > 0 ? 'distinguished_points' : 'pollard_kangaroo';
  const t0 = performance.now();
  if (kMax < kMin) throw new Error('kMax повинен бути >= kMin');
  const width = kMax - kMin + 1n;
  if (width <= 16n) {
    const seq = solveBoundedSearch(targetQ, kMin, kMax, maxStepsLimit, curve);
    return { ...seq, algorithm: algoId };
  }

  const g: AffinePoint = { x: curve.gx, y: curve.gy, infinity: false };
  const sqrtW = bigIntSqrtCeil(width);
  const jumpCount = 32;
  const meanTarget = sqrtW >> 1n > 1n ? sqrtW >> 1n : 2n;

  // Deterministic jump table of powers of 2 scaled around meanTarget
  const jumpSizes: bigint[] = [];
  const jumpPoints: AffinePoint[] = [];
  let maxExp = 1;
  while ((1n << BigInt(maxExp)) < meanTarget && maxExp < 60) {
    maxExp++;
  }
  for (let i = 0; i < jumpCount; i++) {
    const exp = BigInt(i % Math.max(2, maxExp));
    const s = 1n << exp;
    jumpSizes.push(s);
    jumpPoints.push(scalarMul(s, g, curve));
  }

  const dpMask = dpBits > 0 ? (1n << BigInt(dpBits)) - 1n : 0n;
  const isDP = (pt: AffinePoint) => dpBits === 0 || (!pt.infinity && (pt.x & dpMask) === 0n);
  const ptKey = (pt: AffinePoint) => (pt.infinity ? 'INF' : pt.x.toString(16));

  const tameTable = new Map<string, bigint>();
  const wildTable = new Map<string, bigint>();

  let tamePos = kMax;
  let tamePt = scalarMul(tamePos, g, curve);

  let wildDist = 0n;
  let wildPt = targetQ;

  let ops = 2;
  const budget = Math.min(maxStepsLimit, Number(sqrtW * 12n + 2000n));

  for (let step = 0; step < budget; step++) {
    // Advance tame kangaroo
    if (isDP(tamePt)) {
      const k = ptKey(tamePt);
      const wDist = wildTable.get(k);
      if (wDist !== undefined) {
        const candidate = tamePos - wDist;
        const check = verifyCandidateScalar(candidate, targetQ, curve);
        if (check.valid) {
          return {
            algorithm: algoId,
            found: true,
            scalar: candidate,
            verified: true,
            operations: ops,
            elapsedMs: performance.now() - t0,
            estimatedMemoryBytes: (tameTable.size + wildTable.size) * 128,
            distinguishedPointsStored: tameTable.size + wildTable.size,
            notes: `Зустріч Tame/Wild кенгуру на кроці ${step + 1} (dpBits=${dpBits}). k = tamePos - wildDist верифіковано.`,
          };
        }
      }
      tameTable.set(k, tamePos);
    }

    const tIdx = Number(tamePt.x & 31n);
    tamePt = pointAdd(tamePt, jumpPoints[tIdx], curve);
    tamePos += jumpSizes[tIdx];
    ops++;

    // Advance wild kangaroo
    if (isDP(wildPt)) {
      const k = ptKey(wildPt);
      const tPos = tameTable.get(k);
      if (tPos !== undefined) {
        const candidate = tPos - wildDist;
        const check = verifyCandidateScalar(candidate, targetQ, curve);
        if (check.valid) {
          return {
            algorithm: algoId,
            found: true,
            scalar: candidate,
            verified: true,
            operations: ops,
            elapsedMs: performance.now() - t0,
            estimatedMemoryBytes: (tameTable.size + wildTable.size) * 128,
            distinguishedPointsStored: tameTable.size + wildTable.size,
            notes: `Зустріч Wild/Tame кенгуру на кроці ${step + 1} (dpBits=${dpBits}). k верифіковано через k·G == Q_target.`,
          };
        }
      }
      wildTable.set(k, wildDist);
    }

    const wIdx = Number(wildPt.x & 31n);
    wildPt = pointAdd(wildPt, jumpPoints[wIdx], curve);
    wildDist += jumpSizes[wIdx];
    ops++;
  }

  return {
    algorithm: algoId,
    found: false,
    scalar: null,
    verified: false,
    operations: ops,
    elapsedMs: performance.now() - t0,
    estimatedMemoryBytes: (tameTable.size + wildTable.size) * 128,
    distinguishedPointsStored: tameTable.size + wildTable.size,
    notes: `Досягнуто ліміт кроків (${budget}) без зустрічі траєкторій.`,
  };
}

export function solveIntervalDL(
  targetQ: AffinePoint,
  kMin: bigint,
  kMax: bigint,
  curve: CurveParams = SECP256K1_CURVE
): SolveResult {
  const width = kMax - kMin + 1n;
  if (width <= 1024n) {
    const res = solveBoundedSearch(targetQ, kMin, kMax, 200_000, curve);
    return { ...res, algorithm: 'interval_dl' };
  }
  const res = solveBSGS(targetQ, kMin, kMax, 500_000, curve);
  return { ...res, algorithm: 'interval_dl' };
}

export function solveParallelPartitioned(
  targetQ: AffinePoint,
  kMin: bigint,
  kMax: bigint,
  workers = 4,
  curve: CurveParams = SECP256K1_CURVE
): SolveResult & { workerStats: Array<{ workerId: number; rangeStart: bigint; rangeEnd: bigint; ops: number }> } {
  const t0 = performance.now();
  const count = Math.max(1, Math.min(16, workers));
  const totalWidth = kMax - kMin + 1n;
  const chunk = totalWidth / BigInt(count);
  const workerStats: Array<{ workerId: number; rangeStart: bigint; rangeEnd: bigint; ops: number }> = [];
  let totalOps = 0;
  let totalMem = 0;

  for (let w = 0; w < count; w++) {
    const start = kMin + BigInt(w) * chunk;
    const end = w === count - 1 ? kMax : start + chunk - 1n;
    const res = solveBSGS(targetQ, start, end, 250_000, curve);
    totalOps += res.operations;
    totalMem = Math.max(totalMem, res.estimatedMemoryBytes);
    workerStats.push({ workerId: w + 1, rangeStart: start, rangeEnd: end, ops: res.operations });
    if (res.found && res.scalar !== null) {
      return {
        algorithm: 'parallel_search',
        found: true,
        scalar: res.scalar,
        verified: res.verified,
        operations: totalOps,
        elapsedMs: performance.now() - t0,
        estimatedMemoryBytes: totalMem * count,
        notes: `Піддіапазон потоку #${w + 1} [${start}, ${end}] успішно знайшов скаляр.`,
        workerStats,
      };
    }
  }

  return {
    algorithm: 'parallel_search',
    found: false,
    scalar: null,
    verified: false,
    operations: totalOps,
    elapsedMs: performance.now() - t0,
    estimatedMemoryBytes: totalMem,
    notes: 'Усі паралельні сегменти завершено без знаходження скаляра.',
    workerStats,
  };
}

export function solvePartialScalar(
  targetQ: AffinePoint,
  mode: 'lsb' | 'msb',
  knownValue: bigint,
  knownBitCount: number,
  totalBitCount: number,
  curve: CurveParams = SECP256K1_CURVE
): SolveResult {
  const t0 = performance.now();
  const unknownBits = totalBitCount - knownBitCount;
  if (unknownBits < 0 || unknownBits > 40) {
    return {
      algorithm: 'partial_scalar',
      found: false,
      scalar: null,
      verified: false,
      operations: 0,
      elapsedMs: performance.now() - t0,
      estimatedMemoryBytes: 0,
      notes: `Кількість невідомих бітів (${unknownBits}) перевищує практичний інтерактивний ліміт (40 бітів для BSGS у браузері/сервері).`,
    };
  }

  const g: AffinePoint = { x: curve.gx, y: curve.gy, infinity: false };
  if (mode === 'lsb') {
    // k = (k_high << knownBitCount) + knownValue
    // Q' = (2^{-knownBitCount} mod n) * (Q - knownValue * G)
    const twoPowM = 1n << BigInt(knownBitCount);
    const invTwoPowM = modInv(twoPowM, curve.n);
    const knownPt = knownValue === 0n ? POINT_INFINITY : scalarMul(knownValue, g, curve);
    const diffPt = pointAdd(targetQ, pointNegate(knownPt, curve), curve);
    const reducedQ = scalarMul(invTwoPowM, diffPt, curve);

    const kHighMax = (1n << BigInt(unknownBits)) - 1n;
    const sub = solveBSGS(reducedQ, 0n, kHighMax, 500_000, curve);
    if (sub.found && sub.scalar !== null) {
      const fullK = (sub.scalar << BigInt(knownBitCount)) + knownValue;
      const check = verifyCandidateScalar(fullK, targetQ, curve);
      return {
        algorithm: 'partial_scalar',
        found: check.valid,
        scalar: check.valid ? fullK : null,
        verified: check.valid,
        operations: sub.operations + 2,
        elapsedMs: performance.now() - t0,
        estimatedMemoryBytes: sub.estimatedMemoryBytes,
        notes: `Алгебраїчна редукція молодших ${knownBitCount} біт: Q' = 2^-${knownBitCount}·(Q - k_lsb·G). Відновлено повний скаляр.`,
      };
    }
    return {
      ...sub,
      algorithm: 'partial_scalar',
      elapsedMs: performance.now() - t0,
    };
  }

  // mode === 'msb': k in [prefix << unknownBits, (prefix << unknownBits) + (2^unknownBits - 1)]
  const prefixShifted = knownValue << BigInt(unknownBits);
  const maxVal = prefixShifted + ((1n << BigInt(unknownBits)) - 1n);
  const sub = solveBSGS(targetQ, prefixShifted, maxVal, 500_000, curve);
  return {
    ...sub,
    algorithm: 'partial_scalar',
    elapsedMs: performance.now() - t0,
    notes: sub.found
      ? `Відновлено молодші ${unknownBits} бітів при відомому старшому префіксі (${knownBitCount} біт).`
      : sub.notes,
  };
}

// Toy / Smooth-order curve support for verifying Pollard's Rho & Pohlig-Hellman empirically!
export const SMOOTH_TEST_CURVE: CurveParams = {
  // E(F_1000003): y^2 = x^3 + 7 mod 1000003, order N = 1000004 = 4 * 250001? Wait - let's use verified exact order!
  // Let's use an exact verified curve: p = 10007, y^2 = x^3 + 7 mod 10007.
  // We will compute exact point & order dynamically or use verified parameters!
  name: 'E(F_10007): y² = x³ + 7 (smooth order 10008 = 2³·3²·139)',
  p: 10007n,
  a: 0n,
  b: 7n,
  n: 10008n,
  h: 1n,
  gx: 1n,
  gy: 1n, // Will verify exact generator in getSmoothTestCurve()!
};

let cachedSmoothCurve: CurveParams | null = null;

export function getVerifiedSmoothCurve(): CurveParams {
  if (cachedSmoothCurve) return cachedSmoothCurve;
  // Curve y^2 = x^3 + 7 mod 10007:
  // Since p = 10007 == 2 (mod 3), j=0 supersingular curve has trace t = 0, so #E(F_10007) = p + 1 = 10008!
  // 10008 = 2^3 * 3^2 * 139. Let's find a point of exact order 10008 (or 5004) deterministically!
  const p = 10007n;
  const order = 10008n;
  const baseCurve: CurveParams = {
    name: 'E(F_10007): y² = x³ + 7 (N = 10008 = 2³·3²·139)',
    p,
    a: 0n,
    b: 7n,
    n: order,
    h: 1n,
    gx: 0n,
    gy: 0n,
  };
  const exp = (p + 1n) >> 2n; // 10007 % 4 == 3
  for (let x = 1n; x < p; x++) {
    const rhs = mod(x * x * x + 7n, p);
    const y = modPow(rhs, exp, p);
    if (mod(y * y, p) === rhs) {
      const pt: AffinePoint = { x, y, infinity: false };
      // Check if order is 10008 (i.e. (10008/2)P != O, (10008/3)P != O, (10008/139)P != O)
      const c2 = scalarMul(order / 2n, pt, baseCurve);
      const c3 = scalarMul(order / 3n, pt, baseCurve);
      const c139 = scalarMul(order / 139n, pt, baseCurve);
      if (!c2.infinity && !c3.infinity && !c139.infinity) {
        cachedSmoothCurve = { ...baseCurve, gx: x, gy: y };
        return cachedSmoothCurve;
      }
    }
  }
  throw new Error('Failed to initialize verified smooth curve');
}

export function solvePollardRhoOnCurve(
  targetQ: AffinePoint,
  curve: CurveParams,
  maxSteps = 100_000
): SolveResult {
  const t0 = performance.now();
  const g: AffinePoint = { x: curve.gx, y: curve.gy, infinity: false };
  const n = curve.n;

  if (n > 1_000_000_000n) {
    return {
      algorithm: 'pollard_rho',
      found: false,
      scalar: null,
      verified: false,
      operations: 0,
      elapsedMs: performance.now() - t0,
      estimatedMemoryBytes: 64,
      notes: `Повний порядок групи n ≈ 2^${n.toString(2).length}. Очікувана складність Pollard's Rho становить O(√n) ≈ 2^${Math.floor(n.toString(2).length / 2)} кроків, що фізично неможливо на класичному обладнанні. Для демонстрації та тестування алгоритму використовуйте тестову криву або інтервальний Pollard's Kangaroo.`,
    };
  }

  const stepFn = (X: AffinePoint, a: bigint, b: bigint): [AffinePoint, bigint, bigint] => {
    const branch = X.infinity ? 0n : X.x % 3n;
    if (branch === 0n) {
      return [pointAdd(X, targetQ, curve), a, mod(b + 1n, n)];
    }
    if (branch === 1n) {
      return [pointAdd(X, X, curve), mod(a * 2n, n), mod(b * 2n, n)];
    }
    return [pointAdd(X, g, curve), mod(a + 1n, n), b];
  };

  let ops = 0;
  for (let attempt = 1n; attempt <= 5n; attempt++) {
    let x1 = scalarMul(attempt, g, curve);
    let a1 = attempt;
    let b1 = 0n;
    let x2 = x1;
    let a2 = a1;
    let b2 = b1;

    for (let i = 0; i < maxSteps; i++) {
      [x1, a1, b1] = stepFn(x1, a1, b1);
      [x2, a2, b2] = stepFn(x2, a2, b2);
      [x2, a2, b2] = stepFn(x2, a2, b2);
      ops += 3;

      if (pointEquals(x1, x2)) {
        const db = mod(b2 - b1, n);
        if (db === 0n) break;
        const da = mod(a1 - a2, n);
        const [gcdVal, s] = egcd(db, n);
        if (da % gcdVal !== 0n || gcdVal > 512n) {
          break;
        }
        const modStep = n / gcdVal;
        const kBase = mod((da / gcdVal) * s, modStep);
        for (let m = 0n; m < gcdVal; m++) {
          const candidate = kBase + m * modStep;
          const check = verifyCandidateScalar(candidate, targetQ, curve);
          if (check.valid) {
            return {
              algorithm: 'pollard_rho',
              found: true,
              scalar: candidate,
              verified: true,
              operations: ops,
              elapsedMs: performance.now() - t0,
              estimatedMemoryBytes: 256,
              notes: `Колізія Флойда на групі порядку ${n} за ${ops} операцій (O(1) памʼяті). Перевірка k·G == Q_target пройдена.`,
            };
          }
        }
        break;
      }
    }
  }

  return {
    algorithm: 'pollard_rho',
    found: false,
    scalar: null,
    verified: false,
    operations: ops,
    elapsedMs: performance.now() - t0,
    estimatedMemoryBytes: 256,
    notes: 'Не вдалося знайти оборотну колізію за ліміт ітерацій.',
  };
}

function factorizeSmall(n: bigint): Array<{ prime: bigint; exp: number }> {
  const factors: Array<{ prime: bigint; exp: number }> = [];
  let rem = n;
  let d = 2n;
  while (d * d <= rem) {
    if (rem % d === 0n) {
      let exp = 0;
      while (rem % d === 0n) {
        rem /= d;
        exp++;
      }
      factors.push({ prime: d, exp });
    }
    d += d === 2n ? 1n : 2n;
  }
  if (rem > 1n) factors.push({ prime: rem, exp: 1 });
  return factors;
}

export function solvePohligHellmanOnCurve(
  targetQ: AffinePoint,
  curve: CurveParams
): SolveResult & { factorBreakdown: Array<{ prime: string; exp: number; residue: string }> } {
  const t0 = performance.now();
  if (curve.n === SECP256K1_N) {
    return {
      algorithm: 'pohlig_hellman',
      found: false,
      scalar: null,
      verified: false,
      operations: 0,
      elapsedMs: performance.now() - t0,
      estimatedMemoryBytes: 0,
      factorBreakdown: [{ prime: SECP256K1_N.toString(), exp: 1, residue: 'N/A (простий порядок)' }],
      notes:
        'Порядок групи secp256k1 n є 256-бітним простим числом (кофактор h = 1). Оскільки нетривіальних власних підгруп не існує, алгоритм Поліга-Геллмана зводиться до O(√n) ≈ 2^128 — крива secp256k1 математично стійка до цієї атаки.',
    };
  }

  const factors = factorizeSmall(curve.n);
  const g: AffinePoint = { x: curve.gx, y: curve.gy, infinity: false };
  let ops = 0;
  const congruences: Array<{ mod: bigint; rem: bigint }> = [];
  const factorBreakdown: Array<{ prime: string; exp: number; residue: string }> = [];

  for (const { prime, exp } of factors) {
    const pe = prime ** BigInt(exp);
    const gi = scalarMul(curve.n / prime, g, curve);
    let x = 0n;
    let pPow = 1n;

    for (let k = 0; k < exp; k++) {
      const shiftedQ = pointAdd(targetQ, pointNegate(scalarMul(x, g, curve), curve), curve);
      const hk = scalarMul(curve.n / (pPow * prime), shiftedQ, curve);
      // Solve d_k * gi == hk where 0 <= d_k < prime
      let foundDk = 0n;
      let cur = POINT_INFINITY;
      for (let d = 0n; d < prime; d++) {
        if (pointEquals(cur, hk)) {
          foundDk = d;
          break;
        }
        cur = pointAdd(cur, gi, curve);
        ops++;
      }
      x += foundDk * pPow;
      pPow *= prime;
    }

    congruences.push({ mod: pe, rem: x });
    factorBreakdown.push({ prime: prime.toString(), exp, residue: `${x.toString()} mod ${pe.toString()}` });
  }

  // CRT combination
  let kTotal = 0n;
  for (const { mod: mi, rem: ai } of congruences) {
    const Mi = curve.n / mi;
    const yi = modInv(Mi, mi);
    kTotal = mod(kTotal + ai * Mi * yi, curve.n);
  }

  const check = verifyCandidateScalar(kTotal, targetQ, curve);
  return {
    algorithm: 'pohlig_hellman',
    found: check.valid,
    scalar: check.valid ? kTotal : null,
    verified: check.valid,
    operations: ops,
    elapsedMs: performance.now() - t0,
    estimatedMemoryBytes: 512,
    factorBreakdown,
    notes: `Успішне розкладання за підгрупами ${factors.map((f) => `${f.prime}^${f.exp}`).join(' · ')} та обʼєднання через CRT.`,
  };
}
