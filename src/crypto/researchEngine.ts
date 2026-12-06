import {
  AffinePoint,
  analyzePointAlgebra,
  mod,
  modInv,
  POINT_INFINITY,
  pointAdd,
  pointEquals,
  pointNegate,
  scalarMul,
  SECP256K1_G,
  SECP256K1_LAMBDA,
  SECP256K1_N,
  SECP256K1_P,
  toHex256,
  verifyCandidateScalar,
  verifyECDSA,
} from './secp256k1';
import { solveBSGS, solvePollardKangaroo } from './algorithms';

export interface ECDSASignatureVector {
  label?: string;
  r: bigint;
  s: bigint;
  z: bigint;
}

export interface NonceReuseRecoveryResult {
  recovered: boolean;
  privateKey: bigint | null;
  nonceK: bigint | null;
  verifiedAgainstQ: boolean;
  signaturesValid: boolean;
  steps: string[];
  error?: string;
}

export function recoverECDSANonceReuse(
  pubKey: AffinePoint,
  sig1: ECDSASignatureVector,
  sig2: ECDSASignatureVector
): NonceReuseRecoveryResult {
  const steps: string[] = [];
  if (sig1.r !== sig2.r) {
    return {
      recovered: false,
      privateKey: null,
      nonceK: null,
      verifiedAgainstQ: false,
      signaturesValid: false,
      steps: ['Перевірка r1 == r2: значення r не збігаються. Повторне використання nonce не виявлено.'],
      error: 'r1 !== r2',
    };
  }

  const v1 = verifyECDSA(pubKey, sig1.z, sig1.r, sig1.s);
  const v2 = verifyECDSA(pubKey, sig2.z, sig2.r, sig2.s);
  steps.push(`Верифікація підписів ECDSA: sig1=${v1 ? 'VALID' : 'INVALID'}, sig2=${v2 ? 'VALID' : 'INVALID'}.`);

  const sDiff = mod(sig1.s - sig2.s, SECP256K1_N);
  const zDiff = mod(sig1.z - sig2.z, SECP256K1_N);

  if (sDiff === 0n) {
    return {
      recovered: false,
      privateKey: null,
      nonceK: null,
      verifiedAgainstQ: false,
      signaturesValid: v1 && v2,
      steps: [...steps, 's1 ≡ s2 (mod n) — повідомлення ідентичні або сигнатури тривіально однакові.'],
      error: 's1 - s2 == 0 mod n',
    };
  }

  const k = mod(zDiff * modInv(sDiff, SECP256K1_N), SECP256K1_N);
  steps.push(`Обчислено nonce: k = (z1 - z2) · (s1 - s2)^{-1} mod n.`);

  const rInv = modInv(sig1.r, SECP256K1_N);
  const candidates = [k, mod(SECP256K1_N - k, SECP256K1_N)];
  for (const kCand of candidates) {
    const dCand = mod((sig1.s * kCand - sig1.z) * rInv, SECP256K1_N);
    const check = verifyCandidateScalar(dCand, pubKey);
    if (check.valid) {
      steps.push('Обчислено d = (s1·k - z1)·r^{-1} mod n.');
      steps.push('Формальна перевірка Q_cand = d·G == Q_target: ПІДТВЕРДЖЕНО.');
      return {
        recovered: true,
        privateKey: dCand,
        nonceK: kCand,
        verifiedAgainstQ: true,
        signaturesValid: v1 && v2,
        steps,
      };
    }
  }

  return {
    recovered: false,
    privateKey: null,
    nonceK: null,
    verifiedAgainstQ: false,
    signaturesValid: v1 && v2,
    steps: [...steps, 'Перевірка d·G == Q_target не пройшла.'],
    error: 'Recovered scalar does not match target public key Q',
  };
}

export interface LinearNonceRecoveryResult {
  recovered: boolean;
  privateKey: bigint | null;
  k1: bigint | null;
  k2: bigint | null;
  verifiedAgainstQ: boolean;
  steps: string[];
  error?: string;
}

/**
 * Algebraic recovery when k2 = (A * k1 + B) mod n (e.g. LCG weak PRNG: k_{i+1} = A*k_i + B mod n)
 */
export function recoverECDSALinearRelatedNonce(
  pubKey: AffinePoint,
  sig1: ECDSASignatureVector,
  sig2: ECDSASignatureVector,
  A: bigint,
  B: bigint
): LinearNonceRecoveryResult {
  const steps: string[] = [];
  // Equations mod n:
  // s1 * k1 - r1 * d = z1
  // s2 * A * k1 - r2 * d = z2 - s2 * B
  // Determinant: det = s1 * (-r2) - (-r1) * (s2 * A) = r1 * s2 * A - r2 * s1 (mod n)
  const n = SECP256K1_N;
  const det = mod(sig1.r * sig2.s * A - sig2.r * sig1.s, n);
  if (det === 0n) {
    return {
      recovered: false,
      privateKey: null,
      k1: null,
      k2: null,
      verifiedAgainstQ: false,
      steps: ['Визначник системи Δ ≡ 0 (mod n) — рівняння лінійно залежні.'],
      error: 'Determinant is 0 mod n',
    };
  }

  const rhs1 = mod(sig1.z, n);
  const rhs2 = mod(sig2.z - sig2.s * B, n);
  const detInv = modInv(det, n);

  // Cramer's rule for d:
  // [ s1     rhs1 ]
  // [ s2*A   rhs2 ]  => d = (s1*rhs2 - s2*A*rhs1) / det
  const dCand = mod((sig1.s * rhs2 - sig2.s * A * rhs1) * detInv, n);
  const k1Cand = mod((-sig2.r * rhs1 + sig1.r * rhs2) * detInv, n);
  const k2Cand = mod(A * k1Cand + B, n);

  const check = verifyCandidateScalar(dCand, pubKey);
  steps.push('Складено систему з двох рівнянь ECDSA для LCG-звʼязку k2 ≡ A·k1 + B (mod n).');
  steps.push(
    check.valid
      ? 'Розвʼязано систему за методом Крамера mod n та підтверджено d·G == Q_target.'
      : 'Перевірка d·G == Q_target не підтвердила гіпотезу (A, B).'
  );

  return {
    recovered: check.valid,
    privateKey: check.valid ? dCand : null,
    k1: check.valid ? k1Cand : null,
    k2: check.valid ? k2Cand : null,
    verifiedAgainstQ: check.valid,
    steps,
  };
}

export interface BatchPointEntry {
  id: string;
  label: string;
  point: AffinePoint;
}

export interface BatchRelationFinding {
  type: 'NEGATED_PAIR' | 'GLV_EQUIVALENCE' | 'SEQUENTIAL_OFFSET' | 'DUPLICATE_POINT';
  pointA: string;
  pointB: string;
  detail: string;
  deltaScalar?: string;
}

export interface BatchAnalysisReport {
  totalPoints: number;
  validPoints: number;
  invalidPoints: Array<{ label: string; reason: string }>;
  findings: BatchRelationFinding[];
  elapsedMs: number;
}

export function analyzeBatchCoordinates(
  entries: BatchPointEntry[],
  maxSequentialDelta = 5000
): BatchAnalysisReport {
  const t0 = performance.now();
  const validEntries: BatchPointEntry[] = [];
  const invalidPoints: Array<{ label: string; reason: string }> = [];
  const findings: BatchRelationFinding[] = [];

  for (const item of entries) {
    const alg = analyzePointAlgebra(item.point);
    if (!alg.groupOrderValid) {
      invalidPoints.push({
        label: item.label,
        reason: alg.onCurve ? 'Точка не пройшла перевірку порядку групи' : 'Точка поза кривою y² = x³ + 7 mod p',
      });
    } else {
      validEntries.push(item);
    }
  }

  // Build baby-step map for small sequential differences Q_j - Q_i = delta * G
  const deltaMap = new Map<string, number>();
  let cur = SECP256K1_G;
  for (let d = 1; d <= maxSequentialDelta; d++) {
    deltaMap.set(cur.x.toString(16), d);
    cur = pointAdd(cur, SECP256K1_G);
  }

  const seenX = new Map<string, BatchPointEntry>();
  for (const item of validEntries) {
    const xHex = item.point.x.toString(16);
    const prev = seenX.get(xHex);
    if (prev) {
      if (prev.point.y === item.point.y) {
        findings.push({
          type: 'DUPLICATE_POINT',
          pointA: prev.label,
          pointB: item.label,
          detail: 'Ідентичні координати (X, Y) — однаковий приватний скаляр.',
        });
      } else if (mod(prev.point.y + item.point.y, SECP256K1_P) === 0n) {
        findings.push({
          type: 'NEGATED_PAIR',
          pointA: prev.label,
          pointB: item.label,
          detail: 'Протилежні точки Q_B = -Q_A (k_B ≡ n - k_A mod n).',
        });
      }
    } else {
      seenX.set(xHex, item);
    }

    // Check GLV companions (both β·x and β²·x for symmetric detection)
    const alg = analyzePointAlgebra(item.point);
    const glvHit =
      seenX.get(alg.glvLambda1Point.x.toString(16)) ??
      seenX.get(alg.glvLambda2Point.x.toString(16));
    if (glvHit && glvHit.id !== item.id) {
      findings.push({
        type: 'GLV_EQUIVALENCE',
        pointA: glvHit.label,
        pointB: item.label,
        detail: `Повʼязані через GLV-ендоморфізм φ(Q): k_B ≡ ±λ·k_A або ±λ²·k_A (mod n), λ=${toHex256(SECP256K1_LAMBDA).slice(0, 16)}…`,
      });
    }
  }

  // Pairwise difference check up to first 60 valid points (avoid O(N^2) blowup)
  const cap = Math.min(validEntries.length, 60);
  for (let i = 0; i < cap; i++) {
    for (let j = i + 1; j < cap; j++) {
      const diff = pointAdd(validEntries[j].point, pointNegate(validEntries[i].point));
      if (diff.infinity) continue;
      const d = deltaMap.get(diff.x.toString(16));
      if (d !== undefined) {
        const expected = scalarMul(BigInt(d), SECP256K1_G);
        if (pointEquals(expected, diff)) {
          findings.push({
            type: 'SEQUENTIAL_OFFSET',
            pointA: validEntries[i].label,
            pointB: validEntries[j].label,
            deltaScalar: `+${d}`,
            detail: `Лінійне зміщення: Q_B = Q_A + ${d}·G (ознака послідовної генерації ключів).`,
          });
        } else if (pointEquals(pointNegate(expected), diff)) {
          findings.push({
            type: 'SEQUENTIAL_OFFSET',
            pointA: validEntries[i].label,
            pointB: validEntries[j].label,
            deltaScalar: `-${d}`,
            detail: `Лінійне зміщення: Q_B = Q_A - ${d}·G.`,
          });
        }
      }
    }
  }

  return {
    totalPoints: entries.length,
    validPoints: validEntries.length,
    invalidPoints,
    findings,
    elapsedMs: performance.now() - t0,
  };
}

export interface HypothesisTestRecord {
  id: string;
  hypothesis: string;
  mathematicalBasis: string;
  status: 'PROVEN' | 'REFUTED' | 'INCONCLUSIVE';
  evidence: string;
  operations: number;
  elapsedMs: number;
}

export function runPointResearchHypotheses(
  targetQ: AffinePoint,
  options: { smallBoundLimit?: number; kangarooWidthLimit?: number } = {}
): HypothesisTestRecord[] {
  const results: HypothesisTestRecord[] = [];
  const smallLimit = BigInt(options.smallBoundLimit ?? 50000);

  // H1: Point belongs to prime-order group of secp256k1 (no small subgroup leak)
  const t1 = performance.now();
  const alg = analyzePointAlgebra(targetQ);
  results.push({
    id: 'H1_SUBGROUP',
    hypothesis: 'Перевірка тривіальності підгрупи (Small Subgroup Confinement)',
    mathematicalBasis: 'Оскільки порядок secp256k1 n є простим числом і кофактор h = 1, будь-яка нескінченно-відмінна точка кривої має точний порядок n.',
    status: alg.groupOrderValid ? 'REFUTED' : 'PROVEN',
    evidence: alg.groupOrderValid
      ? `n·Q = O підтверджено. Точка має повний простий порядок n — витоку в малу підгрупу не існує.`
      : `Точка не належить підгрупі порядку n (порушено валідність кривої).`,
    operations: 256,
    elapsedMs: performance.now() - t1,
  });

  // H2: Small scalar bound check k in [1, smallLimit]
  const bsgsSmall = solveBSGS(targetQ, 1n, smallLimit, 100_000);
  results.push({
    id: 'H2_SMALL_SCALAR',
    hypothesis: `Гіпотеза малого скаляра k ∈ [1, ${smallLimit.toString()}]`,
    mathematicalBasis: 'Детермінований BSGS у просторі [1, W] гарантує знаходження k за ≤ ⌈√W⌉ кроків.',
    status: bsgsSmall.found ? 'PROVEN' : 'REFUTED',
    evidence: bsgsSmall.found && bsgsSmall.scalar !== null
      ? `Знайдено та верифіковано (k·G == Q_target): k = ${bsgsSmall.scalar.toString()} (0x${bsgsSmall.scalar.toString(16)}).`
      : `BSGS виконав ${bsgsSmall.operations} операцій; k ∉ [1, ${smallLimit.toString()}].`,
    operations: bsgsSmall.operations,
    elapsedMs: bsgsSmall.elapsedMs,
  });

  // H3: Power-of-two / Hamming weight = 1 scalar check k = 2^e (e = 0..255)
  const t3 = performance.now();
  let pow2Found: number | null = null;
  let cur = SECP256K1_G;
  let powOps = 0;
  for (let e = 0; e < 256; e++) {
    if (pointEquals(cur, targetQ) || pointEquals(pointNegate(cur), targetQ)) {
      pow2Found = e;
      break;
    }
    cur = pointAdd(cur, cur);
    powOps++;
  }
  results.push({
    id: 'H3_POW2',
    hypothesis: 'Гіпотеза степеня двійки k = ±2^e mod n (e ∈ [0, 255])',
    mathematicalBasis: 'Ітеративне подвоєння генератора G_e = 2^e·G перевіряє усі 256 скалярів із вагою Геммінґа 1.',
    status: pow2Found !== null ? 'PROVEN' : 'REFUTED',
    evidence:
      pow2Found !== null
        ? `Збіг знайдено при e = ${pow2Found}! Перевірка k·G == Q_target підтверджена.`
        : `Перевірено 256 степенів двійки та їхніх інверсій (${powOps} подвоєнь) — збігів немає.`,
    operations: powOps,
    elapsedMs: performance.now() - t3,
  });

  // H4: GLV Endomorphism symmetry mapping
  const t4 = performance.now();
  const phiQ = alg.glvLambda1Point;
  const phiQOnCurve = analyzePointAlgebra(phiQ).groupOrderValid;
  results.push({
    id: 'H4_GLV_REDUCTION',
    hypothesis: 'Перевірка GLV-ендоморфізму φ(Q) = (β·x mod p, y) = λ·Q',
    mathematicalBasis: 'Для secp256k1 ендоморфізм φ зменшує константний фактор пошуку приблизно у √6 ≈ 2.45× (еквівалентність {±Q, ±φ(Q), ±φ²(Q)}), але не змінює асимптотику O(√n).',
    status: phiQOnCurve ? 'PROVEN' : 'REFUTED',
    evidence: `Еквівалентна точка φ(Q) має x = 0x${toHex256(phiQ.x).slice(0, 18)}… та належить кривій. Скорочення простору обмежене фактором 6 (≈ 2.58 біта).`,
    operations: 2,
    elapsedMs: performance.now() - t4,
  });

  return results;
}

export function estimateComplexityReduction(totalBits: number, unknownBits: number): {
  baseOpsLog2: number;
  reducedOpsLog2: number;
  speedupBits: number;
  feasibleInLab: boolean;
  classification: string;
} {
  const baseOpsLog2 = totalBits / 2;
  const reducedOpsLog2 = unknownBits / 2;
  const speedupBits = baseOpsLog2 - reducedOpsLog2;
  const feasibleInLab = unknownBits <= 36;
  let classification = 'Криптографічно незламний діапазон (потрібні додаткові обмеження)';
  if (unknownBits <= 24) classification = 'Миттєво вирішується в лабораторії (≤ 100 мс)';
  else if (unknownBits <= 36) classification = 'Вирішується на CPU (секунди / хвилини)';
  else if (unknownBits <= 56) classification = 'Потребує багатопотокового / GPU кластера';
  return { baseOpsLog2, reducedOpsLog2, speedupBits, feasibleInLab, classification };
}
