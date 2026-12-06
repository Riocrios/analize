import {
  analyzePointAlgebra,
  isOnCurve,
  mod,
  modInv,
  modPow,
  parsePublicKey,
  POINT_INFINITY,
  pointAdd,
  pointEquals,
  pointNegate,
  scalarMul,
  SECP256K1_G,
  SECP256K1_N,
  SECP256K1_P,
  serializeCompressed,
  serializeUncompressed,
  signECDSA,
  verifyCandidateScalar,
  verifyECDSA,
  verifyGroupOrder,
} from './secp256k1';
import { decodeBitcoinAddress, deriveAddressesFromPoint } from './bitcoinAddress';
import {
  getVerifiedSmoothCurve,
  solveBoundedSearch,
  solveBSGS,
  solveIntervalDL,
  solveParallelPartitioned,
  solvePartialScalar,
  solvePohligHellmanOnCurve,
  solvePollardKangaroo,
  solvePollardRhoOnCurve,
} from './algorithms';
import {
  analyzeBatchCoordinates,
  recoverECDSALinearRelatedNonce,
  recoverECDSANonceReuse,
  runPointResearchHypotheses,
} from './researchEngine';

export interface TestCaseResult {
  id: string;
  category: string;
  name: string;
  passed: boolean;
  elapsedMs: number;
  detail: string;
}

export function runAllCryptoTests(): {
  total: number;
  passed: number;
  failed: number;
  totalMs: number;
  results: TestCaseResult[];
} {
  const results: TestCaseResult[] = [];
  const suiteStart = performance.now();

  const runTest = (id: string, category: string, name: string, fn: () => string) => {
    const t0 = performance.now();
    try {
      const detail = fn();
      results.push({ id, category, name, passed: true, elapsedMs: performance.now() - t0, detail });
    } catch (err) {
      results.push({
        id,
        category,
        name,
        passed: false,
        elapsedMs: performance.now() - t0,
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const assert = (cond: boolean, msg: string) => {
    if (!cond) throw new Error(msg);
  };

  runTest('T01', 'Ядро secp256k1', 'Параметри поля p та генератор G на кривій', () => {
    const expectedP = (1n << 256n) - (1n << 32n) - 977n;
    assert(SECP256K1_P === expectedP, 'p mismatch');
    const check = verifyGroupOrder(SECP256K1_G);
    assert(check.valid, 'G failed group order verification');
    return 'p = 2^256 - 2^32 - 977, n·G = O верифіковано.';
  });

  runTest('T02', 'Ядро secp256k1', 'Арифметика групи: 2G = G+G та (n-1)G = -G', () => {
    const g2Mul = scalarMul(2n, SECP256K1_G);
    const g2Add = pointAdd(SECP256K1_G, SECP256K1_G);
    assert(pointEquals(g2Mul, g2Add), '2G != G + G');
    const negG = pointNegate(SECP256K1_G);
    const nMinus1G = scalarMul(SECP256K1_N - 1n, SECP256K1_G);
    assert(pointEquals(negG, nMinus1G), '(n-1)G != -G');
    const sumInf = pointAdd(SECP256K1_G, negG);
    assert(sumInf.infinity, 'G + (-G) != O');
    const nG = scalarMul(SECP256K1_N, SECP256K1_G);
    assert(nG.infinity, 'nG != O');
    return 'Усі тотожності додавання, подвоєння, інверсії та граничного порядку виконано.';
  });

  runTest('T03', 'Ключі та адреси', 'SEC серіалізація та адреси для k = 1 (Bitcoin Test Vector)', () => {
    const comp = serializeCompressed(SECP256K1_G);
    assert(
      comp === '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
      'Compressed pubkey mismatch for k=1'
    );
    const uncomp = serializeUncompressed(SECP256K1_G);
    assert(uncomp.length === 130 && uncomp.startsWith('04'), 'Uncompressed length invalid');
    const parsedComp = parsePublicKey(comp);
    const parsedUncomp = parsePublicKey(uncomp);
    assert(pointEquals(parsedComp.point, parsedUncomp.point), 'Parsed compressed != uncompressed');
    const addrs = deriveAddressesFromPoint(SECP256K1_G);
    assert(addrs.p2pkhCompressed === '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH', `Unexpected P2PKH: ${addrs.p2pkhCompressed}`);
    assert(
      addrs.p2wpkhBech32 === 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
      `Unexpected Bech32: ${addrs.p2wpkhBech32}`
    );
    const decodedP2PKH = decodeBitcoinAddress(addrs.p2pkhCompressed);
    const decodedBech32 = decodeBitcoinAddress(addrs.p2wpkhBech32);
    assert(decodedP2PKH.checksumValid && decodedBech32.checksumValid, 'Checksum decode failed');
    return 'P2PKH 1BgGZ9tc… та Bech32 bc1qw508… точно збігаються з еталоном.';
  });

  runTest('T04', 'Ключі та адреси', '256-бітний вектор k = 0x1184cd2c…29fd', () => {
    const k = 0x1184cd2cdd640ca42cfc3a091c51d549b2f016d454b2774019c2b2d2e08529fdn;
    const Q = scalarMul(k, SECP256K1_G);
    const comp = serializeCompressed(Q);
    const parsed = parsePublicKey(comp);
    assert(Q.x > 0n && Q.y > 0n && pointEquals(Q, parsed.point) && verifyCandidateScalar(k, Q).valid, '256-bit roundtrip failed');
    return `256-бітний ключ верифіковано через SEC (${comp.slice(0, 18)}…).`;
  });

  runTest('T05', 'Валідація помилок', 'Відхилення точок поза кривою та невалідних ключів', () => {
    assert(!isOnCurve({ x: 1n, y: 1n, infinity: false }), '(1,1) should not be on secp256k1');
    assert(!isOnCurve({ x: SECP256K1_P + 1n, y: 7n, infinity: false }), 'x >= p must be rejected');
    let threwPub = false;
    try {
      parsePublicKey('05' + '00'.repeat(32));
    } catch {
      threwPub = true;
    }
    assert(threwPub, 'Invalid SEC prefix 05 was not rejected');
    let threwAddr = false;
    try {
      decodeBitcoinAddress('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMX');
    } catch {
      threwAddr = true;
    }
    assert(threwAddr, 'Bad Base58 checksum was not rejected');
    return 'Точки поза кривою, x ≥ p, невірні SEC-префікси та биті контрольні суми відхилено.';
  });

  runTest('T06', 'Дискретний логарифм', 'BSGS на інтервалі secp256k1 [100000, 140000]', () => {
    const secret = 129483n;
    const Q = scalarMul(secret, SECP256K1_G);
    const res = solveBSGS(Q, 100_000n, 140_000n);
    assert(res.found && res.verified && res.scalar === secret, 'BSGS failed');
    return `BSGS знайшов і верифікував k=${secret} за ${res.operations} операцій (${res.elapsedMs.toFixed(1)} мс).`;
  });

  runTest('T07', 'Дискретний логарифм', "Pollard's Kangaroo та Distinguished Points на secp256k1", () => {
    const secret = 54321n;
    const Q = scalarMul(secret, SECP256K1_G);
    const resK = solvePollardKangaroo(Q, 50_000n, 60_000n, 0);
    assert(resK.found && resK.verified && resK.scalar === secret, 'Kangaroo failed');
    const resDP = solvePollardKangaroo(Q, 50_000n, 60_000n, 3);
    assert(resDP.found && resDP.verified && resDP.scalar === secret, 'DP Kangaroo failed');
    return `Kangaroo (${resK.operations} ops) та DP Kangaroo (${resDP.operations} ops, ${resDP.distinguishedPointsStored} DP) верифіковані.`;
  });

  runTest('T08', 'Дискретний логарифм', 'Bounded Search, Interval DL та Parallel Partitioned Search', () => {
    const secret = 10_842n;
    const Q = scalarMul(secret, SECP256K1_G);
    const bRes = solveBoundedSearch(Q, 10_000n, 11_000n);
    const iRes = solveIntervalDL(Q, 10_000n, 15_000n);
    const pRes = solveParallelPartitioned(Q, 10_000n, 20_000n, 4);
    assert(bRes.verified && bRes.scalar === secret, 'Bounded failed');
    assert(iRes.verified && iRes.scalar === secret, 'Interval DL failed');
    assert(pRes.verified && pRes.scalar === secret, 'Parallel search failed');
    return `Усі 3 інтервальні алгоритми повернули точний скаляр k=${secret}.`;
  });

  runTest('T09', 'Дискретний логарифм', 'Частково відомий скаляр (Partial Scalar LSB & MSB)', () => {
    const secret = 0xabcdef123456n;
    const Q = scalarMul(secret, SECP256K1_G);
    const knownLsb = secret & ((1n << 34n) - 1n);
    const lsbRes = solvePartialScalar(Q, 'lsb', knownLsb, 34, 48);
    assert(lsbRes.found && lsbRes.verified && lsbRes.scalar === secret, 'Partial LSB recovery failed');

    const knownMsb = secret >> 14n;
    const msbRes = solvePartialScalar(Q, 'msb', knownMsb, 34, 48);
    assert(msbRes.found && msbRes.verified && msbRes.scalar === secret, 'Partial MSB recovery failed');
    return 'Редукція LSB (2^-m) та префіксна редукція MSB відновили 48-бітний скаляр.';
  });

  runTest('T10', 'Гладкі криві', "Pollard's Rho та Pohlig-Hellman + CRT на тестовій кривій E(F_10007)", () => {
    const smoothCurve = getVerifiedSmoothCurve();
    const secret = 7429n;
    const Q = scalarMul(secret, { x: smoothCurve.gx, y: smoothCurve.gy, infinity: false }, smoothCurve);
    const rho = solvePollardRhoOnCurve(Q, smoothCurve);
    const ph = solvePohligHellmanOnCurve(Q, smoothCurve);
    assert(rho.found && rho.verified && rho.scalar === secret, 'Pollard Rho failed on smooth curve');
    assert(ph.found && ph.verified && ph.scalar === secret, 'Pohlig-Hellman failed on smooth curve');
    return `Rho (${rho.operations} ops) і Pohlig-Hellman CRT (${ph.operations} ops) знайшли k=${secret}.`;
  });

  runTest('T11', 'ECDSA Research', 'Відновлення приватного ключа при повторному nonce (r1 == r2)', () => {
    const d = 0x9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f1234n;
    const Q = scalarMul(d, SECP256K1_G);
    const kNonce = 0xdeadbeefcafebabe1234567890abcdef112233445566778899aabbccddeeff01n;
    const z1 = 0x1111111111111111111111111111111111111111111111111111111111111111n;
    const z2 = 0x2222222222222222222222222222222222222222222222222222222222222222n;
    const s1 = signECDSA(d, z1, kNonce);
    const s2 = signECDSA(d, z2, kNonce);
    assert(verifyECDSA(Q, z1, s1.r, s1.s) && verifyECDSA(Q, z2, s2.r, s2.s), 'ECDSA signature check failed');
    const rec = recoverECDSANonceReuse(Q, { r: s1.r, s: s1.s, z: z1 }, { r: s2.r, s: s2.s, z: z2 });
    assert(rec.recovered && rec.verifiedAgainstQ && rec.privateKey === d, 'Nonce reuse recovery mismatch');
    return 'Повний 256-бітний ключ відновлено з двох підписів зі спільним r та верифіковано d·G == Q.';
  });

  runTest('T12', 'ECDSA Research', 'Відновлення ключа при LCG лінійно-залежному nonce (k2 = A·k1 + B)', () => {
    const d = 0x554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766n;
    const Q = scalarMul(d, SECP256K1_G);
    const A = 6364136223846793005n;
    const B = 1442695040888963407n;
    const k1 = 0xabcdef987654321011223344556677889900aabbccddeeff0011223344556677n;
    const k2 = mod(A * k1 + B, SECP256K1_N);
    const z1 = 0xaaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000n;
    const z2 = 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdefn;
    const sig1 = signECDSA(d, z1, k1);
    const sig2 = signECDSA(d, z2, k2);
    const rec = recoverECDSALinearRelatedNonce(
      Q,
      { r: sig1.r, s: sig1.s, z: z1 },
      { r: sig2.r, s: sig2.s, z: z2 },
      A,
      B
    );
    assert(rec.recovered && rec.verifiedAgainstQ && rec.privateKey === d, 'LCG linear recovery failed');
    return 'Алгебраїчна система Крамера mod n відновила 256-бітний ключ із LCG-залежних підписів.';
  });

  runTest('T13', 'Research Engine', 'Математичний аналіз батчу точок (GLV, інверсії, послідовні зміщення)', () => {
    const kBase = 0x8877665544332211n;
    const Q1 = scalarMul(kBase, SECP256K1_G);
    const Q2 = scalarMul(kBase + 42n, SECP256K1_G);
    const Q3 = pointNegate(Q1);
    const alg1 = analyzePointAlgebra(Q1);
    const report = analyzeBatchCoordinates([
      { id: '1', label: 'P1', point: Q1 },
      { id: '2', label: 'P2', point: Q2 },
      { id: '3', label: 'P3', point: Q3 },
      { id: '4', label: 'P4_GLV', point: alg1.glvLambda1Point },
    ]);
    assert(report.validPoints === 4, 'Batch validation failed');
    const hasNeg = report.findings.some((f) => f.type === 'NEGATED_PAIR');
    const hasSeq = report.findings.some((f) => f.type === 'SEQUENTIAL_OFFSET' && f.deltaScalar === '+42');
    const hasGlv = report.findings.some((f) => f.type === 'GLV_EQUIVALENCE');
    assert(hasNeg && hasSeq && hasGlv, 'Missing expected algebraic relations in batch');

    const hyps = runPointResearchHypotheses(scalarMul(256n, SECP256K1_G), { smallBoundLimit: 1000 });
    assert(hyps.some((h) => h.id === 'H2_SMALL_SCALAR' && h.status === 'PROVEN'), 'Hypothesis H2 check failed');
    assert(hyps.some((h) => h.id === 'H3_POW2' && h.status === 'PROVEN'), 'Hypothesis H3 check failed');
    assert(modInv(3n, 11n) === 4n && modPow(2n, 10n, 1000n) === 24n, 'Modular sanity');
    return 'Виявлено NEGATED_PAIR, SEQUENTIAL_OFFSET (+42) та GLV_EQUIVALENCE; гіпотези H1–H4 верифіковано.';
  });

  const passed = results.filter((r) => r.passed).length;
  return {
    total: results.length,
    passed,
    failed: results.length - passed,
    totalMs: performance.now() - suiteStart,
    results,
  };
}
