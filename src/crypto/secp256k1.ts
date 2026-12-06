export interface AffinePoint {
  x: bigint;
  y: bigint;
  infinity: boolean;
}

export interface JacobianPoint {
  X: bigint;
  Y: bigint;
  Z: bigint;
}

export interface CurveParams {
  name: string;
  p: bigint;
  a: bigint;
  b: bigint;
  n: bigint;
  h: bigint;
  gx: bigint;
  gy: bigint;
}

export const SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
export const SECP256K1_A = 0n;
export const SECP256K1_B = 7n;
export const SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
export const SECP256K1_H = 1n;
export const SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
export const SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

// GLV Endomorphism constants for secp256k1: lambda^2 + lambda + 1 = 0 (mod n), beta^3 = 1 (mod p)
export const SECP256K1_LAMBDA = 0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72n;
export const SECP256K1_BETA = 0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EEn;

export const SECP256K1_CURVE: CurveParams = {
  name: 'secp256k1',
  p: SECP256K1_P,
  a: SECP256K1_A,
  b: SECP256K1_B,
  n: SECP256K1_N,
  h: SECP256K1_H,
  gx: SECP256K1_GX,
  gy: SECP256K1_GY,
};

export const POINT_INFINITY: AffinePoint = {
  x: 0n,
  y: 0n,
  infinity: true,
};

export const SECP256K1_G: AffinePoint = {
  x: SECP256K1_GX,
  y: SECP256K1_GY,
  infinity: false,
};

export function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

export function modPow(base: bigint, exp: bigint, modulus: bigint): bigint {
  if (modulus === 1n) return 0n;
  let result = 1n;
  let b = mod(base, modulus);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) {
      result = (result * b) % modulus;
    }
    e >>= 1n;
    if (e > 0n) {
      b = (b * b) % modulus;
    }
  }
  return result;
}

export function egcd(a: bigint, b: bigint): [bigint, bigint, bigint] {
  let oldR = a;
  let r = b;
  let oldS = 1n;
  let s = 0n;
  let oldT = 0n;
  let t = 1n;
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
    [oldT, t] = [t, oldT - q * t];
  }
  return [oldR, oldS, oldT];
}

export function modInv(a: bigint, m: bigint): bigint {
  const x = mod(a, m);
  if (x === 0n) {
    throw new Error('Modular inverse does not exist for 0');
  }
  const [g, s] = egcd(x, m);
  if (g !== 1n) {
    throw new Error(`Modular inverse does not exist (gcd=${g.toString()})`);
  }
  return mod(s, m);
}

const SECP256K1_SQRT_EXP = (SECP256K1_P + 1n) >> 2n;

export function modSqrtSecp256k1(z: bigint): bigint | null {
  const n = mod(z, SECP256K1_P);
  if (n === 0n) return 0n;
  const candidate = modPow(n, SECP256K1_SQRT_EXP, SECP256K1_P);
  if (mod(candidate * candidate, SECP256K1_P) !== n) {
    return null;
  }
  return candidate;
}

export function tonelliShanks(n: bigint, p: bigint): bigint | null {
  const a = mod(n, p);
  if (a === 0n) return 0n;
  if (p === 2n) return a;
  if (modPow(a, (p - 1n) >> 1n, p) !== 1n) return null;
  if ((p & 3n) === 3n) {
    return modPow(a, (p + 1n) >> 2n, p);
  }
  let q = p - 1n;
  let s = 0n;
  while ((q & 1n) === 0n) {
    q >>= 1n;
    s += 1n;
  }
  let z = 2n;
  while (modPow(z, (p - 1n) >> 1n, p) !== p - 1n) {
    z += 1n;
  }
  let m = s;
  let c = modPow(z, q, p);
  let t = modPow(a, q, p);
  let r = modPow(a, (q + 1n) >> 1n, p);
  while (t !== 1n) {
    let t2i = t;
    let i = 0n;
    while (t2i !== 1n) {
      t2i = (t2i * t2i) % p;
      i += 1n;
      if (i === m) return null;
    }
    const b = modPow(c, 1n << (m - i - 1n), p);
    m = i;
    c = (b * b) % p;
    t = (t * c) % p;
    r = (r * b) % p;
  }
  return r;
}

export function isOnCurve(pt: AffinePoint, curve: CurveParams = SECP256K1_CURVE): boolean {
  if (pt.infinity) return true;
  const { p, a, b } = curve;
  if (pt.x < 0n || pt.x >= p || pt.y < 0n || pt.y >= p) {
    return false;
  }
  const lhs = mod(pt.y * pt.y, p);
  const rhs = mod(pt.x * pt.x * pt.x + a * pt.x + b, p);
  return lhs === rhs;
}

export function pointEquals(p1: AffinePoint, p2: AffinePoint): boolean {
  if (p1.infinity && p2.infinity) return true;
  if (p1.infinity || p2.infinity) return false;
  return p1.x === p2.x && p1.y === p2.y;
}

export function pointNegate(pt: AffinePoint, curve: CurveParams = SECP256K1_CURVE): AffinePoint {
  if (pt.infinity) return POINT_INFINITY;
  return {
    x: pt.x,
    y: mod(-pt.y, curve.p),
    infinity: false,
  };
}

export function affineToJacobian(pt: AffinePoint): JacobianPoint {
  if (pt.infinity) {
    return { X: 1n, Y: 1n, Z: 0n };
  }
  return { X: pt.x, Y: pt.y, Z: 1n };
}

export function jacobianToAffine(pt: JacobianPoint, curve: CurveParams = SECP256K1_CURVE): AffinePoint {
  if (pt.Z === 0n) {
    return POINT_INFINITY;
  }
  const { p } = curve;
  const zInv = modInv(pt.Z, p);
  const zInv2 = (zInv * zInv) % p;
  const zInv3 = (zInv2 * zInv) % p;
  return {
    x: mod(pt.X * zInv2, p),
    y: mod(pt.Y * zInv3, p),
    infinity: false,
  };
}

export function jacobianDouble(pt: JacobianPoint, curve: CurveParams = SECP256K1_CURVE): JacobianPoint {
  if (pt.Z === 0n || pt.Y === 0n) {
    return { X: 1n, Y: 1n, Z: 0n };
  }
  const { p, a } = curve;
  const Y2 = (pt.Y * pt.Y) % p;
  const S = (4n * pt.X * Y2) % p;
  let M = (3n * pt.X * pt.X) % p;
  if (a !== 0n) {
    const Z2 = (pt.Z * pt.Z) % p;
    const Z4 = (Z2 * Z2) % p;
    M = mod(M + a * Z4, p);
  }
  const X3 = mod(M * M - 2n * S, p);
  const Y4 = (Y2 * Y2) % p;
  const Y3 = mod(M * (S - X3) - 8n * Y4, p);
  const Z3 = (2n * pt.Y * pt.Z) % p;
  return { X: X3, Y: Y3, Z: Z3 };
}

export function jacobianAdd(
  p1: JacobianPoint,
  p2: JacobianPoint,
  curve: CurveParams = SECP256K1_CURVE
): JacobianPoint {
  if (p1.Z === 0n) return p2;
  if (p2.Z === 0n) return p1;
  const { p } = curve;
  const Z1Z1 = (p1.Z * p1.Z) % p;
  const Z2Z2 = (p2.Z * p2.Z) % p;
  const U1 = (p1.X * Z2Z2) % p;
  const U2 = (p2.X * Z1Z1) % p;
  const S1 = (p1.Y * p2.Z * Z2Z2) % p;
  const S2 = (p2.Y * p1.Z * Z1Z1) % p;

  if (U1 === U2) {
    if (S1 !== S2) {
      return { X: 1n, Y: 1n, Z: 0n };
    }
    return jacobianDouble(p1, curve);
  }

  const H = mod(U2 - U1, p);
  const I = mod(4n * H * H, p);
  const J = (H * I) % p;
  const r = mod(2n * (S2 - S1), p);
  const V = (U1 * I) % p;
  const X3 = mod(r * r - J - 2n * V, p);
  const Y3 = mod(r * (V - X3) - 2n * S1 * J, p);
  const Z1PlusZ2 = p1.Z + p2.Z;
  const Z3 = mod(((Z1PlusZ2 * Z1PlusZ2 - Z1Z1 - Z2Z2) % p) * H, p);
  return { X: X3, Y: Y3, Z: Z3 };
}

export function pointDouble(pt: AffinePoint, curve: CurveParams = SECP256K1_CURVE): AffinePoint {
  if (pt.infinity || pt.y === 0n) return POINT_INFINITY;
  const { p, a } = curve;
  const numerator = mod(3n * pt.x * pt.x + a, p);
  const denominator = modInv(2n * pt.y, p);
  const lam = (numerator * denominator) % p;
  const x3 = mod(lam * lam - 2n * pt.x, p);
  const y3 = mod(lam * (pt.x - x3) - pt.y, p);
  return { x: x3, y: y3, infinity: false };
}

export function pointAdd(
  p1: AffinePoint,
  p2: AffinePoint,
  curve: CurveParams = SECP256K1_CURVE
): AffinePoint {
  if (p1.infinity) return p2;
  if (p2.infinity) return p1;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y, curve.p) === 0n) {
      return POINT_INFINITY;
    }
    return pointDouble(p1, curve);
  }
  const { p } = curve;
  const lam = mod((p2.y - p1.y) * modInv(p2.x - p1.x, p), p);
  const x3 = mod(lam * lam - p1.x - p2.x, p);
  const y3 = mod(lam * (p1.x - x3) - p1.y, p);
  return { x: x3, y: y3, infinity: false };
}

export function scalarMul(
  k: bigint,
  pt: AffinePoint = SECP256K1_G,
  curve: CurveParams = SECP256K1_CURVE
): AffinePoint {
  let scalar = mod(k, curve.n);
  if (scalar === 0n || pt.infinity) return POINT_INFINITY;

  let res: JacobianPoint = { X: 1n, Y: 1n, Z: 0n };
  let addend: JacobianPoint = affineToJacobian(pt);

  while (scalar > 0n) {
    if (scalar & 1n) {
      res = jacobianAdd(res, addend, curve);
    }
    scalar >>= 1n;
    if (scalar > 0n) {
      addend = jacobianDouble(addend, curve);
    }
  }
  return jacobianToAffine(res, curve);
}

export function verifyGroupOrder(pt: AffinePoint, curve: CurveParams = SECP256K1_CURVE): {
  onCurve: boolean;
  nonInfinity: boolean;
  orderMatch: boolean;
  valid: boolean;
} {
  const nonInfinity = !pt.infinity;
  const onCurve = isOnCurve(pt, curve);
  if (!nonInfinity || !onCurve) {
    return { onCurve, nonInfinity, orderMatch: false, valid: false };
  }
  const nP = scalarMul(curve.n, pt, curve);
  const orderMatch = nP.infinity;
  return {
    onCurve,
    nonInfinity,
    orderMatch,
    valid: nonInfinity && onCurve && orderMatch,
  };
}

export function toHex256(val: bigint): string {
  if (val < 0n) {
    throw new Error('Expected non-negative bigint for 256-bit hex');
  }
  return val.toString(16).padStart(64, '0');
}

export function serializeCompressed(pt: AffinePoint): string {
  if (pt.infinity) throw new Error('Cannot serialize point at infinity');
  const prefix = (pt.y & 1n) === 0n ? '02' : '03';
  return prefix + toHex256(pt.x);
}

export function serializeUncompressed(pt: AffinePoint): string {
  if (pt.infinity) throw new Error('Cannot serialize point at infinity');
  return '04' + toHex256(pt.x) + toHex256(pt.y);
}

export interface ParsedPublicKey {
  format: 'compressed' | 'uncompressed' | 'x-only';
  point: AffinePoint;
  compressedHex: string;
  uncompressedHex: string;
  onCurve: boolean;
  groupOrderValid: boolean;
}

export function parsePublicKey(rawInput: string): ParsedPublicKey {
  const clean = rawInput.trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]+$/.test(clean)) {
    throw new Error('Публічний ключ повинен містити лише шістнадцяткові символи (HEX).');
  }

  let format: 'compressed' | 'uncompressed' | 'x-only';
  let pt: AffinePoint;

  if (clean.length === 66 && (clean.startsWith('02') || clean.startsWith('03'))) {
    format = 'compressed';
    const x = BigInt('0x' + clean.slice(2));
    if (x >= SECP256K1_P) {
      throw new Error('Координата X виходить за межі поля F_p (X >= p).');
    }
    const rhs = mod(x * x * x + SECP256K1_B, SECP256K1_P);
    const yRoot = modSqrtSecp256k1(rhs);
    if (yRoot === null) {
      throw new Error('Для заданого X не існує квадратного кореня y mod p (точка поза кривою).');
    }
    const wantOdd = clean.startsWith('03');
    const y = ((yRoot & 1n) === 1n) === wantOdd ? yRoot : SECP256K1_P - yRoot;
    pt = { x, y, infinity: false };
  } else if (clean.length === 130 && clean.startsWith('04')) {
    format = 'uncompressed';
    const x = BigInt('0x' + clean.slice(2, 66));
    const y = BigInt('0x' + clean.slice(66, 130));
    pt = { x, y, infinity: false };
    if (!isOnCurve(pt)) {
      throw new Error('Нестиснена точка (X, Y) не задовольняє рівняння кривої y^2 = x^3 + 7 mod p.');
    }
  } else if (clean.length === 64) {
    format = 'x-only';
    const x = BigInt('0x' + clean);
    if (x >= SECP256K1_P) {
      throw new Error('X-only координата виходить за межі поля F_p.');
    }
    const rhs = mod(x * x * x + SECP256K1_B, SECP256K1_P);
    const yRoot = modSqrtSecp256k1(rhs);
    if (yRoot === null) {
      throw new Error('Для X-only координати не існує точки на кривій secp256k1.');
    }
    const y = (yRoot & 1n) === 0n ? yRoot : SECP256K1_P - yRoot;
    pt = { x, y, infinity: false };
  } else {
    throw new Error(
      `Невірна довжина або префікс SEC-ключа (${clean.length} hex-символів). Очікується 66 (02/03...), 130 (04...) або 64 (x-only).`
    );
  }

  const orderCheck = verifyGroupOrder(pt);
  return {
    format,
    point: pt,
    compressedHex: serializeCompressed(pt),
    uncompressedHex: serializeUncompressed(pt),
    onCurve: orderCheck.onCurve,
    groupOrderValid: orderCheck.valid,
  };
}

export function parseBigIntInput(raw: string, base: 'hex' | 'dec' | 'auto' = 'auto'): bigint {
  const s = raw.trim().replace(/[\s_]/g, '');
  if (!s) throw new Error('Порожнє числове поле.');
  if (base === 'hex' || (base === 'auto' && (s.startsWith('0x') || s.startsWith('0X') || /[a-fA-F]/.test(s)))) {
    const clean = s.replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]+$/.test(clean)) {
      throw new Error('Некоректне HEX значення.');
    }
    return BigInt('0x' + clean);
  }
  if (!/^\d+$/.test(s)) {
    throw new Error('Некоректне DEC значення.');
  }
  return BigInt(s);
}

export function verifyCandidateScalar(
  kCandidate: bigint,
  targetQ: AffinePoint,
  curve: CurveParams = SECP256K1_CURVE
): { valid: boolean; candidateQ: AffinePoint } {
  const normalized = mod(kCandidate, curve.n);
  if (normalized === 0n) {
    return { valid: false, candidateQ: POINT_INFINITY };
  }
  const g: AffinePoint = { x: curve.gx, y: curve.gy, infinity: false };
  const candidateQ = scalarMul(normalized, g, curve);
  return {
    valid: pointEquals(candidateQ, targetQ),
    candidateQ,
  };
}

export function hammingWeight(val: bigint): number {
  let x = val;
  let count = 0;
  while (x > 0n) {
    if (x & 1n) count++;
    x >>= 1n;
  }
  return count;
}

export function bitLength(val: bigint): number {
  if (val === 0n) return 0;
  return val.toString(2).length;
}

export interface PointAlgebraicAnalysis {
  onCurve: boolean;
  groupOrderValid: boolean;
  equationResidual: bigint;
  xBitLength: number;
  yBitLength: number;
  xHammingWeight: number;
  yHammingWeight: number;
  yParity: 'even' | 'odd';
  compressedHex: string;
  uncompressedHex: string;
  negatedPoint: AffinePoint;
  glvLambda1Point: AffinePoint;
  glvLambda2Point: AffinePoint;
  xIsQuadraticResidueModP: boolean;
}

export function analyzePointAlgebra(pt: AffinePoint): PointAlgebraicAnalysis {
  const check = verifyGroupOrder(pt);
  const residual = pt.infinity
    ? 0n
    : mod(pt.y * pt.y - (pt.x * pt.x * pt.x + SECP256K1_B), SECP256K1_P);

  const glv1: AffinePoint = pt.infinity
    ? POINT_INFINITY
    : { x: mod(pt.x * SECP256K1_BETA, SECP256K1_P), y: pt.y, infinity: false };
  const beta2 = mod(SECP256K1_BETA * SECP256K1_BETA, SECP256K1_P);
  const glv2: AffinePoint = pt.infinity
    ? POINT_INFINITY
    : { x: mod(pt.x * beta2, SECP256K1_P), y: pt.y, infinity: false };

  return {
    onCurve: check.onCurve,
    groupOrderValid: check.valid,
    equationResidual: residual,
    xBitLength: bitLength(pt.x),
    yBitLength: bitLength(pt.y),
    xHammingWeight: hammingWeight(pt.x),
    yHammingWeight: hammingWeight(pt.y),
    yParity: (pt.y & 1n) === 0n ? 'even' : 'odd',
    compressedHex: check.onCurve && !pt.infinity ? serializeCompressed(pt) : '',
    uncompressedHex: check.onCurve && !pt.infinity ? serializeUncompressed(pt) : '',
    negatedPoint: pointNegate(pt),
    glvLambda1Point: glv1,
    glvLambda2Point: glv2,
    xIsQuadraticResidueModP: pt.infinity ? false : modSqrtSecp256k1(pt.x) !== null,
  };
}

export function signECDSA(
  privKey: bigint,
  zHash: bigint,
  nonceK: bigint
): { r: bigint; s: bigint; R: AffinePoint } {
  const d = mod(privKey, SECP256K1_N);
  const k = mod(nonceK, SECP256K1_N);
  if (d === 0n || k === 0n) throw new Error('Invalid scalar or nonce (0)');
  const R = scalarMul(k, SECP256K1_G);
  const r = mod(R.x, SECP256K1_N);
  if (r === 0n) throw new Error('r == 0, choose another nonce');
  const s = mod(modInv(k, SECP256K1_N) * (mod(zHash, SECP256K1_N) + r * d), SECP256K1_N);
  if (s === 0n) throw new Error('s == 0, choose another nonce');
  return { r, s, R };
}

export function verifyECDSA(
  pubKey: AffinePoint,
  zHash: bigint,
  r: bigint,
  s: bigint
): boolean {
  if (!isOnCurve(pubKey) || pubKey.infinity) return false;
  if (r <= 0n || r >= SECP256K1_N || s <= 0n || s >= SECP256K1_N) return false;
  const w = modInv(s, SECP256K1_N);
  const u1 = mod(mod(zHash, SECP256K1_N) * w, SECP256K1_N);
  const u2 = mod(r * w, SECP256K1_N);
  const pt = pointAdd(scalarMul(u1, SECP256K1_G), scalarMul(u2, pubKey));
  if (pt.infinity) return false;
  return mod(pt.x, SECP256K1_N) === r;
}
