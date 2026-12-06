import { AffinePoint, modSqrtSecp256k1, SECP256K1_B, SECP256K1_P, mod, serializeCompressed, serializeUncompressed } from './secp256k1';

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(n: number, x: number): number {
  return (x >>> n) | (x << (32 - n));
}

export function sha256(data: Uint8Array): Uint8Array {
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const bitLen = data.length * 8;
  const padLen = ((data.length + 9 + 63) & ~63);
  const padded = new Uint8Array(padLen);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);

  const w = new Uint32Array(64);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(7, w[i - 15]) ^ rotr(18, w[i - 15]) ^ (w[i - 15] >>> 3);
      const s1 = rotr(17, w[i - 2]) ^ rotr(19, w[i - 2]) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    outView.setUint32(i * 4, h[i], false);
  }
  return out;
}

const RMD_ZL = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
  1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const RMD_ZR = [
  5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
  6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
  8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
const RMD_SL = [
  11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
  7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
  11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const RMD_SR = [
  8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
  9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
  15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];
const RMD_KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const RMD_KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

function rotl(x: number, n: number): number {
  return (x << n) | (x >>> (32 - n));
}

function rmdF(j: number, x: number, y: number, z: number): number {
  if (j < 16) return x ^ y ^ z;
  if (j < 32) return (x & y) | (~x & z);
  if (j < 48) return (x | ~y) ^ z;
  if (j < 64) return (x & z) | (y & ~z);
  return x ^ (y | ~z);
}

export function ripemd160(data: Uint8Array): Uint8Array {
  const bitLen = data.length * 8;
  const padLen = ((data.length + 9 + 63) & ~63);
  const padded = new Uint8Array(padLen);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padLen - 8, bitLen >>> 0, true);
  view.setUint32(padLen - 4, Math.floor(bitLen / 0x100000000), true);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const x = new Uint32Array(16);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      x[i] = view.getUint32(offset + i * 4, true);
    }
    let al = h0, bl = h1, cl = h2, dl = h3, el = h4;
    let ar = h0, br = h1, cr = h2, dr = h3, er = h4;

    for (let j = 0; j < 80; j++) {
      const round = Math.floor(j / 16);
      let t = (al + rmdF(j, bl, cl, dl) + x[RMD_ZL[j]] + RMD_KL[round]) >>> 0;
      t = (rotl(t, RMD_SL[j]) + el) >>> 0;
      al = el; el = dl; dl = rotl(cl, 10); cl = bl; bl = t;

      t = (ar + rmdF(79 - j, br, cr, dr) + x[RMD_ZR[j]] + RMD_KR[round]) >>> 0;
      t = (rotl(t, RMD_SR[j]) + er) >>> 0;
      ar = er; er = dr; dr = rotl(cr, 10); cr = br; br = t;
    }

    const t = (h1 + cl + dr) >>> 0;
    h1 = (h2 + dl + er) >>> 0;
    h2 = (h3 + el + ar) >>> 0;
    h3 = (h4 + al + br) >>> 0;
    h4 = (h0 + bl + cr) >>> 0;
    h0 = t;
  }

  const out = new Uint8Array(20);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, true);
  ov.setUint32(4, h1, true);
  ov.setUint32(8, h2, true);
  ov.setUint32(12, h3, true);
  ov.setUint32(16, h4, true);
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/^0x/, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hash160(data: Uint8Array): Uint8Array {
  return ripemd160(sha256(data));
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58Encode(bytes: Uint8Array): string {
  let num = 0n;
  for (const b of bytes) {
    num = (num << 8n) + BigInt(b);
  }
  let chars = '';
  while (num > 0n) {
    const rem = Number(num % 58n);
    num = num / 58n;
    chars = BASE58_ALPHABET[rem] + chars;
  }
  for (const b of bytes) {
    if (b === 0) chars = '1' + chars;
    else break;
  }
  return chars;
}

export function base58Decode(str: string): Uint8Array {
  let num = 0n;
  for (const ch of str) {
    const idx = BASE58_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error(`Невірний символ Base58: "${ch}"`);
    num = num * 58n + BigInt(idx);
  }
  const bytes: number[] = [];
  while (num > 0n) {
    bytes.unshift(Number(num & 0xffn));
    num >>= 8n;
  }
  let leadingZeros = 0;
  for (const ch of str) {
    if (ch === '1') leadingZeros++;
    else break;
  }
  const result = new Uint8Array(leadingZeros + bytes.length);
  result.set(bytes, leadingZeros);
  return result;
}

export function base58CheckEncode(version: number, payload: Uint8Array): string {
  const body = new Uint8Array(1 + payload.length);
  body[0] = version;
  body.set(payload, 1);
  const checksum = sha256(sha256(body)).slice(0, 4);
  const full = new Uint8Array(body.length + 4);
  full.set(body);
  full.set(checksum, body.length);
  return base58Encode(full);
}

export function base58CheckDecode(address: string): { version: number; payload: Uint8Array } {
  const raw = base58Decode(address);
  if (raw.length < 5) {
    throw new Error('Занадто коротка Base58Check адреса.');
  }
  const body = raw.slice(0, raw.length - 4);
  const checksum = raw.slice(raw.length - 4);
  const expected = sha256(sha256(body)).slice(0, 4);
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expected[i]) {
      throw new Error('Невірна контрольна сума Base58Check.');
    }
  }
  return { version: body[0], payload: body.slice(1) };
}

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function bech32Polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((b >>> i) & 1) chk ^= BECH32_GEN[i];
    }
  }
  return chk;
}

function bech32HrpExpand(hrp: string): number[] {
  const ret: number[] = [];
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >>> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

function convertBits(data: Uint8Array | number[], fromBits: number, toBits: number, pad: boolean): number[] {
  let acc = 0;
  let bits = 0;
  const ret: number[] = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) throw new Error('Invalid bit value');
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv)) {
    throw new Error('Invalid padding bits in Bech32');
  }
  return ret;
}

export function bech32Encode(hrp: string, witver: number, program: Uint8Array): string {
  const data = [witver, ...convertBits(program, 8, 5, true)];
  const spec = witver === 0 ? 1 : 0x2bc830a3;
  const polymod = bech32Polymod([...bech32HrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ spec;
  const checksum: number[] = [];
  for (let i = 0; i < 6; i++) {
    checksum.push((polymod >>> (5 * (5 - i))) & 31);
  }
  return hrp + '1' + [...data, ...checksum].map((d) => BECH32_CHARSET[d]).join('');
}

export function bech32Decode(addr: string): {
  hrp: string;
  witver: number;
  program: Uint8Array;
  spec: 'bech32' | 'bech32m';
} {
  const lower = addr.toLowerCase();
  if (addr !== lower && addr !== addr.toUpperCase()) {
    throw new Error('Змішаний регістр у Bech32 адресі заборонено.');
  }
  const pos = lower.lastIndexOf('1');
  if (pos < 1 || pos + 7 > lower.length) {
    throw new Error('Некоректний формат Bech32 адреси.');
  }
  const hrp = lower.slice(0, pos);
  const dataStr = lower.slice(pos + 1);
  const data: number[] = [];
  for (const ch of dataStr) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx === -1) throw new Error(`Невірний символ Bech32: "${ch}"`);
    data.push(idx);
  }
  const check = bech32Polymod([...bech32HrpExpand(hrp), ...data]);
  let spec: 'bech32' | 'bech32m';
  if (check === 1) spec = 'bech32';
  else if (check === 0x2bc830a3) spec = 'bech32m';
  else throw new Error('Невірна контрольна сума Bech32/Bech32m.');

  const witver = data[0];
  if (witver === 0 && spec !== 'bech32') throw new Error('Witness v0 вимагає Bech32.');
  if (witver !== 0 && spec !== 'bech32m') throw new Error('Witness v1+ вимагає Bech32m.');
  const program = new Uint8Array(convertBits(data.slice(1, -6), 5, 8, false));
  return { hrp, witver, program, spec };
}

export interface DerivedAddressBundle {
  p2pkhCompressed: string;
  p2pkhUncompressed: string;
  p2shP2wpkh: string;
  p2wpkhBech32: string;
  hash160CompressedHex: string;
  hash160UncompressedHex: string;
}

export function deriveAddressesFromPoint(pt: AffinePoint): DerivedAddressBundle {
  const compBytes = hexToBytes(serializeCompressed(pt));
  const uncompBytes = hexToBytes(serializeUncompressed(pt));
  const h160Comp = hash160(compBytes);
  const h160Uncomp = hash160(uncompBytes);

  // P2SH-P2WPKH redeemScript = OP_0 (0x00) + PUSH20 (0x14) + h160Comp
  const redeemScript = new Uint8Array(22);
  redeemScript[0] = 0x00;
  redeemScript[1] = 0x14;
  redeemScript.set(h160Comp, 2);
  const p2shHash = hash160(redeemScript);

  return {
    p2pkhCompressed: base58CheckEncode(0x00, h160Comp),
    p2pkhUncompressed: base58CheckEncode(0x00, h160Uncomp),
    p2shP2wpkh: base58CheckEncode(0x05, p2shHash),
    p2wpkhBech32: bech32Encode('bc', 0, h160Comp),
    hash160CompressedHex: bytesToHex(h160Comp),
    hash160UncompressedHex: bytesToHex(h160Uncomp),
  };
}

export interface DecodedAddressInfo {
  address: string;
  network: 'mainnet' | 'testnet';
  type: 'P2PKH' | 'P2SH' | 'P2WPKH' | 'P2WSH' | 'P2TR';
  encoding: 'Base58Check' | 'Bech32' | 'Bech32m';
  payloadHex: string;
  witnessVersion: number | null;
  checksumValid: boolean;
  publicKeyRecoverableFromAddressAlone: boolean;
  taprootPoint: AffinePoint | null;
  mathematicalNote: string;
}

export function decodeBitcoinAddress(rawAddr: string): DecodedAddressInfo {
  const addr = rawAddr.trim();
  if (!addr) throw new Error('Введіть Bitcoin-адресу.');

  const lower = addr.toLowerCase();
  if (lower.startsWith('bc1') || lower.startsWith('tb1')) {
    const { hrp, witver, program, spec } = bech32Decode(addr);
    const network = hrp === 'bc' ? 'mainnet' : 'testnet';
    const payloadHex = bytesToHex(program);

    if (witver === 0 && program.length === 20) {
      return {
        address: addr,
        network,
        type: 'P2WPKH',
        encoding: 'Bech32',
        payloadHex,
        witnessVersion: 0,
        checksumValid: true,
        publicKeyRecoverableFromAddressAlone: false,
        taprootPoint: null,
        mathematicalNote:
          'P2WPKH кодує 20-байтовий Hash160 = RIPEMD160(SHA256(K)). Через односторонню хеш-функцію координати точки Q на кривій secp256k1 не можуть бути відновлені лише з адреси — необхідний розкритий публічний ключ K.',
      };
    }
    if (witver === 0 && program.length === 32) {
      return {
        address: addr,
        network,
        type: 'P2WSH',
        encoding: 'Bech32',
        payloadHex,
        witnessVersion: 0,
        checksumValid: true,
        publicKeyRecoverableFromAddressAlone: false,
        taprootPoint: null,
        mathematicalNote:
          'P2WSH кодує 32-байтовий SHA256(witnessScript). Прямий екстракт точки secp256k1 з хешу скрипта неможливий без witness-даних.',
      };
    }
    if (witver === 1 && program.length === 32) {
      const x = BigInt('0x' + payloadHex);
      let taprootPoint: AffinePoint | null = null;
      if (x < SECP256K1_P) {
        const yRoot = modSqrtSecp256k1(mod(x * x * x + SECP256K1_B, SECP256K1_P));
        if (yRoot !== null) {
          const y = (yRoot & 1n) === 0n ? yRoot : SECP256K1_P - yRoot;
          taprootPoint = { x, y, infinity: false };
        }
      }
      return {
        address: addr,
        network,
        type: 'P2TR',
        encoding: spec === 'bech32m' ? 'Bech32m' : 'Bech32',
        payloadHex,
        witnessVersion: 1,
        checksumValid: true,
        publicKeyRecoverableFromAddressAlone: taprootPoint !== null,
        taprootPoint,
        mathematicalNote:
          'Taproot (P2TR, BIP341) безпосередньо кодує 32-байтну x-only координату модифікованого ключа Q = P + H_taptweak(P)G на кривій secp256k1 (парна координата Y).',
      };
    }
    throw new Error(`Непідтримувана довжина witness-програми (${program.length} байт) для v${witver}.`);
  }

  const { version, payload } = base58CheckDecode(addr);
  if (payload.length !== 20) {
    throw new Error(`Невірна довжина payload Base58Check (${payload.length} байт).`);
  }
  const payloadHex = bytesToHex(payload);

  if (version === 0x00 || version === 0x6f) {
    return {
      address: addr,
      network: version === 0x00 ? 'mainnet' : 'testnet',
      type: 'P2PKH',
      encoding: 'Base58Check',
      payloadHex,
      witnessVersion: null,
      checksumValid: true,
      publicKeyRecoverableFromAddressAlone: false,
      taprootPoint: null,
      mathematicalNote:
        'P2PKH кодує 20-байтовий Hash160 = RIPEMD160(SHA256(K)). Без розкритого публічного ключа (наприклад, із scriptSig витраченої транзакції) координати (X, Y) на secp256k1 є криптографічно прихованими.',
    };
  }
  if (version === 0x05 || version === 0xc4) {
    return {
      address: addr,
      network: version === 0x05 ? 'mainnet' : 'testnet',
      type: 'P2SH',
      encoding: 'Base58Check',
      payloadHex,
      witnessVersion: null,
      checksumValid: true,
      publicKeyRecoverableFromAddressAlone: false,
      taprootPoint: null,
      mathematicalNote:
        'P2SH кодує RIPEMD160(SHA256(redeemScript)). Точка secp256k1 може бути вилучена лише після надання redeemScript та публічного ключа.',
    };
  }
  throw new Error(`Невідомий версійний байт Base58Check: 0x${version.toString(16)}`);
}
