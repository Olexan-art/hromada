// hromada: a QR code of an invite, drawn in the terminal (`hromada invite --qr`). A small encoder of its own - byte mode,
// error correction L or M, versions 1-40 - so the package keeps its three dependencies. It follows the QR standard
// (ISO/IEC 18004) as Project Nayuki's reference implementation lays it out; test/qr.test.ts checks every module against
// another implementation.

type Ecl = "L" | "M";
const ECC_PER_BLOCK: Record<Ecl, number[]> = {
  L: [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
  M: [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
};
const NUM_BLOCKS: Record<Ecl, number[]> = {
  L: [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
  M: [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
};
const FORMAT_BITS: Record<Ecl, number> = { L: 1, M: 0 };

const rawModules = (ver: number) => {
  let r = (16 * ver + 128) * ver + 64;
  if (ver >= 2) { const n = Math.floor(ver / 7) + 2; r -= (25 * n - 10) * n - 55; if (ver >= 7) r -= 36; }
  return r;
};
const dataCodewords = (ver: number, ecl: Ecl) => Math.floor(rawModules(ver) / 8) - ECC_PER_BLOCK[ecl][ver]! * NUM_BLOCKS[ecl][ver]!;

// Reed-Solomon over GF(2^8) with the polynomial 0x11D
function gfMul(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11d); z ^= ((y >>> i) & 1) * x; }
  return z & 0xff;
}
function rsDivisor(degree: number): number[] {
  const r = new Array<number>(degree).fill(0); r[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < r.length; j++) { r[j] = gfMul(r[j]!, root); if (j + 1 < r.length) r[j]! ^= r[j + 1]!; }
    root = gfMul(root, 0x02);
  }
  return r;
}
function rsRemainder(data: number[], div: number[]): number[] {
  const r = new Array<number>(div.length).fill(0);
  for (const b of data) {
    const f = b ^ r.shift()!; r.push(0);
    for (let i = 0; i < div.length; i++) r[i]! ^= gfMul(div[i]!, f);
  }
  return r;
}

export interface Qr { version: number; size: number; mask: number; modules: boolean[][] }

/** Encodes `text` (UTF-8, byte mode) in the smallest version that holds it. `mask` forces one (tests); otherwise the best by the standard's penalty rules. */
export function encodeQr(text: string, o: { ecl?: Ecl; mask?: number; minVersion?: number } = {}): Qr {
  const ecl = o.ecl ?? "L", bytes = [...Buffer.from(text, "utf8")];
  let ver = o.minVersion ?? 1;
  for (; ; ver++) {
    if (ver > 40) throw new RangeError("too long for a QR code");
    const bits = 4 + (ver < 10 ? 8 : 16) + bytes.length * 8;
    if (bits <= dataCodewords(ver, ecl) * 8) break;
  }
  // the bit stream: mode 0100 (bytes), the count, the bytes, a terminator, padding
  const bb: number[] = [];
  const put = (v: number, n: number) => { for (let i = n - 1; i >= 0; i--) bb.push((v >>> i) & 1); };
  put(4, 4); put(bytes.length, ver < 10 ? 8 : 16); for (const b of bytes) put(b, 8);
  const cap = dataCodewords(ver, ecl) * 8;
  put(0, Math.min(4, cap - bb.length)); put(0, (8 - (bb.length % 8)) % 8);
  for (let p = 0xec; bb.length < cap; p ^= 0xec ^ 0x11) put(p, 8);
  const data: number[] = [];
  for (let i = 0; i < bb.length; i += 8) { let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | bb[i + j]!; data.push(v); }

  // error correction, blocks interleaved
  const nBlocks = NUM_BLOCKS[ecl][ver]!, eccLen = ECC_PER_BLOCK[ecl][ver]!, raw = Math.floor(rawModules(ver) / 8);
  const nShort = nBlocks - (raw % nBlocks), shortLen = Math.floor(raw / nBlocks), div = rsDivisor(eccLen);
  const blocks: number[][] = [];
  for (let i = 0, k = 0; i < nBlocks; i++) {
    const dat = data.slice(k, k + shortLen - eccLen + (i < nShort ? 0 : 1)); k += dat.length;
    const ecc = rsRemainder(dat, div);
    if (i < nShort) dat.push(0);
    blocks.push(dat.concat(ecc));
  }
  const words: number[] = [];
  for (let i = 0; i < blocks[0]!.length; i++) for (let j = 0; j < blocks.length; j++) if (i !== shortLen - eccLen || j >= nShort) words.push(blocks[j]![i]!);

  // the function patterns
  const size = ver * 4 + 17;
  const mod = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const fn = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const set = (x: number, y: number, dark: boolean) => { mod[y]![x] = dark; fn[y]![x] = true; };
  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]] as const) {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy)), x = cx + dx, y = cy + dy;
      if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, d !== 2 && d !== 4);
    }
  }
  const align: number[] = [];
  if (ver > 1) {
    const n = Math.floor(ver / 7) + 2, step = Math.floor((ver * 8 + n * 3 + 5) / (n * 4 - 4)) * 2;
    for (let i = 0, pos = size - 7; i < n - 1; i++, pos -= step) align.unshift(pos);
    align.unshift(6);
  }
  for (let i = 0; i < align.length; i++) for (let j = 0; j < align.length; j++) {
    if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(align[i]! + dx, align[j]! + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }
  const format = (mask: number) => {
    const d = (FORMAT_BITS[ecl] << 3) | mask;
    let r = d; for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
    const bits = ((d << 10) | r) ^ 0x5412, bit = (i: number) => ((bits >>> i) & 1) !== 0;
    for (let i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    set(8, size - 8, true);
  };
  format(0);
  if (ver >= 7) {
    let r = ver; for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25);
    const bits = (ver << 12) | r;
    for (let i = 0; i < 18; i++) { const b = ((bits >>> i) & 1) !== 0, a = size - 11 + (i % 3), c = Math.floor(i / 3); set(a, c, b); set(c, a, b); }
  }

  // the codewords, in the zigzag
  let i = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let v = 0; v < size; v++) for (let j = 0; j < 2; j++) {
      const x = right - j, up = ((right + 1) & 2) === 0, y = up ? size - 1 - v : v;
      if (!fn[y]![x] && i < words.length * 8) { mod[y]![x] = ((words[i >>> 3]! >>> (7 - (i & 7))) & 1) !== 0; i++; }
    }
  }

  const masked = (m: number) => {
    const out = mod.map((row) => row.slice());
    for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
      if (fn[y]![x]) continue;
      const inv = [(x + y) % 2 === 0, y % 2 === 0, x % 3 === 0, (x + y) % 3 === 0, (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, ((x * y) % 2) + ((x * y) % 3) === 0, (((x * y) % 2) + ((x * y) % 3)) % 2 === 0, (((x + y) % 2) + ((x * y) % 3)) % 2 === 0][m]!;
      if (inv) out[y]![x] = !out[y]![x];
    }
    return out;
  };
  const withFormat = (m: number) => { format(m); const out = masked(m); for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (fn[y]![x]) out[y]![x] = mod[y]![x]!; return out; };
  if (o.mask !== undefined) return { version: ver, size, mask: o.mask, modules: withFormat(o.mask) };
  let best = 0, bestScore = Infinity, bestMods: boolean[][] = [];
  for (let m = 0; m < 8; m++) { const ms = withFormat(m), s = penalty(ms); if (s < bestScore) { best = m; bestScore = s; bestMods = ms; } }
  return { version: ver, size, mask: best, modules: bestMods };
}

/** The standard's penalty (rules 1, 2 and 4, and rule 3 as finder-like runs): lower is easier to scan. */
function penalty(m: boolean[][]): number {
  const n = m.length; let s = 0, dark = 0;
  const lines = (get: (a: number, b: number) => boolean) => {
    for (let a = 0; a < n; a++) {
      let run = 1;
      for (let b = 1; b <= n; b++) {
        if (b < n && get(a, b) === get(a, b - 1)) { run++; continue; }
        if (run >= 5) s += run - 2;
        run = 1;
      }
      for (let b = 0; b + 7 <= n; b++) {
        const p = [1, 0, 1, 1, 1, 0, 1].every((v, k) => get(a, b + k) === (v === 1));
        if (p && ((b >= 4 && [0, 1, 2, 3].every((k) => !get(a, b - 1 - k))) || (b + 11 <= n && [0, 1, 2, 3].every((k) => !get(a, b + 7 + k))))) s += 40;
      }
    }
  };
  lines((a, b) => m[a]![b]!); lines((a, b) => m[b]![a]!);
  for (let y = 0; y + 1 < n; y++) for (let x = 0; x + 1 < n; x++) { const c = m[y]![x]; if (m[y]![x + 1] === c && m[y + 1]![x] === c && m[y + 1]![x + 1] === c) s += 3; }
  for (const row of m) for (const c of row) if (c) dark++;
  s += Math.floor(Math.abs(dark * 20 - n * n * 10) / (n * n)) * 10;
  return s;
}

/**
 * The code for a terminal: two rows of modules per line (half blocks), white on black set explicitly so it scans in
 * dark and light terminals alike, with the standard's quiet zone of 4 modules.
 */
export function renderQr(text: string, o: { ecl?: Ecl } = {}): string {
  const q = encodeQr(text, o), Z = 4, n = q.size + Z * 2;
  const light = (x: number, y: number) => { const xx = x - Z, yy = y - Z; return xx < 0 || yy < 0 || xx >= q.size || yy >= q.size || !q.modules[yy]![xx]; };
  const out: string[] = [];
  for (let y = 0; y < n; y += 2) {
    let line = "\x1b[97;40m";
    for (let x = 0; x < n; x++) {
      const top = light(x, y), bottom = y + 1 < n ? light(x, y + 1) : true;
      line += top && bottom ? "█" : top ? "▀" : bottom ? "▄" : " ";
    }
    out.push(line + "\x1b[0m");
  }
  return out.join("\n");
}
