// Minimal IPv4 helpers for the address grid (IPv6 prefixes are shown as lists).
export function v4ToInt(s: string): number | null {
  const m = s.split(".");
  if (m.length !== 4) return null;
  let n = 0;
  for (const p of m) {
    const x = Number(p);
    if (!Number.isInteger(x) || x < 0 || x > 255) return null;
    n = n * 256 + x;
  }
  return n;
}
export function intToV4(n: number): string {
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}
export function parseCidr(c: string): { base: number; bits: number } | null {
  const [a, b] = c.split("/");
  const base = v4ToInt(a);
  const bits = Number(b);
  if (base === null || !Number.isInteger(bits)) return null;
  return { base, bits };
}
