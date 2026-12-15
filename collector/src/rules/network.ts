import { isIP } from "node:net";

const INTERNAL_NAMES = new Set(["localhost", "localhost.localdomain", "ip6-localhost", "metadata.google.internal"]);

function ipv4ToInt(address: string): number {
  return address.split(".").reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0;
}

const IPV4_INTERNAL: [string, number][] = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
];

function isInternalIPv4(address: string): boolean {
  const value = ipv4ToInt(address);
  return IPV4_INTERNAL.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (value & mask) === (ipv4ToInt(base) & mask);
  });
}

function isInternalIPv6(address: string): boolean {
  const a = address.toLowerCase();
  if (a === "::1" || a === "::") return true;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (mapped?.[1]) return isInternalIPv4(mapped[1]);
  return /^f[cd][0-9a-f]{2}:/.test(a) || /^fe[89ab][0-9a-f]:/.test(a);
}

/**
 * True when ``host`` designates the machine itself or a private network.
 * The WHATWG URL parser already normalises tricks such as ``2130706433``,
 * ``0x7f.1`` or ``user@127.0.0.1`` to a dotted IPv4 address.
 */
export function isInternalHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (INTERNAL_NAMES.has(h) || h.endsWith(".localhost") || h.endsWith(".internal") || h.endsWith(".local")) {
    return true;
  }
  const version = isIP(h);
  if (version === 4) return isInternalIPv4(h);
  if (version === 6) return isInternalIPv6(h);
  return !h.includes(".");
}

export function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}
