const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_GROUP = /^[0-9a-f]{1,4}$/i;

function ipv4Bytes(value) {
  const match = IPV4.exec(value);
  if (!match) throw new TypeError("Invalid IPv4 address");
  const bytes = match.slice(1).map(Number);
  if (bytes.some((part, index) => part > 255 || String(part) !== match[index + 1]))
    throw new TypeError("Invalid IPv4 address");
  return Uint8Array.from(bytes);
}

function parseIpv6(value) {
  if (value.includes("%")) throw new TypeError("IPv6 zone identifiers are not supported");
  let input = value.toLowerCase();
  if (input.includes(".")) {
    const separator = input.lastIndexOf(":");
    if (separator < 0) throw new TypeError("Invalid embedded IPv4 address");
    const v4 = ipv4Bytes(input.slice(separator + 1));
    const first = ((v4[0] << 8) | v4[1]).toString(16);
    const second = ((v4[2] << 8) | v4[3]).toString(16);
    input = `${input.slice(0, separator)}:${first}:${second}`;
  }
  if ((input.match(/::/g) ?? []).length > 1) throw new TypeError("Invalid IPv6 compression");
  const compressed = input.includes("::");
  const [leftText, rightText = ""] = compressed ? input.split("::") : [input, ""];
  const left = leftText ? leftText.split(":") : [];
  const right = rightText ? rightText.split(":") : [];
  const groups = [...left, ...Array(compressed ? 8 - left.length - right.length : 0).fill("0"), ...right];
  if (groups.length !== 8 || groups.some((group) => !IPV6_GROUP.test(group)))
    throw new TypeError("Invalid IPv6 address");
  if (compressed && left.length + right.length >= 8) throw new TypeError("Invalid IPv6 compression");
  const bytes = new Uint8Array(16);
  groups.forEach((group, index) => {
    const number = Number.parseInt(group, 16);
    bytes[index * 2] = number >> 8;
    bytes[index * 2 + 1] = number & 255;
  });
  return bytes;
}

function ipv6String(bytes) {
  const groups = Array.from({ length: 8 }, (_, index) => (bytes[index * 2] << 8) | bytes[index * 2 + 1]);
  let bestStart = -1;
  let bestLength = 1;
  for (let index = 0; index < groups.length;) {
    if (groups[index] !== 0) { index++; continue; }
    let end = index;
    while (end < groups.length && groups[end] === 0) end++;
    if (end - index > bestLength) { bestStart = index; bestLength = end - index; }
    index = end;
  }
  if (bestStart < 0) return groups.map((group) => group.toString(16)).join(":");
  const before = groups.slice(0, bestStart).map((group) => group.toString(16)).join(":");
  const after = groups.slice(bestStart + bestLength).map((group) => group.toString(16)).join(":");
  return `${before}::${after}`;
}

export function parseIp(value) {
  if (typeof value !== "string" || !value || value.length > 64 || value.trim() !== value)
    throw new TypeError("Invalid IP address");
  const bytes = value.includes(":") ? parseIpv6(value) : ipv4Bytes(value);
  const family = bytes.length === 4 ? 4 : 6;
  return Object.freeze({
    family,
    bytes,
    kind: () => family === 4 ? "ipv4" : "ipv6",
    toByteArray: () => [...bytes],
    toString: () => family === 4 ? [...bytes].join(".") : ipv6String(bytes),
    isIPv4MappedAddress: () => family === 6 && bytes.slice(0, 10).every((part) => part === 0) && bytes[10] === 255 && bytes[11] === 255,
    toIPv4Address: () => {
      if (family !== 6 || !bytes.slice(0, 10).every((part) => part === 0) || bytes[10] !== 255 || bytes[11] !== 255)
        throw new TypeError("Address is not IPv4-mapped IPv6");
      return parseIp([...bytes.slice(12)].join("."));
    },
    match: (network, prefix) => isIpInCidr({ family, bytes }, network, prefix),
  });
}

export function parseCidr(value) {
  if (typeof value !== "string" || (value.match(/\//g) ?? []).length > 1)
    throw new TypeError("Invalid IP CIDR");
  const separator = value.indexOf("/");
  const address = parseIp(separator < 0 ? value : value.slice(0, separator));
  const max = address.family === 4 ? 32 : 128;
  const rawPrefix = separator < 0 ? String(max) : value.slice(separator + 1);
  if (!/^\d{1,3}$/.test(rawPrefix)) throw new TypeError("Invalid IP prefix");
  const prefix = Number(rawPrefix);
  if (prefix > max) throw new TypeError("Invalid IP prefix");
  return [address, prefix];
}

export function isIpInCidr(address, network, prefix) {
  if (!address || !network || address.family !== network.family || !Number.isInteger(prefix) || prefix < 0 || prefix > address.bytes.length * 8)
    return false;
  const fullBytes = Math.floor(prefix / 8);
  for (let index = 0; index < fullBytes; index++) if (address.bytes[index] !== network.bytes[index]) return false;
  const remaining = prefix % 8;
  if (!remaining) return true;
  const mask = (0xff << (8 - remaining)) & 0xff;
  return (address.bytes[fullBytes] & mask) === (network.bytes[fullBytes] & mask);
}
