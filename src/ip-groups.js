import { parseCidr as parseIpCidr, parseIp } from "./ip-address.js";

const MAX_GROUPS = 32;
const MAX_CIDRS = 512;

function makeNode() {
  return { children: [null, null], match: null };
}

function bitAt(bytes, index) {
  return (bytes[index >> 3] >> (7 - (index & 7))) & 1;
}

function insert(root, bytes, prefix, maxBits, match) {
  let node = root;
  for (let i = 0; i < prefix; i++) {
    const bit = bitAt(bytes, i);
    node.children[bit] ||= makeNode();
    node = node.children[bit];
  }
  node.match = match;
  return node;
}

function lookup(root, bytes, maxBits) {
  if (!root) return null;
  let node = root;
  let found = node.match;
  for (let i = 0; i < maxBits; i++) {
    node = node.children[bitAt(bytes, i)];
    if (!node) break;
    if (node.match) found = node.match;
  }
  return found;
}

function parseCidr(input, groupId) {
  if (typeof input !== "string" || !input.trim())
    throw new TypeError(`IP group ${groupId} contains an empty CIDR`);
  const value = input.trim();
  try {
    if (value.includes("/")) return parseIpCidr(value);
    const address = parseIp(value);
    return [address, address.kind() === "ipv4" ? 32 : 128];
  } catch {
    throw new TypeError(`IP group ${groupId} contains an invalid IP address or CIDR: ${value}`);
  }
}

/**
 * Compile static IP groups into bounded IPv4/IPv6 prefix tries. Matching is
 * O(32) for IPv4 or O(128) for IPv6 and needs no per-request list allocation.
 * A block match always wins over an allow match.
 */
export function compileIpGroups(groups = []) {
  if (!Array.isArray(groups)) throw new TypeError("ipGroups must be an array");
  if (groups.length > MAX_GROUPS) throw new RangeError(`ipGroups may contain at most ${MAX_GROUPS} groups`);

  const tries = {
    block4: null,
    block6: null,
    allow4: null,
    allow6: null
  };
  const ids = new Set();
  const seen = new Map();
  let cidrCount = 0;

  for (const group of groups) {
    if (!group || typeof group !== "object" || Array.isArray(group))
      throw new TypeError("Each ipGroups entry must be an object");
    const id = String(group.id || "");
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id))
      throw new TypeError("IP group id must be 1-64 letters, numbers, dots, underscores, or hyphens");
    if (ids.has(id)) throw new TypeError(`Duplicate IP group id: ${id}`);
    ids.add(id);

    const action = group.action;
    if (action !== "block" && action !== "allow")
      throw new TypeError(`IP group ${id} action must be "block" or "allow"`);
    if (!Array.isArray(group.cidrs)) throw new TypeError(`IP group ${id} cidrs must be an array`);

    for (const rawCidr of group.cidrs) {
      cidrCount++;
      if (cidrCount > MAX_CIDRS) throw new RangeError(`ipGroups may contain at most ${MAX_CIDRS} CIDRs`);
      let [address, prefix] = parseCidr(rawCidr, id);
      if (address.kind() === "ipv6" && address.isIPv4MappedAddress() && prefix >= 96) {
        address = address.toIPv4Address();
        prefix -= 96;
      }

      const family = address.kind() === "ipv4" ? 4 : 6;
      const maxBits = family === 4 ? 32 : 128;
      const bytes = address.toByteArray();
      const key = `${action}:${family}:${bytes.join(".")}/${prefix}`;
      const previousId = seen.get(key);
      if (previousId && previousId !== id)
        throw new TypeError(`Duplicate ${action} CIDR belongs to both ${previousId} and ${id}`);
      if (previousId === id) continue;
      seen.set(key, id);

      const trieKey = `${action}${family}`;
      tries[trieKey] ||= makeNode();
      insert(tries[trieKey], bytes, prefix, maxBits, { id, action });
    }
  }

  if (cidrCount === 0) {
    return Object.freeze({
      groupCount: ids.size,
      cidrCount,
      match: () => null
    });
  }

  return Object.freeze({
    groupCount: ids.size,
    cidrCount,
    match(clientIp) {
      if (typeof clientIp !== "string" || !clientIp) return null;
      let address;
      try {
        address = parseIp(clientIp.trim());
      } catch {
        return null;
      }

      let block = null;
      let allow = null;
      if (address.kind() === "ipv4") {
        block = lookup(tries.block4, address.toByteArray(), 32);
        allow = lookup(tries.allow4, address.toByteArray(), 32);
      } else {
        const bytes = address.toByteArray();
        block = lookup(tries.block6, bytes, 128);
        allow = lookup(tries.allow6, bytes, 128);
        if (address.isIPv4MappedAddress()) {
          const ipv4 = address.toIPv4Address().toByteArray();
          block ||= lookup(tries.block4, ipv4, 32);
          allow ||= lookup(tries.allow4, ipv4, 32);
        }
      }
      return block || allow;
    }
  });
}
