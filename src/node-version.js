export function isSupportedNodeVersion(version) {
  const [major, minor] = String(version).split(".").map((part) => Number.parseInt(part, 10));
  return Number.isInteger(major) && Number.isInteger(minor) &&
    (major > 20 || (major === 20 && minor >= 19));
}
