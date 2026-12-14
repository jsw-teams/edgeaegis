/** Internal SecLang strings represent octets, including NUL and invalid UTF-8. */
const encoder = new TextEncoder();
const asciiDecoder = new TextDecoder();
export function utf8Bytes(value) {
    // ASCII already has exactly the required octets, including embedded NUL.
    if (!/[^\x00-\x7f]/.test(value))
        return value;
    return fromOctets(encoder.encode(value));
}
export function fromOctets(bytes) {
    let ascii = true;
    for (let i = 0; i < bytes.length; i++) {
        if (bytes[i] > 0x7f) {
            ascii = false;
            break;
        }
    }
    if (ascii)
        return asciiDecoder.decode(bytes);
    let result = "";
    for (let i = 0; i < bytes.length; i += 8192)
        result += String.fromCharCode(...bytes.subarray(i, i + 8192));
    return result;
}
export function octets(value) {
    const result = new Uint8Array(value.length);
    for (let i = 0; i < value.length; i++) {
        const code = value.charCodeAt(i);
        if (code > 255)
            throw new Error("SecLang byte string contains a non-byte character");
        result[i] = code;
    }
    return result;
}
export function asciiLower(value) {
    if (!/[A-Z]/.test(value))
        return value;
    return /[^\x00-\x7f]/.test(value)
        ? value.replace(/[A-Z]+/g, (part) => part.toLowerCase())
        : value.toLowerCase();
}
export function formEntries(value, binary = false) {
    if (!value)
        return [];
    const text = binary ? value : utf8Bytes(value);
    const decode = (part) => /[%+]/.test(part)
        ? part.replace(/%([\da-f]{2})|\+/gi, (all, hex) => hex ? String.fromCharCode(Number.parseInt(hex, 16)) : all === "+" ? " " : all)
        : part;
    const separator = text.indexOf("&");
    if (separator < 0) {
        const equals = text.indexOf("=");
        return [
            [decode(equals < 0 ? text : text.slice(0, equals)), decode(equals < 0 ? "" : text.slice(equals + 1))],
        ];
    }
    const entries = [];
    let start = 0;
    for (let end = 0; end <= text.length; end++) {
        if (end !== text.length && text.charCodeAt(end) !== 38)
            continue;
        if (end > start) {
            const equals = text.indexOf("=", start);
            const hasEquals = equals >= 0 && equals < end;
            entries.push([
                decode(hasEquals ? text.slice(start, equals) : text.slice(start, end)),
                decode(hasEquals ? text.slice(equals + 1, end) : ""),
            ]);
        }
        start = end + 1;
    }
    return entries;
}
