import { sha1 } from "./sha1.js";
import { asciiLower, octets } from "./bytes.js";
import { defaultUnicodeMap } from "./unicode.js";
const whitespace = /[\t\n\v\f\r ]/g;
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true });
const invalidBase64Input = /[^A-Za-z0-9+\/=\t\n\f\r ]/;
const base64Whitespace = /[\t\n\f\r ]/;
const byte = (n) => String.fromCharCode(n & 255);
const unicodeByte = (n) => byte(n >= 0xff01 && n <= 0xff5e ? n - 0xfee0 : n);
const escapes = {
    a: "\x07",
    b: "\b",
    f: "\f",
    n: "\n",
    r: "\r",
    t: "\t",
    v: "\v",
};
export function urlDecode(value, unicode = false, mapping = defaultUnicodeMap) {
    if (!value.includes("%") && !value.includes("+"))
        return value;
    const pattern = unicode ? /%u([\da-f]{4})|%([\da-f]{2})|\+/gi : /%([\da-f]{2})|\+/gi;
    return value.replace(pattern, (...args) => {
        const text = args[0];
        if (text === "+")
            return " ";
        if (unicode)
            return args[1]
                ? byte(mapping.get(Number.parseInt(args[1], 16)) ??
                    unicodeByte(Number.parseInt(args[1], 16)).charCodeAt(0))
                : byte(Number.parseInt(args[2], 16));
        return byte(Number.parseInt(args[1], 16));
    });
}
function normalizePath(value) {
    if (!value.includes("/"))
        return value;
    const leading = value.startsWith("/");
    const trailing = value.endsWith("/") || value.endsWith("/.") || value.endsWith("/..");
    const parts = [];
    for (const part of value.split("/")) {
        if (!part || part === ".")
            continue;
        if (part === ".." && parts.length && parts.at(-1) !== "..")
            parts.pop();
        else if (part === ".." && leading)
            continue;
        else
            parts.push(part);
    }
    const path = `${leading ? "/" : ""}${parts.join("/")}`;
    return trailing && path && !path.endsWith("/") ? `${path}/` : path;
}
export const transformations = {
    none: (s) => s,
    lowercase: (s) => asciiLower(s),
    uppercase: (s) => {
        for (let i = 0; i < s.length; i++) {
            const c = s.charCodeAt(i);
            if (c >= 97 && c <= 122)
                return s.replace(/[a-z]+/g, (part) => part.toUpperCase());
        }
        return s;
    },
    trim: (s) => s.replace(/^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g, ""),
    trimleft: (s) => s.replace(/^[\t\n\v\f\r ]+/, ""),
    trimright: (s) => s.replace(/[\t\n\v\f\r ]+$/, ""),
    compresswhitespace: (s) => s.replace(/[\t\n\v\f\r ]+/g, " "),
    removewhitespace: (s) => s.replace(whitespace, ""),
    removenulls: (s) => (s.includes("\0") ? s.replace(/\0/g, "") : s),
    replacenulls: (s) => (s.includes("\0") ? s.replace(/\0/g, " ") : s),
    urldecode: (s) => urlDecode(s),
    urldecodeuni: (s) => urlDecode(s, true),
    urlencode: (s) => [...octets(s)]
        .map((n) => /[\w.*-]/.test(byte(n)) ? byte(n) : n === 32 ? "+" : `%${n.toString(16).padStart(2, "0")}`)
        .join(""),
    length: (s) => String(s.length),
    hexencode: (s) => [...s].map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join(""),
    hexdecode: (s) => s.replace(/[\da-f]{2}/gi, (n) => byte(Number.parseInt(n, 16))),
    base64encode: (s) => btoa(s),
    base64decode: (s) => {
        if (invalidBase64Input.test(s) || ((s.length & 3) === 1 && !base64Whitespace.test(s)))
            return s;
        try {
            return atob(s);
        }
        catch {
            return s;
        }
    },
    base64decodeext: (s) => {
        const firstPadding = s.indexOf("=");
        if (firstPadding >= 0) {
            let paddingCount = 0;
            for (let i = firstPadding; i < s.length; i++) {
                const code = s.charCodeAt(i);
                if (code === 61) {
                    if (++paddingCount > 2)
                        return s;
                }
                else if (isBase64Code(code))
                    return s;
            }
        }
        const normalized = s.replace(/[^\da-z+/=]/gi, "");
        if (normalized.length % 4 === 1)
            return s;
        try {
            return atob(normalized);
        }
        catch {
            return s;
        }
    },
    htmlentitydecode: (s) => s.includes("&")
        ? s.replace(/&#x([\da-f]+);?|&#(\d+);?|&(quot|amp|lt|gt|nbsp|apos);?/gi, (original, hex, decimal, name) => {
            if (hex || decimal)
                return byte(Number.parseInt(hex ?? decimal, hex ? 16 : 10));
            return ({ quot: '"', amp: "&", lt: "<", gt: ">", nbsp: "\xa0", apos: "'" }[name.toLowerCase()] ?? original);
        })
        : s,
    jsdecode: (s) => s.includes("\\")
        ? s.replace(/\\u([\da-f]{4})|\\x([\da-f]{2})|\\([0-3]?[0-7]{1,2})|\\([\s\S])/gi, (_all, uni, hex, octal, other) => uni
            ? unicodeByte(Number.parseInt(uni, 16))
            : hex
                ? byte(Number.parseInt(hex, 16))
                : octal
                    ? byte(Number.parseInt(octal, 8))
                    : (escapes[other] ?? other))
        : s,
    cssdecode: (s) => s.includes("\\")
        ? s.replace(/\\([\da-f]{1,6})(?:\r\n|[\t\n\f\r ])?|\\(?:\r\n|[\n\r\f])|\\([\s\S])/gi, (_all, hex, other) => (hex ? unicodeByte(Number.parseInt(hex, 16)) : (other ?? "")))
        : s,
    escapeseqdecode: (s) => s.includes("\\")
        ? s.replace(/\\x([\da-f]{2})|\\([0-3]?[0-7]{1,2})|\\([\s\S])/gi, (_all, hex, octal, other) => hex
            ? byte(Number.parseInt(hex, 16))
            : octal
                ? byte(Number.parseInt(octal, 8))
                : (escapes[other] ?? other))
        : s,
    normalizepath: normalizePath,
    normalisepath: normalizePath,
    normalizepathwin: (s) => {
        if (!s.includes("/") && !s.includes("\\"))
            return s;
        return normalizePath(s.includes("\\") ? s.replace(/\\/g, "/") : s);
    },
    normalisepathwin: (s) => {
        if (!s.includes("/") && !s.includes("\\"))
            return s;
        return normalizePath(s.includes("\\") ? s.replace(/\\/g, "/") : s);
    },
    cmdline: (s) => {
        if (!/[\\"'^,;\t\n\v\f\r ]/.test(s))
            return asciiLower(s);
        return s
            .replace(/[\\"'^]/g, "")
            .replace(/[,;]/g, " ")
            .replace(/[\t\n\v\f\r ]+/g, " ")
            .replace(/ *([/(])/g, "$1")
            .replace(/[A-Z]+/g, (part) => part.toLowerCase());
    },
    removecommentschar: (s) => s.includes("/*") || s.includes("*/") || s.includes("--") || s.includes("#")
        ? s.replace(/\/\*|\*\/|--|#/g, "")
        : s,
    replacecomments: (s) => (s.includes("/*") ? s.replace(/\/\*[\s\S]*?(?:\*\/|$)/g, " ") : s),
    removecomments: (s) => s.includes("/*") || s.includes("<!--") || s.includes("--") || s.includes("#")
        ? s.replace(/\/\*[\s\S]*?(?:\*\/|$)|<!--[\s\S]*?(?:-->|$)|--[^\r\n]*|#[^\r\n]*/g, "")
        : s,
    utf8tounicode: (s) => {
        if (!/[^\x00-\x7f]/.test(s))
            return s;
        const bytes = octets(s);
        let result = "";
        for (let i = 0; i < bytes.length; i++) {
            const lead = bytes[i];
            if (lead < 128) {
                result += s[i];
                continue;
            }
            const size = lead >= 0xc2 && lead <= 0xdf
                ? 2
                : lead >= 0xe0 && lead <= 0xef
                    ? 3
                    : lead >= 0xf0 && lead <= 0xf4
                        ? 4
                        : 0;
            try {
                if (!size || i + size > bytes.length)
                    throw new Error("Invalid UTF-8");
                const text = fatalUtf8Decoder.decode(bytes.subarray(i, i + size));
                result += `%u${text.codePointAt(0).toString(16).padStart(4, "0")}`;
                i += size - 1;
            }
            catch {
                result += s[i];
            }
        }
        return result;
    },
    sha1: (s) => String.fromCharCode(...sha1(octets(s))),
};
function isBase64Code(code) {
    return ((code >= 0x30 && code <= 0x39) ||
        (code >= 0x41 && code <= 0x5a) ||
        (code >= 0x61 && code <= 0x7a) ||
        code === 0x2b ||
        code === 0x2f);
}
export function transform(value, pipeline, unicodeMap = defaultUnicodeMap) {
    let result = value;
    for (const name of pipeline) {
        const fn = transformations[name];
        if (!fn)
            throw new Error(`Unsupported SecLang transformation: ${name}`);
        result = name === "urldecodeuni" ? urlDecode(result, true, unicodeMap) : fn(result);
        if (result.length > 2 * 1024 * 1024)
            throw new Error("Transformed input exceeds policy size limit");
    }
    return result;
}
