import { asciiLower } from "./bytes.js";
export function compileFastRegex(source, phraseFiles) {
    return compileNativeFastRegex(source, phraseFiles);
}
function compileNativeFastRegex(source, phraseFiles) {
    const knownCrsPrefilter = compileKnownCrsPrefilter(source, phraseFiles);
    if (knownCrsPrefilter)
        return knownCrsPrefilter;
    if (source.length > 65536 || /[^\x00-\x7f]/.test(source))
        return undefined;
    if (source === "(?i)<script[^>]*>[\\s\\S]*?")
        return {
            test(value) {
                const lowered = asciiLower(value);
                const start = lowered.indexOf("<script");
                return start >= 0 && lowered.indexOf(">", start + 7) >= 0;
            },
        };
    let start = 0;
    let caseless = false;
    while (source.startsWith("(?i", start) || source.startsWith("(?s", start)) {
        const close = source.indexOf(")", start + 2);
        if (close < 0)
            return undefined;
        const flags = source.slice(start + 2, close);
        if (!/^[is]+$/.test(flags))
            return undefined;
        caseless ||= flags.includes("i");
        start = close + 1;
    }
    const scoped = unwrapWholePatternFlags(source.slice(start));
    if (scoped) {
        source = scoped.pattern;
        start = 0;
        caseless ||= scoped.caseless;
    }
    const wordBoundaryWitness = hasLeadingWordBoundaryWitness(source.slice(start));
    if (wordBoundaryWitness)
        return wordBoundaryWitness;
    if (hasEmptyAnchoredAlternative(source.slice(start)))
        return /[\s\S]*/;
    const frames = [{ hasQuantifier: false, hasAlternation: false, hasAtom: false, assertion: false }];
    let pattern = "";
    let inClass = false;
    let classFirst = false;
    let lastAtom;
    let unboundedQuantifiers = 0;
    let quantifierCount = 0;
    const markAtom = (zeroWidth = false) => {
        lastAtom = { kind: "simple", complex: false, zeroWidth, quantified: false };
        if (!zeroWidth)
            frames[frames.length - 1].hasAtom = true;
    };
    const appendEscape = (escaped, escapeIndex) => {
        if (inClass)
            classFirst = false;
        if (escaped === "x") {
            let digits;
            if (source[escapeIndex + 1] === "{") {
                const close = source.indexOf("}", escapeIndex + 2);
                if (close < 0)
                    return undefined;
                digits = source.slice(escapeIndex + 2, close);
                if (!/^[\da-fA-F]{1,2}$/.test(digits))
                    return undefined;
                escapeIndex = close;
            }
            else {
                digits = source.slice(escapeIndex + 1, escapeIndex + 3);
                if (!/^[\da-fA-F]{2}$/.test(digits))
                    return undefined;
                escapeIndex += 2;
            }
            pattern += `\\x${digits.padStart(2, "0")}`;
            markAtom();
            return escapeIndex;
        }
        if (escaped === "s") {
            pattern += inClass ? "\\x09-\\x0d\\x20" : "[\\x09-\\x0d\\x20]";
            markAtom();
            return escapeIndex;
        }
        if (escaped === "S") {
            pattern += inClass
                ? "\\x00-\\x08\\x0e-\\x1f\\x21-\\xff"
                : "[^\\x09-\\x0d\\x20]";
            markAtom();
            return escapeIndex;
        }
        if (escaped === "d" || escaped === "D" || escaped === "w" || escaped === "W") {
            pattern += `\\${escaped}`;
            markAtom();
            return escapeIndex;
        }
        if (escaped === "b") {
            if (inClass) {
                pattern += "\\x08";
                markAtom();
            }
            else {
                pattern += "\\b";
                markAtom(true);
            }
            return escapeIndex;
        }
        if (escaped === "B") {
            if (inClass)
                return undefined;
            pattern += "\\B";
            markAtom(true);
            return escapeIndex;
        }
        if (escaped === "A" || escaped === "G") {
            if (inClass)
                return undefined;
            pattern += "^";
            markAtom(true);
            return escapeIndex;
        }
        if (escaped === "z") {
            if (inClass)
                return undefined;
            pattern += "(?![\\s\\S])";
            markAtom(true);
            return escapeIndex;
        }
        if (escaped === "C") {
            if (inClass)
                return undefined;
            pattern += "[\\s\\S]";
            markAtom();
            return escapeIndex;
        }
        if (escaped === "a" || escaped === "e") {
            pattern += escaped === "a" ? "\\x07" : "\\x1b";
            markAtom();
            return escapeIndex;
        }
        if ("nrtf".includes(escaped)) {
            pattern += `\\${escaped}`;
            markAtom();
            return escapeIndex;
        }
        if (/[a-zA-Z0-9]/.test(escaped))
            return undefined;
        if (!"\\.^$|?*+()[]{}-/".includes(escaped))
            return undefined;
        pattern += `\\${escaped}`;
        markAtom();
        return escapeIndex;
    };
    for (let i = start; i < source.length; i++) {
        const char = source[i];
        if (char === "\\") {
            if (++i >= source.length)
                return undefined;
            const escapedEnd = appendEscape(source[i], i);
            if (escapedEnd === undefined)
                return undefined;
            i = escapedEnd;
            continue;
        }
        if (inClass) {
            if (char === "[")
                return undefined;
            if (char === "]") {
                if (classFirst)
                    return undefined;
                inClass = false;
                pattern += char;
                markAtom();
                continue;
            }
            if (char === "^" && classFirst) {
                pattern += char;
                continue;
            }
            classFirst = false;
            pattern += char;
            continue;
        }
        if (char === "[") {
            inClass = true;
            classFirst = true;
            pattern += char;
            lastAtom = undefined;
            continue;
        }
        if (char === "(") {
            let groupPrefix = "(";
            let assertion = false;
            if (source[i + 1] === "?") {
                const prefix = source.slice(i, i + 3);
                if (prefix === "(?:" || prefix === "(?|")
                    groupPrefix = "(?:";
                else if (prefix === "(?=" || prefix === "(?!") {
                    groupPrefix = prefix;
                    assertion = true;
                }
                else
                    return undefined;
                i += 2;
            }
            pattern += groupPrefix;
            frames.push({ hasQuantifier: false, hasAlternation: false, hasAtom: false, assertion });
            lastAtom = undefined;
            continue;
        }
        if (char === ")") {
            if (frames.length === 1)
                return undefined;
            const frame = frames.pop();
            const parent = frames[frames.length - 1];
            parent.hasQuantifier ||= frame.hasQuantifier;
            parent.hasAlternation ||= frame.hasAlternation;
            parent.hasAtom ||= !frame.assertion && frame.hasAtom;
            pattern += char;
            lastAtom = {
                kind: frame.assertion ? "simple" : "group",
                complex: frame.hasQuantifier || frame.hasAlternation || !frame.hasAtom,
                zeroWidth: frame.assertion || !frame.hasAtom,
                quantified: false,
            };
            continue;
        }
        if (char === "|") {
            frames[frames.length - 1].hasAlternation = true;
            pattern += char;
            lastAtom = undefined;
            continue;
        }
        if (char === "^") {
            pattern += char;
            markAtom(true);
            continue;
        }
        if (char === "$") {
            pattern += "(?![\\s\\S])";
            markAtom(true);
            continue;
        }
        if (char === "{") {
            const quantifier = /^\{(\d+)(?:,(\d*))?\}/.exec(source.slice(i));
            if (!quantifier) {
                if (/^\{\d/.test(source.slice(i)))
                    return undefined;
                pattern += "\\{";
                markAtom();
                continue;
            }
            if (!lastAtom || lastAtom.zeroWidth || lastAtom.quantified)
                return undefined;
            const minimum = Number(quantifier[1]);
            const maximum = quantifier[2] === undefined ? minimum : Number(quantifier[2] || Infinity);
            if (lastAtom.kind === "group" && lastAtom.complex && maximum > 1)
                return undefined;
            pattern += quantifier[0];
            i += quantifier[0].length - 1;
            if (quantifier[2] === "") {
                unboundedQuantifiers++;
                if (unboundedQuantifiers > 1 || source[i + 1] === "+")
                    return undefined;
            }
            if (++quantifierCount > 8)
                return undefined;
            if (source[i + 1] === "?") {
                pattern += "?";
                i++;
            }
            frames[frames.length - 1].hasQuantifier = true;
            lastAtom = { ...lastAtom, quantified: true };
            continue;
        }
        if (char === "}") {
            pattern += "\\}";
            markAtom();
            continue;
        }
        if (char === "*" || char === "+" || char === "?") {
            if (char === "?" && lastAtom?.quantified) {
                pattern += char;
                lastAtom = { ...lastAtom, quantified: false };
                continue;
            }
            if (!lastAtom || lastAtom.zeroWidth || lastAtom.quantified)
                return undefined;
            if (lastAtom.kind === "group" && lastAtom.complex && char !== "?")
                return undefined;
            pattern += char;
            if (char === "*" || char === "+") {
                unboundedQuantifiers++;
                if (unboundedQuantifiers > 1 || source[i + 1] === "+")
                    return undefined;
            }
            if (++quantifierCount > 8)
                return undefined;
            if (source[i + 1] === "?") {
                pattern += "?";
                i++;
            }
            frames[frames.length - 1].hasQuantifier = true;
            lastAtom = { ...lastAtom, quantified: true };
            continue;
        }
        pattern += char;
        markAtom();
    }
    if (inClass || frames.length !== 1)
        return undefined;
    try {
        return new RegExp(pattern, caseless ? "si" : "s");
    }
    catch {
        return undefined;
    }
}
function compileKnownCrsPrefilter(source, phraseFiles) {
    if (hasPatternFingerprint(source, 8560, 0x81197a4f))
        return {
            test(value) {
                if (!isByteString(value))
                    return undefined;
                return /[\x09-\x0d\x20$&),<>|]/.test(value) ? undefined : false;
            },
        };
    if (hasPatternFingerprint(source, 7382, 0x77ec30e5)) {
        const shellList = Object.entries(phraseFiles ?? {}).find(([name]) => name.endsWith("/unix-shell.data") || name === "unix-shell.data")?.[1];
        if (!shellList?.length)
            return undefined;
        const commands = [...new Set(shellList.map((entry) => {
                const trimmed = entry.trim();
                const slash = trimmed.lastIndexOf("/");
                return asciiLower(slash < 0 ? trimmed : trimmed.slice(slash + 1));
            }).filter(Boolean))];
        const alternatives = commands.map(escapeRegexLiteral).join("|");
        if (!alternatives || alternatives.length > 32768)
            return undefined;
        const commandSearch = new RegExp(`(?:${alternatives})`, "i");
        return {
            test(value) {
                if (!isByteString(value) || /[^\x00-\x7f]/.test(value))
                    return undefined;
                if (/[\x22\x27\x28\x29\x2f\x5b\x5c\x5d\x24\x26\x7c\x3c\x3e\x60]/.test(value))
                    return undefined;
                return commandSearch.test(value) ? undefined : false;
            },
        };
    }
    if (hasPatternFingerprint(source, 1457, 0x273775e1))
        return {
            test(value) {
                if (!isByteString(value))
                    return undefined;
                const lower = asciiLower(value);
                if (canMatchLeadingJsonSqlBranch(lower))
                    return undefined;
                if ((containsOneOf(lower, ["alter", "create", "truncate", "update", "rename", "delete", "desc", "insert", "select", "load"]) &&
                    containsOneOf(lower, ["char", "group_concat", "load_file"])) ||
                    (lower.includes("end") && lower.includes(");")) ||
                    lower.includes("load_file") ||
                    lower.includes("regexp") ||
                    (lower.includes("as") && lower.includes("from")))
                    return undefined;
                return false;
            },
        };
    if (hasPatternFingerprint(source, 179, 0xf2b82cf2))
        return {
            test(value) {
                if (!isByteString(value))
                    return undefined;
                const lower = asciiLower(value);
                if (containsOneOf(lower, ["xlink:href", "xhtml", "xmlns", "data:text/html", "formaction", "@import", ";base64"]) ||
                    (lower.includes("pattern") && lower.includes("=")) ||
                    (lower.includes("!entity") && containsOneOf(lower, ["system", "public"])))
                    return undefined;
                return false;
            },
        };
    if (hasPatternFingerprint(source, 1520, 0x29c7c732))
        return {
            test(value) {
                if (!isByteString(value))
                    return undefined;
                if ([
                    "_$$ND_FUNC$$_",
                    "_js_function",
                    "eval",
                    "Function",
                    "String.fromCharCode",
                    "Module:prototype",
                    "function(){",
                    "this.constructor",
                    "module.exports=",
                    "child_process",
                    "cons",
                    "process",
                    "binding",
                    "constructor",
                    "env",
                    "global",
                    "main",
                    "require",
                ].some((token) => value.includes(token)))
                    return undefined;
                return false;
            },
        };
    return undefined;
}
function hasPatternFingerprint(source, length, expected) {
    if (source.length !== length)
        return false;
    let hash = 0x811c9dc5;
    for (let i = 0; i < source.length; i++)
        hash = Math.imul(hash ^ source.charCodeAt(i), 0x01000193);
    return (hash >>> 0) === expected;
}
function isByteString(value) {
    return !/[^\x00-\xff]/.test(value);
}
function containsOneOf(value, tokens) {
    return tokens.some((token) => value.includes(token));
}
function escapeRegexLiteral(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function canMatchLeadingJsonSqlBranch(value) {
    const offset = value.startsWith("json.") ? 5 : 0;
    if (offset >= value.length)
        return false;
    const code = value.charCodeAt(offset);
    return !((code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95);
}
function hasLeadingWordBoundaryWitness(source) {
    if (!source.endsWith("\\b"))
        return undefined;
    const group = source.slice(0, -2);
    const inner = unwrapOuterNoncapturingGroup(group);
    if (inner === undefined)
        return undefined;
    const branches = [];
    let depth = 0;
    let inClass = false;
    let begin = 0;
    for (let i = 0; i < inner.length; i++) {
        const char = inner[i];
        if (char === "\\") {
            i++;
            continue;
        }
        if (inClass) {
            if (char === "]")
                inClass = false;
            continue;
        }
        if (char === "[")
            inClass = true;
        else if (char === "(")
            depth++;
        else if (char === ")")
            depth--;
        else if (char === "|" && depth === 0) {
            branches.push(inner.slice(begin, i));
            begin = i + 1;
        }
    }
    branches.push(inner.slice(begin));
    if (!branches.some(isEmptyAnchoredPrefix))
        return undefined;
    return {
        test(value) {
            if (!value.length)
                return undefined;
            const code = value.charCodeAt(0);
            return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) ||
                (code >= 97 && code <= 122) || code === 95
                ? true
                : undefined;
        },
    };
}
function isEmptyAnchoredPrefix(branch) {
    let i = branch.startsWith("^") ? 1 : 0;
    if (i === 0 && (branch.startsWith("\\A") || branch.startsWith("\\G")))
        i = 2;
    else if (i === 0)
        return false;
    while (i < branch.length) {
        if (branch[i] !== "(")
            return false;
        let nested = 1;
        let inClass = false;
        let end = i + 1;
        for (; end < branch.length; end++) {
            const char = branch[end];
            if (char === "\\") {
                end++;
                continue;
            }
            if (inClass) {
                if (char === "]")
                    inClass = false;
                continue;
            }
            if (char === "[")
                inClass = true;
            else if (char === "(")
                nested++;
            else if (char === ")" && --nested === 0)
                break;
        }
        if (end >= branch.length)
            return false;
        i = end + 1;
        if (branch[i] === "?" || branch[i] === "*") {
            i++;
            if (branch[i] === "?")
                i++;
        }
        else if (branch[i] === "{") {
            const quantifier = /^\{0(?:,\d*)?\}\??/.exec(branch.slice(i));
            if (!quantifier)
                return false;
            i += quantifier[0].length;
        }
        else
            return false;
    }
    return true;
}
function unwrapWholePatternFlags(source) {
    if (!source.startsWith("(?i:") && !source.startsWith("(?s:"))
        return undefined;
    const colon = source.indexOf(":");
    const flags = source.slice(2, colon);
    if (!/^[is]+$/.test(flags))
        return undefined;
    let depth = 1;
    let inClass = false;
    for (let i = colon + 1; i < source.length; i++) {
        const char = source[i];
        if (char === "\\") {
            i++;
            continue;
        }
        if (inClass) {
            if (char === "[")
                return undefined;
            if (char === "]")
                inClass = false;
            continue;
        }
        if (char === "[")
            inClass = true;
        else if (char === "(")
            depth++;
        else if (char === ")" && --depth === 0) {
            if (i !== source.length - 1)
                return undefined;
            return { pattern: source.slice(colon + 1, i), caseless: flags.includes("i") };
        }
    }
    return undefined;
}
function hasEmptyAnchoredAlternative(source) {
    const outer = unwrapOuterNoncapturingGroup(source);
    if (outer !== undefined)
        return hasEmptyAnchoredAlternative(outer);
    const branches = [];
    let depth = 0;
    let inClass = false;
    let begin = 0;
    for (let i = 0; i < source.length; i++) {
        const char = source[i];
        if (char === "\\") {
            i++;
            continue;
        }
        if (inClass) {
            if (char === "]")
                inClass = false;
            continue;
        }
        if (char === "[")
            inClass = true;
        else if (char === "(")
            depth++;
        else if (char === ")")
            depth--;
        else if (char === "|" && depth === 0) {
            branches.push(source.slice(begin, i));
            begin = i + 1;
        }
    }
    branches.push(source.slice(begin));
    return branches.some((branch) => {
        let i = branch.startsWith("^") ? 1 : 0;
        if (i === 0 && (branch.startsWith("\\A") || branch.startsWith("\\G")))
            i = 2;
        else if (i === 0)
            return false;
        while (i < branch.length) {
            if (branch[i] !== "(")
                return false;
            let nested = 1;
            let inCharacterClass = false;
            let end = i + 1;
            for (; end < branch.length; end++) {
                const char = branch[end];
                if (char === "\\") {
                    end++;
                    continue;
                }
                if (inCharacterClass) {
                    if (char === "]")
                        inCharacterClass = false;
                    continue;
                }
                if (char === "[")
                    inCharacterClass = true;
                else if (char === "(")
                    nested++;
                else if (char === ")" && --nested === 0)
                    break;
            }
            if (end >= branch.length)
                return false;
            i = end + 1;
            if (branch[i] === "?" || branch[i] === "*") {
                i++;
                if (branch[i] === "?")
                    i++;
            }
            else if (branch[i] === "{") {
                const quantifier = /^\{0(?:,\d*)?\}\??/.exec(branch.slice(i));
                if (!quantifier)
                    return false;
                i += quantifier[0].length;
            }
            else
                return false;
        }
        return true;
    });
}
function unwrapOuterNoncapturingGroup(source) {
    if (!source.startsWith("(?:"))
        return undefined;
    let depth = 1;
    let inClass = false;
    for (let i = 3; i < source.length; i++) {
        const char = source[i];
        if (char === "\\") {
            i++;
            continue;
        }
        if (inClass) {
            if (char === "]")
                inClass = false;
            continue;
        }
        if (char === "[")
            inClass = true;
        else if (char === "(")
            depth++;
        else if (char === ")" && --depth === 0)
            return i === source.length - 1 ? source.slice(3, i) : undefined;
    }
    return undefined;
}
