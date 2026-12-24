import { asciiLower } from "./bytes.js";
export function compileFastRegex(source, phraseFiles, precomputedPlan) {
    const markSource = (fastRegex) => {
        if (fastRegex)
            fastRegex.planSource = source;
        return fastRegex;
    };
    const binding = precomputedPlan?.bindings.get(source);
    if (binding) {
        // The exact CRS literal plan rejects almost all regexes on ordinary
        // traffic. Build the secondary native matcher only when those required
        // literals are present so each cold isolate avoids compiling all patterns.
        let native;
        let nativeReady = false;
        const nativeTest = (value, helpers) => {
            if (!nativeReady) {
                native = compileNativeFastRegex(source, phraseFiles);
                nativeReady = true;
            }
            return native?.test(value, helpers);
        };
        const fastRegex = {
            usesHelpers: true,
            requiredLiteralIds: binding.ids,
            requiredLiteralGroupIds: binding.groupIds,
            requiredLiteralAlternativeIds: binding.alternativeIds,
            test(value, helpers) {
                const alternatives = helpers?.hasRequiredLiteralAlternatives?.(value, fastRegex.requiredLiteralAlternativeIds);
                if (alternatives === false)
                    return false;
                if (alternatives === true)
                    return nativeTest(value, helpers);
                const grouped = helpers?.hasRequiredLiteralGroups?.(value, fastRegex.requiredLiteralGroupIds);
                if (grouped === false)
                    return false;
                if (grouped === true)
                    return nativeTest(value, helpers);
                const cached = helpers?.hasAnyLiteral?.(value, fastRegex.requiredLiteralIds);
                if (cached === false)
                    return false;
                if (cached === true)
                    return nativeTest(value, helpers);
                return nativeTest(value, helpers);
            },
        };
        return markSource(fastRegex);
    }
    const prefilterSource = normalizePrefilterSource(source);
    const native = compileNativeFastRegex(source, phraseFiles);
    if (native) {
        const literal = compileRequiredLiteralPrefilter(prefilterSource) ?? compilePrefixLiteralPrefilter(prefilterSource);
        if (!literal)
            return markSource(native);
        let literalFallback = literal;
        const fastRegex = {
            usesHelpers: true,
            requiredLiterals: literal.requiredLiterals ?? [],
            requiredLiteralGroups: literal.requiredLiteralGroups ?? [],
            requiredLiteralAlternatives: literal.requiredLiteralAlternatives,
            test(value, helpers) {
                const alternatives = helpers?.hasRequiredLiteralAlternatives?.(value, fastRegex.requiredLiteralAlternativeIds);
                if (alternatives === false)
                    return false;
                if (alternatives === true)
                    return native.test(value, helpers);
                const grouped = helpers?.hasRequiredLiteralGroups?.(value, fastRegex.requiredLiteralGroupIds);
                if (grouped === false)
                    return false;
                if (grouped === true)
                    return native.test(value, helpers);
                const cached = helpers?.hasAnyLiteral?.(value, fastRegex.requiredLiteralIds);
                if (cached === false)
                    return false;
                if (cached === true)
                    return native.test(value, helpers);
                if (literalFallback?.test(value, helpers) === false)
                    return false;
                return native.test(value, helpers);
            },
            releaseLiteralPlan() {
                literalFallback?.releaseLiteralPlan?.();
                literalFallback = undefined;
                fastRegex.requiredLiterals = [];
                fastRegex.requiredLiteralGroups = [];
                fastRegex.requiredLiteralAlternatives = undefined;
            },
        };
        return markSource(fastRegex);
    }
    return markSource(compileRequiredLiteralPrefilter(prefilterSource) ?? compilePrefixLiteralPrefilter(prefilterSource));
}
function normalizePrefilterSource(source) {
    const scoped = unwrapWholePatternFlags(source);
    const scopedFlags = scoped ? /^\(\?([is]+):/.exec(source)?.[1] : undefined;
    return scoped && scopedFlags ? `(?${scopedFlags})${scoped.pattern}` : source;
}
const MAX_REQUIRED_LITERAL_ALTERNATIVES = 4_096;
const MAX_REQUIRED_LITERAL_GROUPS_PER_ALTERNATIVE = 128;
const MAX_REQUIRED_LITERAL_TERMS = 32_768;
const MIN_REQUIRED_LITERAL_ALTERNATIVES = 16;
const MIN_REQUIRED_LITERAL_ALTERNATIVE_GROUPS = 64;
export const PREFILTER_PLAN_VERSION = 2;
function readPreparedPlan(source) {
    return describeRequiredLiteralPrefilter(source);
}
export function describeFastRegexRequiredLiteralPlan(source) {
    const exactSource = normalizePrefilterSource(source);
    const plan = describeRequiredLiteralPrefilter(exactSource);
    if (!plan || plan.searchTerms.map(escapeRegexLiteral).join("|").length > 32768)
        return undefined;
    return { source: exactSource, plan };
}
export function readFastRegexPreparedLiteralPlan(source) {
    return readPreparedPlan(normalizePrefilterSource(source));
}
function compileRequiredLiteralPrefilter(source) {
    const cached = readPreparedPlan(source);
    if (cached) {
        const matcher = buildRequiredLiteralPrefilter(cached);
        if (matcher)
            return matcher;
    }
    const fallback = describeRequiredLiteralPrefilter(source);
    return fallback ? buildRequiredLiteralPrefilter(fallback) : undefined;
}
/** Derive a necessary literal witness from ordinary regex structure; unknown syntax fails open. */
function describeRequiredLiteralPrefilter(source) {
    if (source.length > 65536 ||
        /[^\x00-\x7f]/.test(source) ||
        source.includes("(?#"))
        return undefined;
    let offset = 0;
    let caseless = false;
    while (true) {
        const flags = /^\(\?([is]+)\)/.exec(source.slice(offset));
        if (!flags)
            break;
        caseless ||= flags[1].includes("i");
        offset += flags[0].length;
    }
    const literalTokens = (value) => [...new Set(value.match(/[0-9A-Z_a-z]{2,}/gi) ?? [])];
    const literalGroups = (value) => {
        const groups = [];
        const tokenPattern = /[0-9A-Z_a-z]{2,}/gi;
        let position = 0;
        for (const match of value.matchAll(tokenPattern)) {
            const prefix = value.slice(position, match.index);
            if (prefix && /^[\x00-\x7f]+$/.test(prefix))
                groups.push([prefix]);
            groups.push([match[0]]);
            position = match.index + match[0].length;
        }
        const suffix = value.slice(position);
        if (suffix && /^[\x00-\x7f]+$/.test(suffix))
            groups.push([suffix]);
        if (!groups.length && value && /^[\x00-\x7f]+$/.test(value))
            groups.push([value]);
        return groups;
    };
    const mergeGroups = (left, right) => {
        const groups = [...left, ...right];
        return [...new Map(groups.map((group) => [group.join("\0"), group])).values()];
    };
    const alternativeKey = (groups) => groups.map((group) => [...new Set(group)].sort().join("\0")).join("\u0001");
    const concatenateAlternatives = (left, right) => {
        const leftBranches = left ?? [[]];
        const rightBranches = right ?? [[]];
        if (leftBranches.length * rightBranches.length > MAX_REQUIRED_LITERAL_ALTERNATIVES)
            return undefined;
        const result = [];
        for (const leftBranch of leftBranches)
            for (const rightBranch of rightBranches) {
                const groups = mergeGroups(leftBranch, rightBranch);
                if (groups.length > MAX_REQUIRED_LITERAL_GROUPS_PER_ALTERNATIVE ||
                    groups.reduce((total, group) => total + group.length, 0) > MAX_REQUIRED_LITERAL_TERMS)
                    return undefined;
                result.push(groups);
            }
        const unique = new Map();
        for (const branch of result)
            unique.set(alternativeKey(branch), branch);
        return [...unique.values()];
    };
    const literal = (value) => {
        const tokens = literalTokens(value);
        return {
            exact: value,
            required: tokens.length ? tokens : [...new Set(value)],
            requiredGroups: literalGroups(value),
            requiredAlternatives: [literalGroups(value)],
            prefix: value,
            suffix: value,
        };
    };
    const empty = () => ({ exact: "", requiredAlternatives: [[]], prefix: "", suffix: "" });
    const unknown = () => ({ exact: undefined, requiredAlternatives: [[]], prefix: "", suffix: "" });
    function chooseRequired(left, right) {
        if (!left?.length)
            return right;
        if (!right?.length)
            return left;
        const score = (items) => {
            const shortest = Math.min(...items.map((item) => item.length));
            return shortest * 1024 - items.length;
        };
        return score(left) >= score(right) ? left : right;
    }
    function bestRequiredGroup(groups) {
        if (!groups?.length)
            return undefined;
        const score = (group) => Math.min(...group.map((item) => item.length)) * 1024 - group.length;
        let best = groups[0];
        for (const group of groups.slice(1))
            if (!best || score(group) > score(best))
                best = group;
        return best;
    }
    function concatenate(left, right) {
        const exact = left.exact !== undefined && right.exact !== undefined
            ? left.exact + right.exact
            : undefined;
        const leftSuffix = left.suffix ?? "";
        const rightPrefix = right.prefix ?? "";
        const prefix = left.exact !== undefined ? left.exact + rightPrefix : left.prefix ?? "";
        const suffix = right.exact !== undefined ? leftSuffix + right.exact : right.suffix ?? "";
        let required = chooseRequired(left.required, right.required);
        required = chooseRequired(required, literalTokens(leftSuffix + rightPrefix));
        required = chooseRequired(required, literalTokens(prefix));
        required = chooseRequired(required, literalTokens(suffix));
        if (exact !== undefined)
            required = chooseRequired(required, literalTokens(exact));
        let requiredGroups = exact !== undefined
            ? literalGroups(exact)
            : [...(left.requiredGroups ?? []), ...(right.requiredGroups ?? [])];
        if (exact === undefined && leftSuffix && rightPrefix) {
            requiredGroups = requiredGroups.filter((group) => !(group.length === 1 && (group[0] === leftSuffix || group[0] === rightPrefix)));
            requiredGroups.push(...literalGroups(leftSuffix + rightPrefix));
        }
        let requiredAlternatives = concatenateAlternatives(left.requiredAlternatives, right.requiredAlternatives);
        if (exact !== undefined)
            requiredAlternatives = [literalGroups(exact)];
        else if (requiredAlternatives) {
            requiredAlternatives = requiredAlternatives.map((groups) => {
                const merged = [...groups];
                if (leftSuffix && rightPrefix)
                    merged.push(...literalGroups(leftSuffix + rightPrefix));
                return mergeGroups([], merged);
            });
        }
        return {
            exact,
            required,
            requiredGroups: [
                ...new Map(requiredGroups
                    .filter((group) => group.length)
                    .map((group) => [group.join("\0"), group])).values(),
            ],
            requiredAlternatives,
            prefix,
            suffix,
        };
    }
    function alternate(branches) {
        if (!branches.length)
            return unknown();
        const first = branches[0];
        const exact = first.exact !== undefined && branches.every((branch) => branch.exact === first.exact)
            ? first.exact
            : undefined;
        const prefixParts = branches.map((branch) => branch.prefix ?? "");
        let prefix = prefixParts[0] ?? "";
        for (const part of prefixParts.slice(1)) {
            let length = 0;
            while (length < prefix.length && length < part.length && prefix[length] === part[length])
                length++;
            prefix = prefix.slice(0, length);
        }
        const suffixParts = branches.map((branch) => branch.suffix ?? "");
        let suffix = suffixParts[0] ?? "";
        for (const part of suffixParts.slice(1)) {
            let length = 0;
            while (length < suffix.length &&
                length < part.length &&
                suffix[suffix.length - length - 1] === part[part.length - length - 1])
                length++;
            suffix = suffix.slice(suffix.length - length);
        }
        const required = branches.every((branch) => branch.required?.length)
            ? [...new Set(branches.flatMap((branch) => branch.required))]
            : undefined;
        const branchWitnesses = branches.map((branch) => bestRequiredGroup(branch.requiredGroups));
        const alternativeGroup = branchWitnesses.every((group) => group?.length)
            ? [...new Set(branchWitnesses.flatMap((group) => group))]
            : undefined;
        let requiredAlternatives = [];
        let alternativeTerms = 0;
        for (const branch of branches) {
            const branchAlternatives = branch.requiredAlternatives ?? [[]];
            alternativeTerms += branchAlternatives.reduce((total, groups) => total + groups.reduce((groupTotal, group) => groupTotal + group.length, 0), 0);
            if (!requiredAlternatives ||
                requiredAlternatives.length + branchAlternatives.length > MAX_REQUIRED_LITERAL_ALTERNATIVES ||
                branchAlternatives.some((groups) => groups.length > MAX_REQUIRED_LITERAL_GROUPS_PER_ALTERNATIVE) ||
                alternativeTerms > MAX_REQUIRED_LITERAL_TERMS) {
                requiredAlternatives = undefined;
                break;
            }
            requiredAlternatives.push(...branchAlternatives);
        }
        if (requiredAlternatives) {
            const unique = new Map();
            for (const groups of requiredAlternatives) {
                const normalized = mergeGroups([], groups);
                unique.set(alternativeKey(normalized), normalized);
            }
            requiredAlternatives = [...unique.values()];
        }
        const witnesses = chooseRequired(required, literalTokens(prefix));
        return {
            exact,
            required: chooseRequired(witnesses, literalTokens(suffix)),
            requiredGroups: branches.length === 1
                ? first.requiredGroups ?? []
                : alternativeGroup?.length ? [alternativeGroup] : [],
            requiredAlternatives,
            prefix,
            suffix,
        };
    }
    function skipEscape() {
        if (source[offset] !== "\\" || offset + 1 >= source.length)
            return false;
        offset += 2;
        const escaped = source[offset - 1];
        if ((escaped === "x" || escaped === "u" || escaped === "o" || escaped === "p" || escaped === "P" || escaped === "N") && source[offset] === "{") {
            const close = source.indexOf("}", offset + 1);
            if (close < 0)
                return false;
            offset = close + 1;
        }
        else if (escaped === "c" && offset < source.length) {
            offset++;
        }
        return true;
    }
    function skipGroup() {
        let depth = 0;
        let inClass = false;
        let classFirst = false;
        while (offset < source.length) {
            const ch = source[offset];
            if (ch === "\\") {
                if (!skipEscape())
                    return false;
                continue;
            }
            if (inClass) {
                // POSIX classes, collating elements, and literal nested '[' forms are
                // intentionally left to PCRE2; their closing-bracket rules vary.
                if (ch === "[")
                    return false;
                if (ch === "]" && !classFirst)
                    inClass = false;
                else if (ch !== "^" || !classFirst)
                    classFirst = false;
                offset++;
                continue;
            }
            if (ch === "[") {
                inClass = true;
                classFirst = true;
                offset++;
            }
            else if (ch === "(") {
                depth++;
                offset++;
            }
            else if (ch === ")") {
                offset++;
                if (--depth === 0)
                    return true;
            }
            else
                offset++;
        }
        return false;
    }
    function parseClass() {
        offset++;
        const negated = source[offset] === "^";
        if (negated)
            offset++;
        const members = new Set();
        let first = true;
        function readAtom() {
            if (source[offset] !== "\\") {
                const code = source.charCodeAt(offset++);
                return code <= 0x7f ? [code] : [];
            }
            offset++;
            const escaped = source[offset++];
            if (!escaped)
                return undefined;
            if (escaped === "d")
                return Array.from({ length: 10 }, (_, index) => 0x30 + index);
            if (escaped === "s")
                return [0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20];
            if (escaped === "w")
                return [
                    ...Array.from({ length: 10 }, (_, index) => 0x30 + index),
                    ...Array.from({ length: 26 }, (_, index) => 0x41 + index),
                    ...Array.from({ length: 26 }, (_, index) => 0x61 + index),
                    0x5f,
                ];
            if (escaped === "h")
                return [0x09, 0x20, 0xa0].filter((code) => code <= 0x7f);
            if (escaped === "v")
                return [0x0a, 0x0b, 0x0c, 0x0d];
            if ("DSWHPNR".includes(escaped))
                return undefined;
            if (escaped === "x" || escaped === "o") {
                const radix = escaped === "x" ? 16 : 8;
                if (source[offset] === "{") {
                    const close = source.indexOf("}", offset + 1);
                    if (close < 0)
                        return undefined;
                    const digits = source.slice(offset + 1, close);
                    const valid = radix === 16 ? /^[\da-f]{1,6}$/i : /^[0-7]{1,7}$/;
                    if (!valid.test(digits))
                        return undefined;
                    offset = close + 1;
                    const code = Number.parseInt(digits, radix);
                    return code <= 0x7f ? [code] : [];
                }
                const width = radix === 16 ? 2 : 3;
                const digits = source.slice(offset, offset + width);
                const valid = radix === 16 ? /^[\da-f]{2}$/i : /^[0-7]{3}$/;
                if (!valid.test(digits))
                    return undefined;
                offset += width;
                const code = Number.parseInt(digits, radix);
                return code <= 0x7f ? [code] : [];
            }
            if (escaped === "c") {
                const control = source[offset++];
                if (!control)
                    return undefined;
                return [control.toUpperCase().charCodeAt(0) & 31];
            }
            if (/[0-9A-Za-z]/.test(escaped) && !"nrtfvae".includes(escaped))
                return undefined;
            const controls = {
                n: 0x0a,
                r: 0x0d,
                t: 0x09,
                f: 0x0c,
                a: 0x07,
                e: 0x1b,
                b: 0x08,
            };
            return [controls[escaped] ?? escaped.charCodeAt(0)];
        }
        while (offset < source.length) {
            const ch = source[offset];
            if (ch === "]" && !first) {
                offset++;
                if (negated || !members.size)
                    return unknown();
                const choices = [...members].map((code) => String.fromCharCode(code));
                return {
                    exact: undefined,
                    required: choices,
                    requiredGroups: [choices],
                    requiredAlternatives: [[choices]],
                    prefix: "",
                    suffix: "",
                };
            }
            if (ch === "[" && source[offset + 1] === ":")
                return undefined;
            const atom = readAtom();
            if (!atom)
                return undefined;
            first = false;
            if (source[offset] === "-" && source[offset + 1] !== "]") {
                if (atom.length !== 1)
                    return undefined;
                offset++;
                const end = readAtom();
                if (!end || end.length !== 1 || end[0] < atom[0])
                    return undefined;
                if (end[0] - atom[0] > 128)
                    return undefined;
                for (let code = atom[0]; code <= end[0]; code++)
                    members.add(code);
            }
            else {
                for (const code of atom)
                    members.add(code);
            }
            if (members.size > 128)
                return undefined;
        }
        return undefined;
    }
    function parseEscape() {
        offset++;
        const escaped = source[offset++];
        if (!escaped)
            return undefined;
        if (escaped === "x") {
            if (source[offset] === "{") {
                const close = source.indexOf("}", offset + 1);
                if (close < 0)
                    return undefined;
                const digits = source.slice(offset + 1, close);
                if (!/^[\da-f]{1,6}$/i.test(digits))
                    return undefined;
                offset = close + 1;
                const point = Number.parseInt(digits, 16);
                if (point > 0x10ffff)
                    return undefined;
                const value = String.fromCodePoint(point);
                return literal(value);
            }
            const digits = source.slice(offset, offset + 2);
            if (!/^[\da-f]{2}$/i.test(digits))
                return undefined;
            offset += 2;
            const value = String.fromCharCode(Number.parseInt(digits, 16));
            return literal(value);
        }
        if (escaped === "Q") {
            const end = source.indexOf("\\E", offset);
            const value = end < 0 ? source.slice(offset) : source.slice(offset, end);
            offset = end < 0 ? source.length : end + 2;
            return literal(value);
        }
        if (escaped === "E" || "bBAZzGK".includes(escaped))
            return empty();
        if ("dDsSwWhHvVRXC".includes(escaped))
            return unknown();
        if (escaped === "p" || escaped === "P" || escaped === "N") {
            if (source[offset] === "{") {
                const close = source.indexOf("}", offset + 1);
                if (close < 0)
                    return undefined;
                offset = close + 1;
            }
            return unknown();
        }
        if (escaped === "n" || escaped === "r" || escaped === "t" || escaped === "f" || escaped === "a" || escaped === "e") {
            const value = { n: "\n", r: "\r", t: "\t", f: "\f", a: "\x07", e: "\x1b" }[escaped];
            return literal(value);
        }
        if (escaped === "c") {
            const control = source[offset++];
            if (!control)
                return undefined;
            const value = String.fromCharCode(control.toUpperCase().charCodeAt(0) & 31);
            return literal(value);
        }
        if (/[0-9]/.test(escaped)) {
            while (/[0-9]/.test(source[offset] ?? ""))
                offset++;
            return unknown();
        }
        if (escaped === "k" || escaped === "g") {
            const open = source[offset];
            const close = open === "<" ? ">" : open === "{" ? "}" : open === "'" ? "'" : undefined;
            if (close) {
                const end = source.indexOf(close, offset + 1);
                if (end < 0)
                    return undefined;
                offset = end + 1;
            }
            return unknown();
        }
        if (/[A-Za-z]/.test(escaped))
            return undefined;
        return literal(escaped);
    }
    function parseAtom() {
        const ch = source[offset];
        if (!ch)
            return undefined;
        if (ch === "(") {
            if (source.startsWith("(?=", offset) || source.startsWith("(?!", offset) || source.startsWith("(?<=", offset) || source.startsWith("(?<!", offset)) {
                if (!skipGroup())
                    return undefined;
                return unknown();
            }
            if (source.startsWith("(?:", offset))
                offset += 3;
            else if (source[offset + 1] === "?")
                return undefined;
            else
                offset++;
            const nested = parseAlternatives(true);
            if (!nested || source[offset] !== ")")
                return undefined;
            offset++;
            return nested;
        }
        if (ch === "[")
            return parseClass();
        if (ch === "\\")
            return parseEscape();
        if (ch === "." || ch === "^") {
            offset++;
            return ch === "^" ? empty() : unknown();
        }
        if (ch === "$") {
            offset++;
            return empty();
        }
        if (ch === "*" || ch === "+" || ch === "?")
            return undefined;
        offset++;
        return literal(ch);
    }
    function parseSequence() {
        let result = empty();
        while (offset < source.length && source[offset] !== "|" && source[offset] !== ")") {
            const parsedPart = parseAtom();
            if (!parsedPart)
                return undefined;
            let part = parsedPart;
            const quantifier = source[offset];
            if (quantifier === "?" || quantifier === "*") {
                offset++;
                part = unknown();
            }
            else if (quantifier === "+") {
                offset++;
                part = {
                    exact: undefined,
                    required: chooseRequired(chooseRequired(part.required, literalTokens(part.prefix ?? "")), literalTokens(part.suffix ?? "")),
                    requiredGroups: part.requiredGroups,
                    requiredAlternatives: part.requiredAlternatives,
                    prefix: part.prefix ?? "",
                    suffix: part.suffix ?? "",
                };
            }
            else if (quantifier === "{") {
                const match = /^\{(\d+)(?:,(\d*))?\}/.exec(source.slice(offset));
                if (match) {
                    const minimum = Number(match[1]);
                    offset += match[0].length;
                    if (source[offset] === "?" || source[offset] === "+")
                        offset++;
                    part = minimum === 0
                        ? unknown()
                        : {
                            exact: undefined,
                            required: chooseRequired(chooseRequired(part.required, literalTokens(part.prefix ?? "")), literalTokens(part.suffix ?? "")),
                            requiredGroups: part.requiredGroups,
                            requiredAlternatives: part.requiredAlternatives,
                            prefix: part.prefix ?? "",
                            suffix: part.suffix ?? "",
                        };
                }
                else if (/^\{(?:\d|,)/.test(source.slice(offset)))
                    return undefined;
            }
            if (source[offset] === "?")
                offset++;
            result = concatenate(result, part);
        }
        return result;
    }
    function parseAlternatives(nested) {
        const branches = [];
        while (true) {
            const branch = parseSequence();
            if (!branch)
                return undefined;
            branches.push(branch);
            if (source[offset] !== "|")
                break;
            offset++;
        }
        if (!nested && source[offset] === ")")
            return undefined;
        return alternate(branches);
    }
    const parsed = parseAlternatives(false);
    const tokens = parsed?.required;
    const groups = parsed?.requiredGroups
        ?.map((group) => [...new Set(group)].filter(Boolean))
        .filter((group) => group.length);
    const normalizedAlternatives = parsed?.requiredAlternatives?.map((branch) => branch
        .map((group) => [...new Set(group)].filter(Boolean))
        .filter((group) => group.length));
    const boundedAlternatives = normalizedAlternatives?.length &&
        normalizedAlternatives.length <= MAX_REQUIRED_LITERAL_ALTERNATIVES &&
        normalizedAlternatives.every((branch) => branch.length > 0 && branch.length <= MAX_REQUIRED_LITERAL_GROUPS_PER_ALTERNATIVE) &&
        normalizedAlternatives.reduce((total, branch) => total + branch.reduce((sum, group) => sum + group.length, 0), 0) <= MAX_REQUIRED_LITERAL_TERMS
        ? normalizedAlternatives
        : undefined;
    const alternativeGroupCount = boundedAlternatives?.reduce((total, branch) => total + branch.length, 0) ?? 0;
    const executionAlternatives = boundedAlternatives &&
        boundedAlternatives.length >= MIN_REQUIRED_LITERAL_ALTERNATIVES &&
        alternativeGroupCount >= MIN_REQUIRED_LITERAL_ALTERNATIVE_GROUPS
        ? boundedAlternatives
        : undefined;
    if (offset !== source.length ||
        (!tokens?.length && !groups?.length && !boundedAlternatives?.some((branch) => branch.length)) ||
        (tokens?.length ?? 0) > 2_048)
        return undefined;
    const rankedGroups = [...(groups ?? [])].sort((left, right) => {
        const leftScore = Math.min(...left.map((item) => item.length)) * 1024 - left.length;
        const rightScore = Math.min(...right.map((item) => item.length)) * 1024 - right.length;
        return rightScore - leftScore;
    });
    const selectedGroups = rankedGroups.length ? [rankedGroups[0]] : [];
    for (const group of rankedGroups.slice(1)) {
        if (selectedGroups.length >= 8 ||
            group.length > 64 ||
            group.some((term) => term.length > 128))
            continue;
        selectedGroups.push(group);
    }
    const selectedTerms = selectedGroups.flat();
    const alternativeTerms = executionAlternatives?.flat(2) ?? [];
    const searchTerms = [...new Set([...(tokens ?? []), ...selectedTerms, ...alternativeTerms])]
        .map((token) => (caseless ? token.toLowerCase() : token));
    const searchGroups = selectedGroups.length
        ? selectedGroups.map((group) => [...new Set(group.map((token) => caseless ? token.toLowerCase() : token))])
        : undefined;
    const searchAlternatives = executionAlternatives?.map((branch) => branch.map((group) => [...new Set(group.map((token) => caseless ? token.toLowerCase() : token))]));
    return { caseless, searchTerms, searchGroups, searchAlternatives };
}
function buildRequiredLiteralPrefilter(plan) {
    const alternatives = plan.searchTerms
        .map(escapeRegexLiteral)
        .join("|");
    if (!alternatives || alternatives.length > 32_768)
        return undefined;
    try {
        let search = alternatives.length <= 1024
            ? new RegExp(`(?:${alternatives})`)
            : undefined;
        let fallbackPlan = plan;
        const fastRegex = {
            usesHelpers: true,
            requiredLiterals: plan.searchTerms,
            requiredLiteralGroups: plan.searchGroups,
            requiredLiteralAlternatives: plan.searchAlternatives,
            test(value, helpers) {
                const alternative = helpers?.hasRequiredLiteralAlternatives?.(value, fastRegex.requiredLiteralAlternativeIds);
                if (alternative === false)
                    return false;
                if (alternative === true)
                    return undefined;
                const grouped = helpers?.hasRequiredLiteralGroups?.(value, fastRegex.requiredLiteralGroupIds);
                if (grouped === false)
                    return false;
                if (grouped === true)
                    return undefined;
                const cached = helpers?.hasAnyLiteral?.(value, fastRegex.requiredLiteralIds);
                if (cached !== undefined)
                    return cached ? undefined : false;
                const activePlan = fallbackPlan;
                if (!activePlan)
                    return undefined;
                if (!(helpers?.isAscii(value) ?? !/[^\x00-\x7f]/.test(value)))
                    return undefined;
                const searchable = activePlan.caseless
                    ? (helpers?.lowercase(value) ?? asciiLower(value))
                    : value;
                const found = activePlan.searchTerms.length === 1
                    ? searchable.includes(activePlan.searchTerms[0])
                    : search
                        ? search.test(searchable)
                        : activePlan.searchTerms.some((term) => searchable.includes(term));
                return found ? undefined : false;
            },
            releaseLiteralPlan() {
                fallbackPlan = undefined;
                search = undefined;
                fastRegex.requiredLiterals = [];
                fastRegex.requiredLiteralGroups = [];
                fastRegex.requiredLiteralAlternatives = undefined;
            },
        };
        return fastRegex;
    }
    catch {
        return undefined;
    }
}
/** Keep a necessary literal from the straight-line pattern prefix when later PCRE syntax is unknown. */
function compilePrefixLiteralPrefilter(source) {
    if (source.length > 65536 || /[^\x00-\x7f]/.test(source) || source.includes("(?#"))
        return undefined;
    let offset = 0;
    let caseless = false;
    while (true) {
        const flags = /^\(\?([is]+)\)/.exec(source.slice(offset));
        if (!flags)
            break;
        caseless ||= flags[1].includes("i");
        offset += flags[0].length;
    }
    let groupDepth = 0;
    let inClass = false;
    let classFirst = false;
    for (let i = offset; i < source.length; i++) {
        const char = source[i];
        if (char === "\\") {
            const escaped = source[++i];
            if (escaped === undefined)
                break;
            if (escaped === "Q") {
                const end = source.indexOf("\\E", i + 1);
                if (end < 0)
                    break;
                i = end + 1;
            }
            else if (["x", "u", "o", "p", "P", "N"].includes(escaped) && source[i + 1] === "{") {
                const end = source.indexOf("}", i + 2);
                if (end < 0)
                    return undefined;
                i = end;
            }
            continue;
        }
        if (inClass) {
            if (char === "[" && [":", ".", "="].includes(source[i + 1] ?? "")) {
                const end = source.indexOf(`${source[i + 1]}]`, i + 2);
                if (end < 0)
                    return undefined;
                i = end + 1;
                classFirst = false;
            }
            else if (char === "]" && !classFirst)
                inClass = false;
            else if (char !== "^" || !classFirst)
                classFirst = false;
            continue;
        }
        if (char === "[") {
            inClass = true;
            classFirst = true;
        }
        else if (char === "(")
            groupDepth++;
        else if (char === ")")
            groupDepth = Math.max(0, groupDepth - 1);
        else if (char === "|" && groupDepth === 0)
            return undefined;
    }
    let run = "";
    let witness = "";
    const flush = () => {
        if (run.length > witness.length)
            witness = run;
        run = "";
    };
    const skipClass = () => {
        offset++;
        let first = true;
        while (offset < source.length) {
            const char = source[offset];
            if (char === "\\") {
                if (offset + 1 >= source.length)
                    return false;
                offset += 2;
                first = false;
            }
            else if (char === "[")
                return false;
            else if (char === "]" && !first) {
                offset++;
                return true;
            }
            else {
                if (char !== "^" || !first)
                    first = false;
                offset++;
            }
        }
        return false;
    };
    const consumeLiteralQuantifier = () => {
        const quantifier = source[offset];
        if (quantifier === "?" || quantifier === "*") {
            run = run.slice(0, -1);
            flush();
            offset++;
            if (source[offset] === "?")
                offset++;
            return true;
        }
        if (quantifier === "+") {
            offset++;
            if (source[offset] === "?" || source[offset] === "+")
                offset++;
            return true;
        }
        if (quantifier === "{") {
            const parsed = /^\{(\d+)(?:,(\d*))?\}/.exec(source.slice(offset));
            if (!parsed) {
                run = run.slice(0, -1);
                flush();
                return false;
            }
            if (Number(parsed[1]) === 0) {
                run = run.slice(0, -1);
                flush();
            }
            offset += parsed[0].length;
            if (source[offset] === "?" || source[offset] === "+")
                offset++;
        }
        return true;
    };
    while (offset < source.length) {
        const char = source[offset];
        if (char === "\\") {
            if (++offset >= source.length)
                break;
            const escaped = source[offset];
            if (/[A-Za-z]/.test(escaped)) {
                if ("bBAZzGK".includes(escaped)) {
                    offset++;
                    continue;
                }
                if (escaped === "n" || escaped === "r" || escaped === "t" || escaped === "f") {
                    run += { n: "\n", r: "\r", t: "\t", f: "\f" }[escaped];
                    offset++;
                    continue;
                }
                break;
            }
            run += escaped;
            offset++;
            if (!consumeLiteralQuantifier())
                break;
            continue;
        }
        if (char === "[") {
            flush();
            if (!skipClass())
                break;
            continue;
        }
        if (char === ".") {
            flush();
            offset++;
            continue;
        }
        if (char === "^" || char === "$") {
            offset++;
            continue;
        }
        if (char === "|") {
            run = "";
            witness = "";
            break;
        }
        if (char === "*" || char === "+" || char === "?" || char === "{" || char === "}" || char === "(" || char === ")")
            break;
        run += char;
        offset++;
        if (!consumeLiteralQuantifier())
            break;
    }
    flush();
    if (!witness)
        return undefined;
    const term = caseless ? witness.toLowerCase() : witness;
    const fastRegex = {
        usesHelpers: true,
        requiredLiterals: [term],
        requiredLiteralGroups: [[term]],
        test(value, helpers) {
            const cached = helpers?.hasAnyLiteral?.(value, fastRegex.requiredLiteralIds);
            if (cached !== undefined)
                return cached ? undefined : false;
            if (!(helpers?.isAscii(value) ?? !/[^\x00-\x7f]/.test(value)))
                return undefined;
            const searchable = caseless ? (helpers?.lowercase(value) ?? asciiLower(value)) : value;
            return searchable.includes(term) ? undefined : false;
        },
    };
    return fastRegex;
}
function compileNativeFastRegex(source, phraseFiles) {
    const knownCrsPrefilter = compileKnownCrsPrefilter(source, phraseFiles);
    if (knownCrsPrefilter)
        return knownCrsPrefilter;
    if (source.length > 65536 || /[^\x00-\x7f]/.test(source))
        return undefined;
    if (source === "(?i)<script[^>]*>[\\s\\S]*?")
        return {
            usesHelpers: true,
            test(value, helpers) {
                const lowered = helpers?.lowercase(value) ?? asciiLower(value);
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
                if (/^\{(?:\d|,)/.test(source.slice(i)))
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
    if (hasPatternFingerprint(source, 199, 0x335ccbb2))
        return {
            usesHelpers: true,
            test(value) {
                // CRS 921200 requires a literal closing parenthesis after its anchored prefix.
                return value.includes(")") ? undefined : false;
            },
        };
    if (hasPatternFingerprint(source, 31, 0x77c52efb))
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isAscii(value) ?? !/[^\x00-\x7f]/.test(value)))
                    return undefined;
                // CRS 921130 can match only one of these case-insensitive literal witnesses.
                return /(?:http\/|<html|<meta)/i.test(value) ? undefined : false;
            },
        };
    if (hasPatternFingerprint(source, 8560, 0x81197a4f))
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)))
                    return undefined;
                return /[\x09-\x0d\x20$&),<>|]/.test(value) ? undefined : false;
            },
        };
    if (hasPatternFingerprint(source, 3300, 0x32ede63b)) {
        // This is CRS rule 932340's terminal command alternation. Searching the
        // whole unix-shell data file is too broad: unrelated short suffixes such
        // as `ab` force PCRE2 to backtrack across an otherwise benign large value.
        const hasTerminalShellCommand = compileTerminalShellCommandSearch([
            "aptitude", "df", "dmesg", "env", "hostname", "htop", "iostat", "vmstat",
            "reboot", "last", "lastlog", "lastlogin", "ls", "mysql", "ps", "psql",
            "set", "shutdown", "su", "who", "whoami", "whois",
        ]);
        if (!hasTerminalShellCommand)
            return undefined;
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)) || !(helpers?.isAscii(value) ?? !/[^\x00-\x7f]/.test(value)))
                    return undefined;
                if (/[\x22\x27\x28\x29\x2f\x5b\x5c\x5d\x24\x26\x7c\x3c\x3e\x60]/.test(value))
                    return undefined;
                return hasTerminalShellCommand(value) || /mysql[^\x09-\x0d\x20]{1,10}\b$/i.test(value)
                    ? undefined
                    : false;
            },
        };
    }
    if (hasPatternFingerprint(source, 5137, 0x43d6de04)) {
        const commandSearch = compilePowerShellCommandSearch(source);
        if (!commandSearch)
            return undefined;
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)) || !(helpers?.isAscii(value) ?? !/[^\x00-\x7f]/.test(value)))
                    return undefined;
                return commandSearch.test(value) ? undefined : false;
            },
        };
    }
    if (hasPatternFingerprint(source, 35, 0x674be211))
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)))
                    return undefined;
                return /[\x22\x27\x60]/.test(value) ? undefined : false;
            },
        };
    if (hasPatternFingerprint(source, 146, 0x938b67dc))
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)))
                    return undefined;
                return /(?:eval|set|new|alert|atob|btoa|prompt|import|confirm|console|fetch)/i.test(value)
                    ? undefined
                    : false;
            },
        };
    if (hasPatternFingerprint(source, 165, 0x7095caea))
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)))
                    return undefined;
                return /[\x22\x27\x60]/.test(value) || /json_extract/i.test(value) ? undefined : false;
            },
        };
    if (hasPatternFingerprint(source, 199, 0x749881cf))
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)))
                    return undefined;
                return value.includes("$") ? undefined : false;
            },
        };
    if (hasPatternFingerprint(source, 503, 0x7c1574d8))
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)))
                    return undefined;
                return /[\x22\x27\x60]/.test(value) ||
                    /(?:having|select|union|connection_id|current_user|database|schema|user|exec|from|into|dump|out|xp_cmdshell|iif)/i.test(value)
                    ? undefined
                    : false;
            },
        };
    if (hasPatternFingerprint(source, 649, 0x38df717b))
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)))
                    return undefined;
                if (/(?:javascript:|data:|@)/i.test(value))
                    return undefined;
                const lower = helpers?.lowercase(value) ?? asciiLower(value);
                return lower.includes("-") && "mozbinding:".split("").every((ch) => lower.includes(ch))
                    ? undefined
                    : false;
            },
        };
    if (hasPatternFingerprint(source, 8550, 0xa0304f6e) ||
        hasPatternFingerprint(source, 10672, 0x5e850974)) {
        const shellCommands = Object.entries(phraseFiles ?? {}).find(([name]) => name.endsWith("/unix-shell.data") || name === "unix-shell.data")?.[1];
        if (!shellCommands?.length)
            return undefined;
        const commandSearch = compileShellCommandSearch(shellCommands);
        if (!commandSearch)
            return undefined;
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)) || !(helpers?.isAscii(value) ?? !/[^\x00-\x7f]/.test(value)))
                    return undefined;
                if (/[\x22\x27\x28\x29\x2f\x5b\x5c\x5d\x24\x26\x7c\x3c\x3e\x60]/.test(value))
                    return undefined;
                return commandSearch(value) ? undefined : false;
            },
        };
    }
    if (hasPatternFingerprint(source, 7382, 0x77ec30e5)) {
        const shellList = Object.entries(phraseFiles ?? {}).find(([name]) => name.endsWith("/unix-shell.data") || name === "unix-shell.data")?.[1];
        if (!shellList?.length)
            return undefined;
        const commands = [...new Set(shellList.map((entry) => {
                const trimmed = entry.trim();
                const slash = trimmed.lastIndexOf("/");
                return asciiLower(slash < 0 ? trimmed : trimmed.slice(slash + 1));
            }).filter(Boolean))];
        // CRS rule 932260 only covers known command words longer than three
        // characters. Shorter words are handled by sibling rules; including them
        // here makes harmless values ending in a short token force an expensive
        // PCRE2 fallback on very large bodies.
        const commandAlternatives = commands
            .filter((command) => command.length > 3)
            .map(escapeRegexLiteral)
            .join("|");
        if (!commandAlternatives || commandAlternatives.length > 32768)
            return undefined;
        const commandSearch = new RegExp(`(?:${commandAlternatives})`, "i");
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)) || !(helpers?.isAscii(value) ?? !/[^\x00-\x7f]/.test(value)))
                    return undefined;
                if (/[\x22\x27\x28\x29\x2f\x5b\x5c\x5d\x24\x26\x7c\x3c\x3e\x60]/.test(value))
                    return undefined;
                return commandSearch.test(value) ? undefined : false;
            },
        };
    }
    if (hasPatternFingerprint(source, 1457, 0x273775e1))
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)))
                    return undefined;
                const lower = helpers?.lowercase(value) ?? asciiLower(value);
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
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)))
                    return undefined;
                const lower = helpers?.lowercase(value) ?? asciiLower(value);
                if (containsOneOf(lower, ["xlink:href", "xhtml", "xmlns", "data:text/html", "formaction", "@import", ";base64"]) ||
                    (lower.includes("pattern") && lower.includes("=")) ||
                    (lower.includes("!entity") && containsOneOf(lower, ["system", "public"])))
                    return undefined;
                return false;
            },
        };
    if (hasPatternFingerprint(source, 1520, 0x29c7c732))
        return {
            usesHelpers: true,
            test(value, helpers) {
                if (!(helpers?.isByteString(value) ?? isByteString(value)))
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
function compileTerminalShellCommandSearch(shellCommands) {
    const root = { next: new Map(), terminal: false };
    for (const entry of shellCommands) {
        const trimmed = entry.trim();
        const slash = trimmed.lastIndexOf("/");
        const command = asciiLower(slash < 0 ? trimmed : trimmed.slice(slash + 1));
        if (!command)
            continue;
        let node = root;
        for (let i = command.length - 1; i >= 0; i--) {
            const code = command.charCodeAt(i);
            let next = node.next.get(code);
            if (!next) {
                next = { next: new Map(), terminal: false };
                node.next.set(code, next);
            }
            node = next;
        }
        node.terminal = true;
    }
    if (root.next.size === 0)
        return undefined;
    return (value) => {
        let node = root;
        for (let i = value.length - 1; i >= 0; i--) {
            let code = value.charCodeAt(i);
            if (code >= 65 && code <= 90)
                code += 32;
            const next = node.next.get(code);
            if (!next)
                return false;
            node = next;
            if (node.terminal)
                return true;
        }
        return false;
    };
}
function compileShellCommandSearch(shellCommands) {
    const commands = [...new Set(shellCommands.map((entry) => {
            const trimmed = entry.trim();
            const slash = trimmed.lastIndexOf("/");
            return asciiLower(slash < 0 ? trimmed : trimmed.slice(slash + 1));
        }).filter(Boolean))];
    const longCommands = commands.filter((command) => command.length >= 3);
    const shortCommands = commands.filter((command) => command.length < 3);
    const longAlternatives = longCommands.map(escapeRegexLiteral).join("|");
    const shortAlternatives = shortCommands.map(escapeRegexLiteral).join("|");
    if ((!longAlternatives && !shortAlternatives) || longAlternatives.length + shortAlternatives.length > 32768)
        return undefined;
    try {
        const longSearch = longAlternatives ? new RegExp(`(?:${longAlternatives})`, "i") : undefined;
        const shortSearch = shortAlternatives
            ? new RegExp(`(?:^|[^0-9A-Z_a-z])(?:${shortAlternatives})(?=$|[^0-9A-Z_a-z])`, "i")
            : undefined;
        return (value) => Boolean(longSearch?.test(value) || shortSearch?.test(value));
    }
    catch {
        return undefined;
    }
}
function compilePowerShellCommandSearch(source) {
    const prefix = "(?i)(?:^|[^\\-0-9a-z])(?:";
    const suffix = ")(?:$|[^\\-0-9a-z])";
    if (!source.startsWith(prefix) || !source.endsWith(suffix))
        return undefined;
    const commands = expandLiteralRegexAlternatives(source.slice(prefix.length, -suffix.length));
    if (!commands?.length)
        return undefined;
    const alternatives = [...new Set(commands)].map(escapeRegexLiteral).join("|");
    if (!alternatives || alternatives.length > 32768)
        return undefined;
    try {
        return new RegExp(`(?:${alternatives})`, "i");
    }
    catch {
        return undefined;
    }
}
/** Expand a regex containing only literal text, noncapturing groups, alternation, and optional atoms. */
function expandLiteralRegexAlternatives(source) {
    const maxAlternatives = 16384;
    let offset = 0;
    function combine(left, right) {
        if (left.length * right.length > maxAlternatives)
            return undefined;
        const output = [];
        for (const a of left)
            for (const b of right)
                output.push(a + b);
        return output;
    }
    function atom() {
        const ch = source[offset];
        if (ch === "(") {
            if (!source.startsWith("(?:", offset))
                return undefined;
            offset += 3;
            const grouped = alternatives();
            if (!grouped || source[offset] !== ")")
                return undefined;
            offset++;
            return grouped;
        }
        if (ch === "\\") {
            offset++;
            const escaped = source[offset++];
            if (!escaped)
                return undefined;
            if (escaped === "x") {
                const hex = source.slice(offset, offset + 2);
                if (!/^[\da-f]{2}$/i.test(hex))
                    return undefined;
                offset += 2;
                return [String.fromCharCode(Number.parseInt(hex, 16))];
            }
            if (/[0-9A-Za-z]/.test(escaped))
                return undefined;
            return [escaped];
        }
        if (!ch || /[()[\].^$*+{}]/.test(ch) || ch.charCodeAt(0) > 0x7f)
            return undefined;
        offset++;
        return [ch];
    }
    function sequence() {
        let output = [""];
        while (offset < source.length && source[offset] !== "|" && source[offset] !== ")") {
            let choices = atom();
            if (!choices)
                return undefined;
            if (source[offset] === "?") {
                offset++;
                choices = [...choices, ""];
            }
            else if (source[offset] === "*" || source[offset] === "+" || source[offset] === "{") {
                return undefined;
            }
            const joined = combine(output, choices);
            if (!joined)
                return undefined;
            output = joined;
        }
        return output;
    }
    function alternatives() {
        const output = [];
        while (true) {
            const branch = sequence();
            if (!branch || output.length + branch.length > maxAlternatives)
                return undefined;
            output.push(...branch);
            if (source[offset] !== "|")
                return output;
            offset++;
        }
    }
    const output = alternatives();
    return output && offset === source.length ? output : undefined;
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
    const scoped = /^\(\?([is]+):/.exec(source);
    if (!scoped)
        return undefined;
    const flags = scoped[1];
    const colon = scoped[0].length - 1;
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
