function invalid() { throw new Error("Invalid XML"); }
function xmlName(value) { return /^[A-Za-z_:][A-Za-z0-9_.:-]*$/.test(value); }
function localName(value) { return value.slice(value.lastIndexOf(":") + 1); }
function decodeEntities(value) {
    if (value.includes("<") || value.replace(/&([^;\s]{1,32});/g, "").includes("&"))
        return invalid();
    const decoded = value.replace(/&([^;\s]{1,32});/g, (_all, entity) => {
        if (entity === "amp")
            return "&";
        if (entity === "lt")
            return "<";
        if (entity === "gt")
            return ">";
        if (entity === "quot")
            return '"';
        if (entity === "apos")
            return "'";
        if (entity.startsWith("#")) {
            const hex = entity[1]?.toLowerCase() === "x";
            const digits = entity.slice(hex ? 2 : 1);
            if (!(hex ? /^[\da-f]{1,6}$/i : /^\d{1,7}$/).test(digits))
                return invalid();
            const point = Number.parseInt(digits, hex ? 16 : 10);
            if (point === 0 || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff) ||
                !(point === 9 || point === 10 || point === 13 || point >= 0x20))
                return invalid();
            return String.fromCodePoint(point);
        }
        return invalid();
    });
    for (const character of decoded) {
        const point = character.codePointAt(0);
        if (!(point === 9 || point === 10 || point === 13 ||
            (point >= 0x20 && point <= 0xd7ff) || (point >= 0xe000 && point <= 0xfffd) ||
            (point >= 0x10000 && point <= 0x10ffff)))
            return invalid();
    }
    return decoded;
}
function content(node) {
    if (node.nodeType === 3 || node.nodeType === 4)
        return node.nodeValue ?? "";
    return node.childNodes.map(content).join("");
}
function makeNode(nodeType, nodeName, value, parent) {
    const node = {
        nodeType,
        nodeName,
        localName: localName(nodeName),
        nodeValue: value,
        textContent: "",
        childNodes: [],
        attributes: [],
        parentNode: parent,
    };
    return node;
}
function tagEnd(xml, start) {
    let quote = "";
    for (let index = start; index < xml.length; index++) {
        const character = xml[index];
        if (quote) {
            if (character === quote)
                quote = "";
        }
        else if (character === '"' || character === "'")
            quote = character;
        else if (character === ">")
            return index;
    }
    return -1;
}
export function parseXmlDocument(source) {
    if (typeof source !== "string" || source.length > 2 * 1024 * 1024 || /<!DOCTYPE|<!ENTITY/i.test(source))
        return invalid();
    const xml = source.charCodeAt(0) === 0xfeff ? source.slice(1) : source;
    const document = makeNode(9, "#document", null, null);
    const stack = [document];
    let root;
    let offset = 0;
    const appendText = (raw, cdata = false) => {
        if (!raw)
            return;
        const value = cdata ? raw : decodeEntities(raw);
        if (stack.length === 1) {
            if (value.trim())
                invalid();
            return;
        }
        const parent = stack.at(-1);
        const node = makeNode(cdata ? 4 : 3, cdata ? "#cdata-section" : "#text", value, parent);
        node.textContent = value;
        parent.childNodes.push(node);
    };
    while (offset < xml.length) {
        if (!xml.startsWith("<", offset)) {
            const end = xml.indexOf("<", offset);
            appendText(xml.slice(offset, end < 0 ? xml.length : end));
            offset = end < 0 ? xml.length : end;
            continue;
        }
        if (xml.startsWith("<!--", offset)) {
            const end = xml.indexOf("-->", offset + 4);
            if (end < 0 || xml.slice(offset + 4, end).includes("--"))
                invalid();
            offset = end + 3;
            continue;
        }
        if (xml.startsWith("<![CDATA[", offset)) {
            const end = xml.indexOf("]]>", offset + 9);
            if (end < 0)
                invalid();
            appendText(xml.slice(offset + 9, end), true);
            offset = end + 3;
            continue;
        }
        if (xml.startsWith("<?", offset)) {
            const end = xml.indexOf("?>", offset + 2);
            if (end < 0)
                invalid();
            offset = end + 2;
            continue;
        }
        if (xml.startsWith("<!", offset))
            invalid();
        const end = tagEnd(xml, offset + 1);
        if (end < 0)
            invalid();
        const body = xml.slice(offset + 1, end);
        if (body.startsWith("/")) {
            const name = body.slice(1).trim();
            if (!xmlName(name) || stack.length < 2 || stack.at(-1).nodeName !== name)
                invalid();
            const closed = stack.pop();
            closed.textContent = content(closed);
            offset = end + 1;
            continue;
        }
        const selfClosing = /\/\s*$/.test(body);
        const open = selfClosing ? body.replace(/\/\s*$/, "") : body;
        const nameMatch = /^\s*([^\s/>]+)/.exec(open);
        const name = nameMatch?.[1] ?? "";
        if (!xmlName(name) || (stack.length === 1 && root))
            invalid();
        const node = makeNode(1, name, null, stack.at(-1));
        let cursor = nameMatch[0].length;
        const seen = new Set();
        while (cursor < open.length) {
            while (/\s/.test(open[cursor] ?? ""))
                cursor++;
            if (cursor >= open.length)
                break;
            const attributeMatch = /^([^\s=/>]+)/.exec(open.slice(cursor));
            const attributeName = attributeMatch?.[1] ?? "";
            if (!xmlName(attributeName) || seen.has(attributeName))
                invalid();
            seen.add(attributeName);
            cursor += attributeName.length;
            while (/\s/.test(open[cursor] ?? ""))
                cursor++;
            if (open[cursor++] !== "=")
                invalid();
            while (/\s/.test(open[cursor] ?? ""))
                cursor++;
            const quote = open[cursor++];
            if (quote !== '"' && quote !== "'")
                invalid();
            const valueEnd = open.indexOf(quote, cursor);
            if (valueEnd < 0)
                invalid();
            const value = decodeEntities(open.slice(cursor, valueEnd));
            cursor = valueEnd + 1;
            node.attributes.push({ nodeType: 2, nodeName: attributeName, localName: localName(attributeName), nodeValue: value, textContent: value });
        }
        stack.at(-1).childNodes.push(node);
        if (stack.length === 1)
            root = node;
        if (!selfClosing)
            stack.push(node);
        else
            node.textContent = "";
        offset = end + 1;
    }
    if (stack.length !== 1 || !root)
        invalid();
    document.documentElement = root;
    document.textContent = content(document);
    return document;
}
function splitTopLevel(expression, delimiter) {
    const parts = [];
    let depth = 0;
    let quote = "";
    let start = 0;
    for (let index = 0; index < expression.length; index++) {
        const character = expression[index];
        if (quote) {
            if (character === quote)
                quote = "";
            continue;
        }
        if (character === '"' || character === "'")
            quote = character;
        else if (character === "[")
            depth++;
        else if (character === "]") {
            if (!depth)
                invalid();
            depth--;
        }
        else if (character === delimiter && !depth) {
            parts.push(expression.slice(start, index).trim());
            start = index + 1;
        }
    }
    if (quote || depth)
        invalid();
    parts.push(expression.slice(start).trim());
    return parts;
}
function descendants(nodes) {
    const result = [];
    const visit = (node) => { for (const child of node.childNodes) {
        result.push(child);
        visit(child);
    } };
    for (const node of nodes)
        visit(node);
    return result;
}
function matchesName(node, test) {
    if (test === "*")
        return node.nodeType === 1;
    if (test === "node()")
        return true;
    if (test === "text()")
        return node.nodeType === 3 || node.nodeType === 4;
    if (test === "comment()")
        return node.nodeType === 8;
    if (test === "local-name()")
        return node.nodeType === 1;
    if (node.nodeType !== 1)
        return false;
    return test.includes(":") ? node.nodeName === test : node.localName === test;
}
function predicateMatches(node, predicate, position) {
    if (/^\d+$/.test(predicate))
        return position === Number(predicate);
    const attribute = /^@([\w:.-]+)$/.exec(predicate);
    if (attribute)
        return node.attributes.some((item) => item.nodeName === attribute[1] || item.localName === attribute[1]);
    const attributeValue = /^@([\w:.-]+)\s*=\s*(['"])(.*?)\2$/.exec(predicate);
    if (attributeValue)
        return node.attributes.some((item) => (item.nodeName === attributeValue[1] || item.localName === attributeValue[1]) && item.nodeValue === attributeValue[3]);
    const localNameValue = /^local-name\(\)\s*=\s*(['"])(.*?)\1$/.exec(predicate);
    if (localNameValue)
        return node.localName === localNameValue[2];
    const textValue = /^text\(\)\s*=\s*(['"])(.*?)\1$/.exec(predicate);
    if (textValue)
        return node.textContent === textValue[2];
    return invalid();
}
function applyStep(nodes, step, axis) {
    if (!step)
        invalid();
    if (step.startsWith("@")) {
        const name = step.slice(1);
        const sources = axis === "descendant" ? nodes.flatMap((node) => [node, ...descendants([node])]) : nodes;
        return sources.flatMap((node) => node.attributes.filter((attribute) => name === "*" || attribute.nodeName === name || attribute.localName === name));
    }
    const match = /^([^[]+)((?:\[[^\]]+\])*)$/.exec(step);
    if (!match)
        invalid();
    const test = match[1].trim();
    const predicates = [...match[2].matchAll(/\[([^\]]+)\]/g)].map((entry) => entry[1].trim());
    const candidates = axis === "descendant" ? descendants(nodes) : nodes.flatMap((node) => node.childNodes);
    return candidates.filter((node) => matchesName(node, test)).filter((node, index, all) => predicates.every((predicate) => predicateMatches(node, predicate, all.indexOf(node) + 1)));
}
function evaluatePath(document, expression) {
    let source = expression.trim();
    if (!source || source.length > 2048)
        invalid();
    const absolute = source.startsWith("/");
    let nodes = [document];
    if (source.startsWith("//")) {
        source = source.slice(2);
    }
    else if (source.startsWith("/")) {
        source = source.slice(1);
    }
    else if (source.startsWith("./")) {
        source = source.slice(2);
    }
    const steps = [];
    let depth = 0;
    let quote = "";
    let start = 0;
    let axis = absolute && expression.trim().startsWith("//") ? "descendant" : "child";
    for (let index = 0; index <= source.length; index++) {
        const character = source[index] ?? "/";
        if (quote) {
            if (character === quote)
                quote = "";
            continue;
        }
        if (character === '"' || character === "'")
            quote = character;
        else if (character === "[")
            depth++;
        else if (character === "]")
            depth--;
        else if (character === "/" && !depth) {
            const step = source.slice(start, index).trim();
            if (step)
                steps.push({ name: step, axis });
            const descendant = source[index + 1] === "/";
            axis = descendant ? "descendant" : "child";
            if (descendant)
                index++;
            start = index + 1;
        }
    }
    const last = source.slice(start).trim();
    if (last)
        steps.push({ name: last, axis });
    if (!steps.length)
        return [document.documentElement];
    for (const step of steps) {
        if (step.name === ".")
            continue;
        if (step.name === "..")
            nodes = nodes.map((node) => node.parentNode).filter((node) => Boolean(node));
        else
            nodes = applyStep(nodes, step.name, step.axis);
    }
    return nodes;
}
export function selectXml(expression, document) {
    return [...new Set(splitTopLevel(expression, "|").flatMap((part) => evaluatePath(document, part)))];
}
