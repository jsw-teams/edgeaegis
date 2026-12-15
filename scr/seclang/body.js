import { parseXmlDocument, selectXml } from "./xml.js";
import { formEntries, fromOctets, utf8Bytes } from "./bytes.js";
import { jsonArguments } from "./json.js";
export function bodyProcessor(headers) {
    const type = headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
    if (type === "application/x-www-form-urlencoded")
        return "URLENCODED";
    if (type === "application/json")
        return "JSON";
    if (type === "text/xml" || type === "application/xml")
        return "XML";
    if (type === "multipart/form-data")
        return "MULTIPART";
    return "";
}
export function parseBody(body, headers, processor, bytes, maxBodyBytes = 2 * 1024 * 1024, byteString) {
    const args = [];
    const files = [];
    const partHeaders = [];
    let xml;
    if (!body && (!bytes || bytes.length === 0))
        return { args, files, partHeaders, xml };
    if ((bytes?.length ?? new TextEncoder().encode(body).length) > maxBodyBytes)
        throw new Error("SecLang body limit exceeded");
    const binary = bytes ? (byteString ?? fromOctets(bytes)) : utf8Bytes(body);
    if (processor === "URLENCODED")
        args.push(...formEntries(binary, true));
    if (bytes && (processor === "JSON" || processor === "XML"))
        body = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    if (processor === "JSON" && body) {
        args.push(...jsonArguments(body).map(([path, value]) => [utf8Bytes(path), utf8Bytes(value)]));
    }
    if (processor === "XML" && body) {
        if (/<!DOCTYPE|<!ENTITY/i.test(body))
            throw new Error("XML DTD/entities are disabled");
        xml = parseXmlDocument(body);
    }
    if (processor === "MULTIPART" && binary) {
        body = binary;
        const type = headers.get("content-type") ?? "";
        const boundary = /(?:^|;)\s*boundary=(?:"([^"\r\n]+)"|([^;\s]+))/i.exec(type);
        const token = boundary?.[1] ?? boundary?.[2];
        if (!token || token.length > 70 || !/^[\x20-\x7e]+$/.test(token))
            throw new Error("Invalid multipart boundary");
        const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const delimiters = [];
        for (const match of body.matchAll(new RegExp(`(?:^|\\r?\\n)--${escaped}(--)?[ \\t]*(?:\\r?\\n|$)`, "g"))) {
            delimiters.push(match);
            if (delimiters.length > 129)
                throw new Error("Multipart part limit exceeded");
            if (match[1])
                break;
        }
        if (!delimiters.length || !delimiters.at(-1)?.[1])
            throw new Error("Malformed multipart body");
        for (let i = 0; i < delimiters.length - 1; i++) {
            const opening = delimiters[i], next = delimiters[i + 1];
            const part = body.slice(opening.index + opening[0].length, next.index);
            const separator = /\r?\n\r?\n/.exec(part), end = separator?.index ?? -1;
            if (end < 0 || end > 16384)
                throw new Error("Invalid multipart part headers");
            const lines = part.slice(0, end).split(/\r?\n/);
            const disposition = lines.find((line) => /^content-disposition:/i.test(line));
            if (lines.filter((line) => /^content-disposition:/i.test(line)).length !== 1)
                throw new Error("Ambiguous multipart disposition");
            const parameter = (name) => {
                const pattern = name === "name"
                    ? /(?:^|;)\s*name=(?:"((?:\\.|[^"\\\r\n])*)"|([^;\s]*))/i
                    : /(?:^|;)\s*filename=(?:"((?:\\.|[^"\\\r\n])*)"|([^;\s]*))/i;
                const match = pattern.exec(disposition ?? "");
                return match ? (match[1] ?? match[2] ?? "").replace(/\\(["\\])/g, "$1") : undefined;
            };
            const name = parameter("name");
            if (name === undefined)
                throw new Error("Multipart field name missing");
            const filename = parameter("filename");
            for (const line of lines) {
                if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+:[^\0\r\n]*$/.test(line))
                    throw new Error("Invalid multipart header");
                partHeaders.push([name, line]);
            }
            const content = part.slice(end + separator[0].length);
            if (filename !== undefined)
                files.push({
                    name,
                    filename,
                    size: content.length,
                });
            else
                args.push([name, content]);
        }
    }
    return { args, files, partHeaders, xml };
}
export function xmlValues(document, expression) {
    const result = selectXml(expression, document);
    return result.map((value, index) => [
        String(index),
        typeof value === "object" && value !== null
            ? (value.textContent ?? "")
            : String(value),
    ]);
}
