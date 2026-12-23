import { parseXmlDocument, selectXml, type XmlDocument } from "./xml.js";
import { formEntries, fromOctets, utf8Bytes } from "./bytes.js";
import { jsonArguments } from "./json.js";

export type BodyProcessor = "" | "URLENCODED" | "JSON" | "XML" | "MULTIPART";
export function bodyProcessor(headers: Headers): BodyProcessor {
  const type = headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  if (type === "application/x-www-form-urlencoded") return "URLENCODED";
  if (type === "application/json") return "JSON";
  if (type === "text/xml" || type === "application/xml") return "XML";
  if (type === "multipart/form-data") return "MULTIPART";
  return "";
}

type MultipartPartHeader = [string, string];
type MultipartFile = { name: string; filename: string; size: number };
type MultipartDelimiter = { start: number; contentStart: number; closing: boolean };

function multipartBoundary(headers: Headers): Uint8Array {
  const type = headers.get("content-type") ?? "";
  const boundary = /(?:^|;)\s*boundary=(?:"([^"\r\n]+)"|([^;\s]+))/i.exec(type);
  const token = boundary?.[1] ?? boundary?.[2];
  if (!token || token.length > 70 || !/^[\x20-\x7e]+$/.test(token))
    throw new Error("Invalid multipart boundary");
  return new TextEncoder().encode(`--${token}`);
}

function findBytes(bytes: Uint8Array, needle: Uint8Array, from: number): number {
  if (!needle.length) return from;
  let index = bytes.indexOf(needle[0]!, from);
  while (index >= 0 && index + needle.length <= bytes.length) {
    let matched = true;
    for (let offset = 1; offset < needle.length; offset++) {
      if (bytes[index + offset] !== needle[offset]) {
        matched = false;
        break;
      }
    }
    if (matched) return index;
    index = bytes.indexOf(needle[0]!, index + 1);
  }
  return -1;
}

function lineEndingLength(bytes: Uint8Array, index: number, end: number): number {
  if (index >= end) return 0;
  if (bytes[index] === 0x0a) return 1;
  if (bytes[index] === 0x0d && index + 1 < end && bytes[index + 1] === 0x0a) return 2;
  return 0;
}

function multipartDelimiters(bytes: Uint8Array, marker: Uint8Array): MultipartDelimiter[] {
  const delimiters: MultipartDelimiter[] = [];
  let from = 0;
  while (from < bytes.length) {
    const markerAt = findBytes(bytes, marker, from);
    if (markerAt < 0) break;
    let start = markerAt;
    if (markerAt > 0) {
      if (bytes[markerAt - 1] !== 0x0a) {
        from = markerAt + 1;
        continue;
      }
      start = markerAt - 1;
      if (start > 0 && bytes[start - 1] === 0x0d) start--;
    }

    let cursor = markerAt + marker.length;
    const closing = bytes[cursor] === 0x2d && bytes[cursor + 1] === 0x2d;
    if (closing) cursor += 2;
    while (bytes[cursor] === 0x20 || bytes[cursor] === 0x09) cursor++;
    const endingLength = lineEndingLength(bytes, cursor, bytes.length);
    if (!endingLength && cursor !== bytes.length) {
      from = markerAt + 1;
      continue;
    }
    delimiters.push({ start, contentStart: cursor + endingLength, closing });
    if (delimiters.length > 129) throw new Error("Multipart part limit exceeded");
    if (closing) break;
    from = cursor + endingLength;
  }
  if (!delimiters.length || !delimiters.at(-1)?.closing)
    throw new Error("Malformed multipart body");
  return delimiters;
}

function headerSeparator(bytes: Uint8Array, start: number, end: number): { index: number; length: number } | undefined {
  for (let index = start; index < end; index++) {
    const firstLength = lineEndingLength(bytes, index, end);
    if (!firstLength) continue;
    const secondIndex = index + firstLength;
    const secondLength = lineEndingLength(bytes, secondIndex, end);
    if (secondLength) return { index, length: firstLength + secondLength };
  }
  return undefined;
}

function addMultipartPart(
  headerText: string,
  contentLength: number,
  contentBytes: Uint8Array,
  args: [string, string][],
  files: MultipartFile[],
  partHeaders: MultipartPartHeader[],
) {
  const lines = headerText.split(/\r?\n/);
  const dispositions = lines.filter((line) => /^content-disposition:/i.test(line));
  const disposition = dispositions[0];
  if (dispositions.length !== 1) throw new Error("Ambiguous multipart disposition");
  for (const line of lines) {
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+:[^\0\r\n]*$/.test(line))
      throw new Error("Invalid multipart header");
  }
  const parameter = (name: "name" | "filename") => {
    const pattern = name === "name"
      ? /(?:^|;)\s*name=(?:"((?:\\.|[^"\\\r\n])*)"|([^;\s]*))/i
      : /(?:^|;)\s*filename=(?:"((?:\\.|[^"\\\r\n])*)"|([^;\s]*))/i;
    const match = pattern.exec(disposition ?? "");
    return match ? (match[1] ?? match[2] ?? "").replace(/\\(["\\])/g, "$1") : undefined;
  };
  const name = parameter("name");
  if (name === undefined) throw new Error("Multipart field name missing");
  const filename = parameter("filename");
  for (const line of lines) partHeaders.push([name, line]);
  if (filename !== undefined) files.push({ name, filename, size: contentLength });
  else args.push([name, fromOctets(contentBytes)]);
}

function parseMultipartBytes(bytes: Uint8Array, marker: Uint8Array) {
  const args: [string, string][] = [];
  const files: MultipartFile[] = [];
  const partHeaders: MultipartPartHeader[] = [];
  const delimiters = multipartDelimiters(bytes, marker);
  for (let index = 0; index < delimiters.length - 1; index++) {
    const opening = delimiters[index]!;
    const next = delimiters[index + 1]!;
    const separator = headerSeparator(bytes, opening.contentStart, next.start);
    if (!separator || separator.index - opening.contentStart > 16384)
      throw new Error("Invalid multipart part headers");
    const headerText = fromOctets(bytes.subarray(opening.contentStart, separator.index));
    const contentStart = separator.index + separator.length;
    if (contentStart > next.start) throw new Error("Invalid multipart part");
    addMultipartPart(
      headerText,
      next.start - contentStart,
      bytes.subarray(contentStart, next.start),
      args,
      files,
      partHeaders,
    );
  }
  return { args, files, partHeaders };
}

export function parseBody(
  body: string,
  headers: Headers,
  processor: BodyProcessor,
  bytes?: Uint8Array,
  maxBodyBytes = 2 * 1024 * 1024,
  byteString?: string,
) {
  const args: [string, string][] = [];
  const files: { name: string; filename: string; size: number }[] = [];
  const partHeaders: [string, string][] = [];
  let xml: XmlDocument | undefined;
  if (!body && (!bytes || bytes.length === 0)) return { args, files, partHeaders, xml };
  if ((bytes?.length ?? new TextEncoder().encode(body).length) > maxBodyBytes)
    throw new Error("SecLang body limit exceeded");
  if (processor === "MULTIPART") {
    const multipartBytes = bytes ?? new TextEncoder().encode(body);
    const parsed = parseMultipartBytes(multipartBytes, multipartBoundary(headers));
    args.push(...parsed.args);
    files.push(...parsed.files);
    partHeaders.push(...parsed.partHeaders);
    return { args, files, partHeaders, xml };
  }
  const binary = processor === "URLENCODED"
    ? bytes ? (byteString ?? fromOctets(bytes)) : utf8Bytes(body)
    : undefined;
  if (processor === "URLENCODED" && binary !== undefined) args.push(...formEntries(binary, true));
  if (bytes && (processor === "JSON" || processor === "XML"))
    body = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  if (processor === "JSON" && body) {
    args.push(
      ...jsonArguments(body).map(
        ([path, value]) => [utf8Bytes(path), utf8Bytes(value)] as [string, string],
      ),
    );
  }
  if (processor === "XML" && body) {
    if (/<!DOCTYPE|<!ENTITY/i.test(body)) throw new Error("XML DTD/entities are disabled");
    xml = parseXmlDocument(body);
  }
  return { args, files, partHeaders, xml };
}

export function xmlValues(
  document: NonNullable<ReturnType<typeof parseBody>["xml"]>,
  expression: string,
): [string, string][] {
  const result = selectXml(expression, document);
  return result.map((value, index) => [
    String(index),
    typeof value === "object" && value !== null
      ? (value.textContent ?? "")
      : String(value),
  ]);
}
