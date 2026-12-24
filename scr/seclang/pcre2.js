export class PCRE2Error extends Error {
    code;
    constructor(message, code) {
        super(message);
        this.code = code;
        this.name = "PCRE2Error";
    }
}
const SCRATCH_INPUT_SIZE = 4096;
const SCRATCH_OUTPUT_SIZE = 16384;
const MATCH_INPUT_CACHE_LIMIT = 2 * 1024 * 1024;
const MATCH_INPUT_CACHE_MAX_ENTRIES = 16;
const MATCH_INPUT_CACHE_MAX_BYTES = 4 * 1024 * 1024;
const MATCH_INPUT_REUSE_LIMIT = 256 * 1024;
/** Pass a statically imported WebAssembly.Module in Workers; bytes also work in Node.js. */
export async function createPCRE2Backend(module, options = {}) {
    const compiled = module instanceof WebAssembly.Module
        ? module
        : await WebAssembly.compile(module);
    return createPCRE2BackendSync(compiled, options);
}
/** Instantiate a compiled module only after a CRS regex survives its prefilter. */
export function createPCRE2BackendSync(module, { matchLimit = 100_000, depthLimit = 1_000, memoryLimit = 64 * 1024 * 1024 } = {}) {
    if (!(module instanceof WebAssembly.Module))
        throw new TypeError("PCRE2 requires a compiled WebAssembly.Module");
    if (![matchLimit, depthLimit, memoryLimit].every((n) => Number.isSafeInteger(n) && n > 0))
        throw new Error("Invalid PCRE2 resource limits");
    let exports;
    let cachedBuffer = null;
    let cachedMem = new Uint8Array(0);
    const imports = {
        env: {
            emscripten_resize_heap(size) {
                if (!exports || size > memoryLimit)
                    return 0;
                const memory = exports.memory;
                try {
                    memory.grow(Math.max(0, Math.ceil((size - memory.buffer.byteLength) / 65536)));
                    return 1;
                }
                catch {
                    return 0;
                }
            },
            emscripten_notify_memory_growth() { },
        },
    };
    const instance = new WebAssembly.Instance(module, imports);
    exports = instance.exports;
    if (exports.memory.buffer.byteLength > memoryLimit)
        throw new Error("PCRE2 memory limit too small");
    if (exports.__wasm_call_ctors)
        exports.__wasm_call_ctors();
    else if (exports._initialize)
        exports._initialize();
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    function mem() {
        const buffer = exports.memory.buffer;
        if (buffer !== cachedBuffer) {
            cachedBuffer = buffer;
            cachedMem = new Uint8Array(buffer);
        }
        return cachedMem;
    }
    function allocate(size) {
        const ptr = exports.malloc(size);
        if (!ptr)
            throw new PCRE2Error("PCRE2 allocation failed");
        return ptr;
    }
    function writeByteString(value, ptr, length) {
        const view = mem();
        if (length < 256) {
            for (let i = 0; i < length; i++) {
                const code = value.charCodeAt(i);
                if (code > 255)
                    throw new Error("SecLang byte string contains a non-byte character");
                view[ptr + i] = code;
            }
            view[ptr + length] = 0;
            return;
        }
        const encoded = encoder.encodeInto(value, view.subarray(ptr, ptr + length));
        if (encoded.read !== length || encoded.written !== length) {
            for (let i = 0; i < length; i++) {
                const code = value.charCodeAt(i);
                if (code > 255)
                    throw new Error("SecLang byte string contains a non-byte character");
                view[ptr + i] = code;
            }
        }
        view[ptr + length] = 0;
    }
    // Reusable scratch buffers eliminate 2x malloc/free per regex evaluation on Cloudflare Workers.
    const scratchInputPtr = allocate(SCRATCH_INPUT_SIZE + 1);
    const scratchMatchInputPtr = allocate(SCRATCH_INPUT_SIZE + 1);
    const scratchOutputPtr = allocate(SCRATCH_OUTPUT_SIZE);
    const scratchInfoPtr = allocate(256);
    const scratchOffsetPtr = allocate(4);
    let cachedMatchValue;
    let cachedMatchPtr = 0;
    let cachedMatchLength = 0;
    let cachedMatchOwned = false;
    const cachedLargeMatchInputs = new Map();
    let cachedLargeMatchInputBytes = 0;
    let reusableLargeMatchInput;
    function textAt(ptr, capacity) {
        const bytes = mem().subarray(ptr, ptr + capacity);
        const nul = bytes.indexOf(0);
        if (nul < 0)
            throw new PCRE2Error("Unterminated PCRE2 output");
        return decoder.decode(bytes.subarray(0, nul));
    }
    function writeBinary(value) {
        const length = value.length;
        const owned = length > SCRATCH_INPUT_SIZE;
        const ptr = owned ? allocate(length + 1) : scratchInputPtr;
        try {
            writeByteString(value, ptr, length);
        }
        catch (error) {
            if (owned)
                exports.free(ptr);
            throw error;
        }
        return { ptr, length, owned };
    }
    function writeMatchInput(value) {
        const length = value.length;
        if (length > SCRATCH_INPUT_SIZE) {
            const cached = cachedLargeMatchInputs.get(value);
            if (cached) {
                cachedLargeMatchInputs.delete(value);
                cachedLargeMatchInputs.set(value, cached);
                return { ptr: cached.ptr, length: cached.length, owned: false };
            }
            if (length <= MATCH_INPUT_CACHE_LIMIT &&
                length + 1 <= MATCH_INPUT_CACHE_MAX_BYTES) {
                while (cachedLargeMatchInputs.size >= MATCH_INPUT_CACHE_MAX_ENTRIES ||
                    cachedLargeMatchInputBytes + length + 1 > MATCH_INPUT_CACHE_MAX_BYTES) {
                    const oldest = cachedLargeMatchInputs.keys().next().value;
                    if (oldest === undefined)
                        break;
                    const entry = cachedLargeMatchInputs.get(oldest);
                    cachedLargeMatchInputs.delete(oldest);
                    cachedLargeMatchInputBytes -= entry.capacity;
                    exports.free(entry.ptr);
                }
                let ptr;
                let capacity;
                if (reusableLargeMatchInput && reusableLargeMatchInput.capacity >= length + 1) {
                    ({ ptr, capacity } = reusableLargeMatchInput);
                    reusableLargeMatchInput = undefined;
                }
                else {
                    ptr = allocate(length + 1);
                    capacity = length + 1;
                }
                try {
                    writeByteString(value, ptr, length);
                }
                catch (error) {
                    if (capacity <= MATCH_INPUT_REUSE_LIMIT)
                        reusableLargeMatchInput = { ptr, capacity };
                    else
                        exports.free(ptr);
                    throw error;
                }
                cachedLargeMatchInputs.set(value, { ptr, length, capacity });
                cachedLargeMatchInputBytes += capacity;
                return { ptr, length, owned: false };
            }
            return writeBinary(value);
        }
        if (value === cachedMatchValue)
            return { ptr: cachedMatchPtr, length: cachedMatchLength, owned: false };
        cachedMatchValue = undefined;
        cachedMatchPtr = 0;
        cachedMatchLength = 0;
        cachedMatchOwned = false;
        const ptr = scratchMatchInputPtr;
        writeByteString(value, ptr, length);
        cachedMatchValue = value;
        cachedMatchPtr = ptr;
        cachedMatchLength = length;
        cachedMatchOwned = false;
        return { ptr, length, owned: false };
    }
    function writePattern(value, binary = false) {
        if (binary)
            return writeBinary(value);
        const bytes = encoder.encode(value);
        const owned = bytes.length > SCRATCH_INPUT_SIZE;
        const ptr = owned ? allocate(bytes.length + 1) : scratchInputPtr;
        const view = mem();
        view.set(bytes, ptr);
        view[ptr + bytes.length] = 0;
        return { ptr, length: bytes.length, owned };
    }
    return {
        reset() {
            if (cachedMatchOwned)
                exports.free(cachedMatchPtr);
            let reusable = reusableLargeMatchInput;
            for (const entry of cachedLargeMatchInputs.values()) {
                if (entry.capacity <= MATCH_INPUT_REUSE_LIMIT && (!reusable || entry.capacity > reusable.capacity))
                    reusable = { ptr: entry.ptr, capacity: entry.capacity };
            }
            for (const { ptr } of cachedLargeMatchInputs.values())
                if (ptr !== reusable?.ptr)
                    exports.free(ptr);
            if (reusableLargeMatchInput && reusableLargeMatchInput.ptr !== reusable?.ptr)
                exports.free(reusableLargeMatchInput.ptr);
            cachedLargeMatchInputs.clear();
            cachedLargeMatchInputBytes = 0;
            reusableLargeMatchInput = reusable;
            if (reusable)
                mem().fill(0, reusable.ptr, reusable.ptr + reusable.capacity);
            cachedMatchValue = undefined;
            cachedMatchPtr = 0;
            cachedMatchLength = 0;
            cachedMatchOwned = false;
        },
        compile(pattern, { binary = false } = {}) {
            const encoded = writePattern(pattern, binary);
            let ptr = 0;
            try {
                // SecLang uses DOTALL and DOLLAR_ENDONLY by default; inline flags may override them.
                ptr = exports.pcre2_wasm_compile(encoded.ptr, encoded.length, 0x30, scratchInfoPtr, scratchOffsetPtr, 0);
                if (!ptr)
                    throw new PCRE2Error(`PCRE2 compile: ${textAt(scratchInfoPtr, 256)}`);
            }
            finally {
                if (encoded.owned)
                    exports.free(encoded.ptr);
            }
            let count;
            try {
                if (exports.pcre2_wasm_pattern_info(ptr, scratchInfoPtr, 256) < 0)
                    throw new PCRE2Error("PCRE2 pattern info failed");
                count = JSON.parse(textAt(scratchInfoPtr, 256)).captureCount;
            }
            catch (error) {
                exports.pcre2_wasm_free(ptr);
                throw error;
            }
            return {
                groupCount: () => count,
                test(value) {
                    if (!ptr)
                        throw new PCRE2Error("PCRE2 pattern was destroyed");
                    const input = writeMatchInput(value);
                    try {
                        const rc = exports.pcre2_wasm_test
                            ? exports.pcre2_wasm_test(ptr, input.ptr, input.length, matchLimit, depthLimit)
                            : exports.pcre2_wasm_match(ptr, input.ptr, input.length, scratchOutputPtr, SCRATCH_OUTPUT_SIZE, matchLimit, depthLimit, 0, 0, 0, 0);
                        if (rc === -999)
                            return true;
                        if (rc < -2) {
                            exports.pcre2_wasm_error_message(rc, scratchOutputPtr, SCRATCH_OUTPUT_SIZE);
                            throw new PCRE2Error(`PCRE2 match: ${textAt(scratchOutputPtr, SCRATCH_OUTPUT_SIZE)}`, rc);
                        }
                        return rc > 0;
                    }
                    finally {
                        if (input.owned)
                            exports.free(input.ptr);
                    }
                },
                destroy() {
                    if (ptr)
                        exports.pcre2_wasm_free(ptr);
                    ptr = 0;
                },
                matcher(value) {
                    let result = null;
                    return {
                        find() {
                            if (!ptr)
                                throw new PCRE2Error("PCRE2 pattern was destroyed");
                            const input = writeMatchInput(value);
                            try {
                                for (let size = SCRATCH_OUTPUT_SIZE; size <= 8 * 1024 * 1024; size *= 2) {
                                    const ownedOutput = size > SCRATCH_OUTPUT_SIZE;
                                    const output = ownedOutput ? allocate(size) : scratchOutputPtr;
                                    try {
                                        const rc = exports.pcre2_wasm_match(ptr, input.ptr, input.length, output, size, matchLimit, depthLimit, 0, 0, 0, 0);
                                        if (rc === -999)
                                            continue;
                                        if (rc < -2) {
                                            exports.pcre2_wasm_error_message(rc, output, size);
                                            throw new PCRE2Error(`PCRE2 match: ${textAt(output, size)}`, rc);
                                        }
                                        if (rc > 0) {
                                            const bytes = mem().subarray(output, output + size);
                                            const end = bytes.indexOf(0);
                                            if (end < 0)
                                                throw new PCRE2Error("Unterminated PCRE2 match output");
                                            let binary = "";
                                            for (let i = 0; i < end; i += 8192)
                                                binary += String.fromCharCode(...bytes.subarray(i, Math.min(end, i + 8192)));
                                            result = JSON.parse(binary);
                                        }
                                        else
                                            result = null;
                                        return result !== null;
                                    }
                                    finally {
                                        if (ownedOutput)
                                            exports.free(output);
                                    }
                                }
                                throw new PCRE2Error("PCRE2 capture output exceeds limit");
                            }
                            finally {
                                if (input.owned)
                                    exports.free(input.ptr);
                            }
                        },
                        group(index) {
                            if (!result)
                                throw new PCRE2Error("No successful PCRE2 match");
                            return index === 0 ? result.match : (result.groups[index - 1] ?? null);
                        },
                    };
                },
            };
        },
    };
}
