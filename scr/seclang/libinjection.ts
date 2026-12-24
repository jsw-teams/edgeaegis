export interface InjectionDetectors {
  sqli(value: string): { matched: boolean; fingerprint: string };
  xss(value: string): boolean;
  reset?(): void;
}

const SCRATCH_INPUT_SIZE = 4096;
const LARGE_INPUT_REUSE_LIMIT = 256 * 1024;

/** Only tokenizer/detector primitives are imported; SecLang execution stays first-party. */
export async function createInjectionDetectors(
  module: WebAssembly.Module | BufferSource,
): Promise<InjectionDetectors> {
  const compiled = module instanceof WebAssembly.Module
    ? module
    : await WebAssembly.compile(module as BufferSource);
  return createInjectionDetectorsSync(compiled);
}

/** Instantiate only when a CRS SQLi/XSS detector operator is actually reached. */
export function createInjectionDetectorsSync(module: WebAssembly.Module): InjectionDetectors {
  if (!(module instanceof WebAssembly.Module))
    throw new TypeError("libinjection requires a compiled WebAssembly.Module");
  const instance = new WebAssembly.Instance(module, {});
  const api = instance.exports as unknown as {
    memory: WebAssembly.Memory;
    malloc(size: number): number;
    free(ptr: number): void;
    libinjection_sqli(ptr: number, length: number, fingerprint: number): number;
    libinjection_xss(ptr: number, length: number): number;
    _initialize?(): void;
  };
  api._initialize?.();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  let cachedBuffer: ArrayBuffer | null = null;
  let cachedMem = new Uint8Array(0);
  function mem(): Uint8Array {
    const buffer = api.memory.buffer;
    if (buffer !== cachedBuffer) {
      cachedBuffer = buffer;
      cachedMem = new Uint8Array(buffer);
    }
    return cachedMem;
  }
  const scratchPtr = api.malloc(SCRATCH_INPUT_SIZE + 1);
  const fpPtr = api.malloc(8);
  if (!scratchPtr || !fpPtr) throw new Error("Libinjection allocation failed");
  let reusableLargeInput: { ptr: number; capacity: number } | undefined;

  function inspect<T>(value: string, fn: (ptr: number, length: number) => T): T {
    const length = value.length;
    if (length > 2 * 1024 * 1024) throw new Error("Libinjection input exceeds limit");
    let owned = false;
    let ptr = scratchPtr;
    if (length > SCRATCH_INPUT_SIZE) {
      if (length <= LARGE_INPUT_REUSE_LIMIT) {
        if (!reusableLargeInput || reusableLargeInput.capacity < length + 1) {
          const next = api.malloc(length + 1);
          if (!next) throw new Error("Libinjection allocation failed");
          if (reusableLargeInput) api.free(reusableLargeInput.ptr);
          reusableLargeInput = { ptr: next, capacity: length + 1 };
        }
        ptr = reusableLargeInput.ptr;
      } else {
        ptr = api.malloc(length + 1);
        owned = true;
      }
    }
    if (!ptr) throw new Error("Libinjection allocation failed");
    try {
      const view = mem();
      const encoded = encoder.encodeInto(value, view.subarray(ptr, ptr + length));
      if (encoded.read !== length || encoded.written !== length) {
        for (let i = 0; i < length; i++) {
          const code = value.charCodeAt(i);
          if (code > 255) throw new Error("SecLang byte string contains a non-byte character");
          view[ptr + i] = code;
        }
      }
      return fn(ptr, length);
    } finally {
      if (owned) api.free(ptr);
    }
  }
  return {
    reset() {
      if (reusableLargeInput)
        mem().fill(0, reusableLargeInput.ptr, reusableLargeInput.ptr + reusableLargeInput.capacity);
    },
    sqli(value) {
      return inspect(value, (ptr, length) => {
        const rc = api.libinjection_sqli(ptr, length, fpPtr);
        if (rc < 0) throw new Error("Libinjection SQLi error");
        if (rc !== 1) return { matched: false, fingerprint: "" };
        const buffer = mem().subarray(fpPtr, fpPtr + 8);
        const end = buffer.indexOf(0);
        if (end < 0) throw new Error("Libinjection fingerprint is unterminated");
        return {
          matched: true,
          fingerprint: decoder.decode(buffer.subarray(0, end)),
        };
      });
    },
    xss(value) {
      return inspect(value, (ptr, length) => {
        const rc = api.libinjection_xss(ptr, length);
        if (rc < 0) throw new Error("Libinjection XSS error");
        return rc === 1;
      });
    },
  };
}
