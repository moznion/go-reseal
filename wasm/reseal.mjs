// A wrapper of the WebAssembly module for Node.js, and the example for
// wrappers in other languages. docs/wasm.md specifies the interface.
import { WASI } from "node:wasi";

const ABI_VERSION = 1;
// The largest request the module takes.
const MAX_REQUEST_SIZE = 2 << 20;
const STATUS = [
  "ok", "invalid request", "invalid scope", "invalid format",
  "invalid length", "key unavailable", "authentication failed",
];

export class ResealError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "ResealError";
    this.status = STATUS[status] ?? `status ${status}`;
  }
}

// One field of a request: its length as a big-endian uint32, then its bytes.
// Text is refused when it is not well-formed: Buffer would replace the bad
// part, and two different identifiers could become the same.
function field(value) {
  if (typeof value === "string" && !value.isWellFormed()) {
    throw new TypeError("a string is not well-formed Unicode");
  }
  if (typeof value !== "string" && !(value instanceof Uint8Array)) {
    throw new TypeError("a field is neither a string nor a Uint8Array");
  }
  // A view of the bytes, not a copy: a copy of the key would stay in memory.
  const bytes = typeof value === "string"
    ? Buffer.from(value)
    : Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  return [length, bytes];
}

function encode({ key, keyName, purpose, record = [] }, value) {
  // Text is no key: 16 bytes in hexadecimal digits are 32 characters, and
  // would pass as a key of 32 bytes.
  if (!(key instanceof Uint8Array)) throw new TypeError("the key is not a Uint8Array");
  // A string would be spread into one identifier per character.
  if (!Array.isArray(record)) throw new TypeError("the record is not an array");
  return Buffer.concat([key, keyName, purpose, value, ...record].flatMap(field));
}

export class Reseal {
  #exports;

  static async load(wasm) {
    const wasi = new WASI({ version: "preview1" });
    const { instance } = await WebAssembly.instantiate(wasm, wasi.getImportObject());
    wasi.initialize(instance);
    const version = instance.exports.reseal_abi_version();
    if (version !== ABI_VERSION) throw new Error(`the module has interface version ${version}`);
    const reseal = new Reseal();
    reseal.#exports = instance.exports;
    return reseal;
  }

  // scope: { key, keyName, purpose, record }. record lists the identifiers
  // of the record in the fixed order of the purpose.
  encrypt(scope, generation, plaintext) {
    checkGeneration(generation);
    return this.#call("reseal_encrypt", encode(scope, plaintext), generation);
  }

  decrypt(scope, stored) {
    checkStored(stored);
    return this.#call("reseal_decrypt", encode(scope, stored));
  }

  // For values that belong to no record.
  encryptUnbound(scope, generation, plaintext) {
    checkGeneration(generation);
    return this.#call("reseal_encrypt_unbound", encode(scope, plaintext), generation);
  }

  decryptUnbound(scope, stored) {
    checkStored(stored);
    return this.#call("reseal_decrypt_unbound", encode(scope, stored));
  }

  // The generation a stored value names, to select its key. Not authenticated.
  generation(stored) {
    checkStored(stored);
    return this.#call("reseal_generation", Buffer.from(stored)).readUInt32BE(); // a copy: #call overwrites it
  }

  #call(operation, request, ...args) {
    const module = this.#exports;
    if (module === null) {
      request.fill(0);
      throw new Error("the module stopped in an earlier call; load it again");
    }
    try {
      // WebAssembly would silently reduce a larger size to 32 bits.
      const at = request.length > MAX_REQUEST_SIZE ? 0 : module.reseal_request(request.length);
      if (at === 0) throw new ResealError(1, "the request is empty or too large");
      // memory.buffer is read again after every call: a call can grow the
      // memory, which detaches the previous buffer.
      new Uint8Array(module.memory.buffer).set(request, at >>> 0);
      const status = module[operation](...args);
      const from = module.reseal_result() >>> 0;
      const size = module.reseal_result_size() >>> 0;
      const result = Buffer.from(new Uint8Array(module.memory.buffer, from, size)); // a copy
      module.reseal_clear();
      if (status !== 0) throw new ResealError(status, result.toString());
      return result;
    } catch (error) {
      // Anything else is a trap: the state of the instance is unknown.
      if (!(error instanceof ResealError)) this.#exports = null;
      throw error;
    } finally {
      request.fill(0);
    }
  }
}

// Buffer.from would share the memory of an ArrayBuffer instead of copying it.
function checkStored(stored) {
  if (!(stored instanceof Uint8Array)) throw new TypeError("the stored value is not a Uint8Array");
}

// WebAssembly would silently reduce another number to 32 bits.
function checkGeneration(generation) {
  if (!Number.isInteger(generation) || generation < 1 || generation > 0xffffffff) {
    throw new RangeError("the generation is not an integer from 1 to 4294967295");
  }
}
