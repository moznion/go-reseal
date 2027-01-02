// Tests the built module through the wrapper for Node.js:
//
//   wasm/build.sh /tmp/reseal.wasm
//   RESEAL_WASM=/tmp/reseal.wasm node --test wasm/reseal.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { WASI } from "node:wasi";
import { Reseal } from "./reseal.mjs";

const wasm = readFileSync(process.env.RESEAL_WASM);
const reseal = await Reseal.load(wasm);
const hex = (s) => Buffer.from(s, "hex");
const scope = () => ({
  key: Buffer.alloc(32, 7), keyName: "pii", purpose: "account.email.v1", record: ["tenant-7", "user-42"],
});

test("the module imports nothing but WASI", async () => {
  const modules = new Set(WebAssembly.Module.imports(new WebAssembly.Module(wasm)).map((i) => i.module));
  assert.deepEqual([...modules], ["wasi_snapshot_preview1"]);
});

test("the module has the exports of docs/wasm.md", () => {
  const doc = readFileSync(new URL("../docs/wasm.md", import.meta.url), "utf8");
  const documented = [...doc.matchAll(/^\| `(reseal_\w+)\(/gm)].map((m) => m[1]);
  const exported = WebAssembly.Module.exports(new WebAssembly.Module(wasm)).map((e) => e.name);
  assert.deepEqual(exported.sort(), [...documented, "_initialize", "memory"].sort());
});

test("every argument refuses every wrong type", () => {
  const stored = reseal.encrypt(scope(), 1, "alice");
  const text = "0".repeat(32);
  const wrong = [null, 5, 5n, true, {}, [1, 2], new ArrayBuffer(32), new DataView(new ArrayBuffer(32)), new Uint16Array(16)];
  const cases = {
    key: [(v) => reseal.encrypt({ ...scope(), key: v }, 1, "x"), [...wrong, undefined, text]],
    keyName: [(v) => reseal.encrypt({ ...scope(), keyName: v }, 1, "x"), [...wrong, undefined]],
    purpose: [(v) => reseal.encrypt({ ...scope(), purpose: v }, 1, "x"), [...wrong, undefined]],
    record: [(v) => reseal.encrypt({ ...scope(), record: v }, 1, "x"), [...wrong, text]],
    "unbound record": [(v) => reseal.encryptUnbound({ ...scope(), record: v }, 1, "x"), [...wrong, text]],
    identifier: [(v) => reseal.encrypt({ ...scope(), record: [v] }, 1, "x"), [...wrong, undefined]],
    plaintext: [(v) => reseal.encrypt(scope(), 1, v), [...wrong, undefined]],
    "stored value": [(v) => reseal.decrypt(scope(), v), [...wrong, undefined, text]],
    "unbound stored value": [(v) => reseal.decryptUnbound(scope(), v), [...wrong, undefined, text]],
    "stored value of generation": [(v) => reseal.generation(v), [...wrong, undefined, text]],
  };
  for (const [name, [call, values]] of Object.entries(cases)) {
    values.forEach((v, i) => assert.throws(() => call(v), TypeError, `${name}, value ${i}`));
  }
  for (const v of [undefined, null, "1", 1n, 0, -1, 1.5, NaN, 2 ** 32]) {
    assert.throws(() => reseal.encrypt(scope(), v, "x"), RangeError);
    assert.throws(() => reseal.encryptUnbound(scope(), v, "x"), RangeError);
  }
  assert.equal(reseal.decrypt(scope(), stored).toString(), "alice"); // still usable
});

test("the fixed vectors decrypt, except with the key of zero bytes", () => {
  const vectors = JSON.parse(readFileSync(new URL("../testdata/v1_vectors.json", import.meta.url)));
  assert.ok(vectors.some((v) => v.record) && vectors.some((v) => !v.record));
  const refused = [];
  for (const v of vectors) {
    const s = { key: hex(v.key_hex), keyName: v.key_name, purpose: v.purpose ?? v.id, record: v.record };
    const decrypt = (s) => (v.record ? reseal.decrypt(s, hex(v.ciphertext_hex)) : reseal.decryptUnbound(s, hex(v.ciphertext_hex)));
    assert.equal(reseal.generation(hex(v.ciphertext_hex)), v.generation);
    if (s.key.every((b) => b === 0)) {
      assert.throws(() => decrypt(s), { status: "key unavailable" });
      refused.push(v.record ? "bound" : "unbound");
      continue;
    }
    assert.equal(decrypt(s).toString("hex"), v.plaintext_hex);
    assert.throws(() => decrypt({ ...s, purpose: `${s.purpose}x` }), { status: "authentication failed" });
  }
  assert.deepEqual(refused.sort(), ["bound", "unbound"]);
});

test("values round-trip, each with its own nonce", () => {
  for (const size of [0, 5, 1 << 20]) {
    const plaintext = Buffer.alloc(size, 1);
    const stored = reseal.encrypt(scope(), 0xffffffff, plaintext);
    assert.equal(stored.length, size + 45);
    assert.equal(reseal.generation(stored), 0xffffffff);
    assert.ok(reseal.decrypt(scope(), stored).equals(plaintext));
    assert.ok(!reseal.encrypt(scope(), 0xffffffff, plaintext).equals(stored));
  }
});

test("two instances never repeat a nonce", async () => {
  const nonces = new Set();
  for (let i = 0; i < 5; i++) {
    const other = await Reseal.load(wasm);
    for (let j = 0; j < 5; j++) nonces.add(other.encrypt(scope(), 1, "x").subarray(5, 29).toString("hex"));
  }
  assert.equal(nonces.size, 25);
});

test("errors have a status", () => {
  const stored = reseal.encrypt(scope(), 1, "alice");
  assert.throws(() => reseal.decrypt({ ...scope(), record: ["tenant-7", "user-43"] }, stored), { status: "authentication failed" });
  assert.throws(() => reseal.decrypt({ ...scope(), record: [] }, stored), { status: "invalid scope" });
  assert.throws(() => reseal.encryptUnbound(scope(), 1, "alice"), { status: "invalid scope" });
  assert.throws(() => reseal.encrypt({ ...scope(), key: Buffer.alloc(32) }, 1, "alice"), { status: "key unavailable" });
  assert.throws(() => reseal.encrypt({ ...scope(), key: Buffer.alloc(31) }, 1, "alice"), { status: "invalid request" });
  assert.throws(() => reseal.encrypt(scope(), 1, Buffer.alloc((1 << 20) + 1)), { status: "invalid length" });
  assert.throws(() => reseal.encrypt(scope(), 1, Buffer.alloc(3 << 20)), { status: "invalid request" });
  assert.throws(() => reseal.generation(Buffer.alloc(45)), { status: "invalid format" });
  assert.throws(() => reseal.encrypt(scope(), 2 ** 32 + 1, "alice"), RangeError);
  assert.throws(() => reseal.encrypt({ ...scope(), record: ["\ud800"] }, 1, "alice"), TypeError);
  assert.throws(() => reseal.encrypt({ ...scope(), key: "00112233445566778899aabbccddeeff" }, 1, "alice"), TypeError);
  assert.throws(() => reseal.encrypt({ ...scope(), record: "user-42" }, 1, "alice"), TypeError);
  assert.equal(reseal.decrypt(scope(), stored).toString(), "alice"); // still usable
});

// The size is claimed, not allocated: a request of 4 GiB does not fit into
// the memory of every machine that runs the tests.
test("a request whose size does not fit into 32 bits is refused", async (t) => {
  const own = await Reseal.load(wasm);
  let erased = false;
  const from = t.mock.method(Buffer, "from", () => ({ length: 2 ** 32 + 100, fill: () => { erased = true; } }));
  let error;
  try {
    own.generation(new Uint8Array(45));
  } catch (e) {
    error = e;
  } finally {
    from.mock.restore();
  }
  assert.equal(error?.status, "invalid request");
  assert.ok(erased);
  assert.equal(own.decrypt(scope(), own.encrypt(scope(), 1, "alice")).toString(), "alice"); // still usable
});

test("a field can be a part of a larger buffer", () => {
  const key = new Uint8Array(40).fill(9);
  key.fill(7, 4, 36);
  const stored = reseal.encrypt({ ...scope(), key: key.subarray(4, 36) }, 1, "alice");
  assert.equal(reseal.decrypt(scope(), stored).toString(), "alice");
  assert.ok(key.subarray(4, 36).every((b) => b === 7)); // the key of the caller is not changed
});

test("no operation changes its inputs", () => {
  const s = { key: new Uint8Array(32).fill(7), keyName: Buffer.from("pii"), purpose: Buffer.from("p"), record: [Buffer.from("u")] };
  const plaintext = new Uint8Array([1, 2, 3]);
  const stored = new Uint8Array(reseal.encrypt(s, 1, plaintext));
  const inputs = [s.key, s.keyName, s.purpose, s.record[0], plaintext, stored];
  const before = inputs.map((b) => Buffer.from(b));
  reseal.encrypt(s, 1, plaintext);
  reseal.decrypt(s, stored);
  reseal.generation(stored);
  inputs.forEach((b, i) => assert.ok(before[i].equals(b), `input ${i}`));

  const shared = stored.slice().buffer;
  assert.throws(() => reseal.generation(shared), TypeError);
  assert.throws(() => reseal.decrypt(s, shared), TypeError);
  assert.ok(Buffer.from(stored).equals(Buffer.from(shared)));
});

// The module writes a stack trace to stderr and stops with a trap. The Go
// runtime can run out of its own stack while it does, and then calls itself
// until the engine ends it with a RangeError. That is rare, so the second case
// raises the error itself.
const overflow = "Maximum call stack size exceeded";
for (const [end, failing] of Object.entries({
  "a trap": () => 52,
  "a stack overflow": () => { throw new RangeError(overflow); },
})) {
  test(`without random bytes nothing is sealed, and the instance is not used again: ${end}`, async (t) => {
    let fail = false;
    const getImportObject = WASI.prototype.getImportObject;
    t.mock.method(WASI.prototype, "getImportObject", function () {
      const { wasi_snapshot_preview1: wasi } = getImportObject.call(this);
      const random_get = (...args) => (fail ? failing() : wasi.random_get(...args));
      return { wasi_snapshot_preview1: { ...wasi, random_get } };
    });
    const broken = await Reseal.load(wasm);
    const stored = broken.encrypt(scope(), 1, "alice");
    fail = true;
    assert.throws(
      () => broken.encrypt(scope(), 1, "alice"),
      (error) => error instanceof WebAssembly.RuntimeError || (error instanceof RangeError && error.message === overflow),
    );
    fail = false;
    assert.throws(() => broken.decrypt(scope(), stored), /load it again/);
    assert.equal(reseal.decrypt(scope(), stored).toString(), "alice");
  });
}

test("a module with another version of the interface is refused", async (t) => {
  const instantiate = WebAssembly.instantiate;
  t.mock.method(WebAssembly, "instantiate", async (...args) => {
    const { instance } = await instantiate(...args);
    return { instance: { exports: { ...instance.exports, reseal_abi_version: () => 2 } } };
  });
  await assert.rejects(Reseal.load(wasm), /interface version 2/);
});

test("neither the wrapper nor the module keeps a request or a result", async (t) => {
  let module;
  const instantiate = WebAssembly.instantiate;
  t.mock.method(WebAssembly, "instantiate", async (...args) => {
    const result = await instantiate(...args);
    module = result.instance.exports;
    return result;
  });
  const own = await Reseal.load(wasm);
  const requests = [];
  const concat = Buffer.concat;
  t.mock.method(Buffer, "concat", (...args) => {
    const request = concat(...args);
    assert.ok(request.includes(scope().key));
    requests.push(request);
    return request;
  });
  const stored = own.encrypt(scope(), 1, "alice");
  assert.equal(module.reseal_result_size(), 0);
  own.decrypt(scope(), stored);
  assert.equal(module.reseal_result_size(), 0);
  assert.throws(() => own.decrypt({ ...scope(), record: ["another"] }, stored), { status: "authentication failed" });
  assert.equal(module.reseal_result_size(), 0);
  assert.equal(requests.length, 3);
  assert.ok(requests.every((request) => request.every((b) => b === 0)));
});

test("the memory stays bounded over many calls", async () => {
  const wasi = new WASI({ version: "preview1" });
  const { instance } = await WebAssembly.instantiate(wasm, wasi.getImportObject());
  wasi.initialize(instance);
  const module = instance.exports;
  for (let i = 0; i < 500; i++) {
    assert.notEqual(module.reseal_request(2 << 20), 0);
    assert.equal(module.reseal_encrypt(1), 1); // a request of zeros: no key
  }
  assert.ok(module.memory.buffer.byteLength < 64 << 20, `${module.memory.buffer.byteLength} bytes`);
});
