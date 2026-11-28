// Noise XX against the cacophony test vector for Noise_XX_25519_ChaChaPoly_SHA256 (test/vectors, from
// github.com/haskell-cryptography/cacophony): every handshake message byte for byte, the handshake hash, and the
// transport messages under the split keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { CipherState, NoiseXX } from "../src/noise.js";

const v = JSON.parse(readFileSync(new URL("./vectors/noise-xx-25519-chachapoly-sha256.json", import.meta.url), "utf8"));
const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const toHex = (b: Uint8Array) => Buffer.from(b).toString("hex");

test("Noise_XX_25519_ChaChaPoly_SHA256: the cacophony vector, message for message", () => {
  const I = new NoiseXX(true, hex(v.init_static), hex(v.init_prologue), hex(v.init_ephemeral));
  const R = new NoiseXX(false, hex(v.resp_static), hex(v.resp_prologue), hex(v.resp_ephemeral));
  for (let k = 0; k < 3; k++) {
    const [w, r] = k % 2 === 0 ? [I, R] : [R, I], m = v.messages[k];
    const ct = w.write(hex(m.payload));
    assert.equal(toHex(ct), m.ciphertext, `handshake message ${k}`);
    assert.equal(toHex(r.read(ct)), m.payload);
  }
  assert.equal(toHex(I.done!.hash), v.handshake_hash);
  assert.equal(toHex(R.done!.hash), v.handshake_hash);
  const iSend = new CipherState(I.done!.send), iRecv = new CipherState(I.done!.recv), rSend = new CipherState(R.done!.send), rRecv = new CipherState(R.done!.recv);
  for (let k = 3; k < v.messages.length; k++) {
    const m = v.messages[k], fromInit = k % 2 === 0;
    const ct = (fromInit ? iSend : rSend).encrypt(new Uint8Array(0), hex(m.payload));
    assert.equal(toHex(ct), m.ciphertext, `transport message ${k}`);
    assert.equal(toHex((fromInit ? rRecv : iRecv).decrypt(new Uint8Array(0), ct)), m.payload);
  }
  assert.equal(toHex(I.done!.remoteStatic), toHex(Uint8Array.from(Buffer.from(require_x25519_pub(v.resp_static)))));
});

function require_x25519_pub(privHex: string) { return Buffer.from(new NoiseXX(false, hex(privHex), new Uint8Array(0))["sPub"]); }

test("a changed prologue (a hello altered on the way) breaks the handshake", () => {
  const I = new NoiseXX(true, hex(v.init_static), new TextEncoder().encode("hello A"));
  const R = new NoiseXX(false, hex(v.resp_static), new TextEncoder().encode("hello B"));
  R.read(I.write());
  assert.throws(() => I.read(R.write()));
});
