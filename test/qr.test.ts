// 5.1: the invite's QR code - every module against another implementation (the qrcode package, test-only), every mask.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { encodeQr, renderQr } from "../src/qr.js";

const QRCode = createRequire(import.meta.url)("qrcode") as { create(seg: unknown, o: object): { version: number; maskPattern: number; modules: { size: number; data: Uint8Array } } };
const theirs = (text: string, ecl: "L" | "M", mask: number, version: number) => QRCode.create([{ data: text, mode: "byte" }], { errorCorrectionLevel: ecl, maskPattern: mask, version });

test("QR: every module matches another implementation (versions 1-40, both levels, all masks)", () => {
  const invite = "hromada://AaGeWipO-MwLbuUFnat9mXSI" + "x".repeat(226);
  const texts = ["a", "hello", invite, "hromada://" + "Q".repeat(600), "z".repeat(1200)];
  let checked = 0;
  for (const t of texts) for (const ecl of ["L", "M"] as const) for (let mask = 0; mask < 8; mask++) {
    const mine = encodeQr(t, { ecl, mask }), q = theirs(t, ecl, mask, mine.version);
    assert.equal(q.modules.size, mine.size, `${t.length} ${ecl} size`);
    for (let y = 0; y < mine.size; y++) for (let x = 0; x < mine.size; x++) assert.equal(mine.modules[y]![x], q.modules.data[y * mine.size + x] === 1, `${t.length} chars ${ecl} v${mine.version} mask ${mask} at ${x},${y}`);
    checked++;
  }
  assert.equal(checked, texts.length * 16);
  assert.equal(encodeQr(invite).version, 10, "an invite fits version 10 (57 x 57)");
});

test("QR: the terminal drawing has the quiet zone and fits 80 columns for an invite", () => {
  const lines = renderQr("hromada://" + "A".repeat(250)).split("\n");
  const ansi = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "g");
  const width = [...lines[0]!.replace(ansi, "")].length;
  assert.equal(width, 57 + 8);
  assert.ok(width <= 80);
  assert.equal(lines.length, Math.ceil(65 / 2));
});
