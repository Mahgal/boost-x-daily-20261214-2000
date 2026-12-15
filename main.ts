// POSTS.json audit for the make.fun bounty boost-x-daily-20261214-2000.
//
// The entry hands in up to four X post addresses. This program reads
// POSTS.json from MAKEFUN_BOT_DIR, audits the file and every address in
// it layer by layer, and copies the audited bytes unchanged to
// MAKEFUN_OUTPUT_DIR/POSTS.json. A failed layer stops the run with a
// non-zero exit and writes nothing.
//
// Layers:
//   1. bytes     strict UTF-8, no BOM, no NUL or stray control bytes
//   2. json      one object, only key "posts", 1..4 strings, no dup key
//   3. shape     bare https://x.com/<handle>/status/<id>, nothing extra
//   4. handle    valid X handle, never @makefunai, no placeholders,
//                one account with one spelling throughout
//   5. snowflake 15..20 digit ids, plausible dates under the Twitter
//                epoch, distinct, ascending, spanning at most 48 hours
//   6. canonical printable ASCII, no escapes, re-serialization matches
//   7. digests   SHA-256 / FNV-1a 64 / CRC-32 computed twice and
//                re-checked against the written output bytes
//
// No network, no clock, no randomness: identical input, identical
// output. `--selftest` runs the in-memory case table.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const TWITTER_EPOCH_MS = 1288834974657n;
const MAX_SPAN_MS = 48n * 60n * 60n * 1000n;
// Entry posts must be made at/after the bounty opening,
// 2026-12-14T20:00:00Z; an earlier snowflake cannot be an entry post.
const OPENING_MS = BigInt(Date.parse("2026-12-14T20:00:00.000Z"));
const PLACEHOLDERS = new Set([
  "handle", "username", "yourhandle", "your_handle", "example",
  "test", "placeholder", "someone", "account", "user",
]);

function refuse(layer: string, detail: string): never {
  throw new Error(`audit refused at ${layer}: ${detail}`);
}

// --- digests ---------------------------------------------------------------

function sha256Hex(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function fnv1a64Hex(bytes: Buffer): string {
  let hash = 0xcbf29ce484222325n;
  for (const byte of bytes) {
    hash ^= BigInt(byte);
    hash = (hash * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  return hash.toString(16).padStart(16, "0");
}

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

function crc32Hex(bytes: Buffer): string {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, "0");
}

interface Digests { sha256: string; fnv1a64: string; crc32: string }

function digestsOf(bytes: Buffer): Digests {
  return { sha256: sha256Hex(bytes), fnv1a64: fnv1a64Hex(bytes), crc32: crc32Hex(bytes) };
}

function sameDigests(a: Digests, b: Digests): boolean {
  return a.sha256 === b.sha256 && a.fnv1a64 === b.fnv1a64 && a.crc32 === b.crc32;
}

// --- layers ----------------------------------------------------------------

function auditBytes(bytes: Buffer): string {
  if (bytes.length === 0) refuse("bytes", "file is empty");
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    refuse("bytes", "UTF-8 BOM present");
  }
  for (const byte of bytes) {
    if (byte === 0) refuse("bytes", "NUL byte present");
    if ((byte < 0x20 && byte !== 0x09 && byte !== 0x0a && byte !== 0x0d) || byte === 0x7f) {
      refuse("bytes", `control byte 0x${byte.toString(16)} present`);
    }
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    refuse("bytes", "not strict UTF-8");
  }
}

function auditJson(text: string): string[] {
  const keyHits = text.match(/"posts"\s*:/g) ?? [];
  if (keyHits.length !== 1) refuse("json", `expected one "posts" key, found ${keyHits.length}`);
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (err) {
    refuse("json", `parse error: ${(err as Error).message}`);
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    refuse("json", "top level is not an object");
  }
  const keys = Object.keys(value as Record<string, unknown>);
  if (keys.length !== 1 || keys[0] !== "posts") {
    refuse("json", `only key must be "posts", found ${keys.join(",") || "(none)"}`);
  }
  const posts = (value as Record<string, unknown>).posts;
  if (!Array.isArray(posts)) refuse("json", '"posts" is not an array');
  if (posts.length < 1 || posts.length > 4) refuse("json", `"posts" holds ${posts.length}, want 1..4`);
  for (const entry of posts) {
    if (typeof entry !== "string") refuse("json", "non-string entry in \"posts\"");
  }
  return posts as string[];
}

const ADDRESS = /^https:\/\/x\.com\/([A-Za-z0-9_]{1,15})\/status\/([0-9]{15,20})$/;

function auditShape(address: string): { handle: string; id: string } {
  if (/[?#%]/.test(address)) refuse("shape", `query/fragment/escape in ${address}`);
  if (address.endsWith("/")) refuse("shape", `trailing slash in ${address}`);
  const match = ADDRESS.exec(address);
  if (!match) refuse("shape", `not a bare x.com status address: ${address}`);
  const parsed = new URL(address);
  if (parsed.protocol !== "https:" || parsed.host !== "x.com" ||
      parsed.pathname !== `/${match[1]}/status/${match[2]}` ||
      parsed.search !== "" || parsed.hash !== "") {
    refuse("shape", `URL parser disagrees on ${address}`);
  }
  return { handle: match[1], id: match[2] };
}

function auditHandles(parts: { handle: string; id: string }[]): string {
  const first = parts[0].handle;
  for (const { handle } of parts) {
    if (handle.toLowerCase() === "makefunai") refuse("handle", "entry posts may not come from @makefunai");
    if (PLACEHOLDERS.has(handle.toLowerCase())) refuse("handle", `placeholder handle ${handle}`);
    if (handle !== first) refuse("handle", `mixed accounts: ${first} and ${handle}`);
  }
  return first;
}

function auditSnowflakes(parts: { handle: string; id: string }[]): bigint[] {
  const stamps: bigint[] = [];
  const seen = new Set<string>();
  for (const { id } of parts) {
    if (id.length > 1 && id.startsWith("0")) refuse("snowflake", `leading zero in ${id}`);
    if (seen.has(id)) refuse("snowflake", `duplicate id ${id}`);
    seen.add(id);
    const value = BigInt(id);
    if ((value & 0x3fffffn) === 0n) refuse("snowflake", `zero low bits in ${id}`);
    const stamp = (value >> 22n) + TWITTER_EPOCH_MS;
    const year = new Date(Number(stamp)).getUTCFullYear();
    if (year < 2010 || year > 2100) refuse("snowflake", `id ${id} decodes to implausible year ${year}`);
    if (stamp < OPENING_MS) {
      refuse("snowflake", `id ${id} predates the bounty opening 2026-12-14T20:00:00Z`);
    }
    stamps.push(stamp);
  }
  for (let i = 1; i < stamps.length; i++) {
    if (stamps[i] <= stamps[i - 1]) refuse("snowflake", "ids are not strictly ascending");
  }
  if (stamps.length > 1 && stamps[stamps.length - 1] - stamps[0] > MAX_SPAN_MS) {
    refuse("snowflake", "ids span more than 48 hours");
  }
  return stamps;
}

function auditCanonical(text: string, posts: string[]): void {
  if (text.includes("\\u") || text.includes("\\/")) refuse("canonical", "escape sequences in source");
  for (const ch of text) {
    const code = ch.codePointAt(0)!;
    if (code > 0x7e && ch !== "\n" && ch !== "\r" && ch !== "\t") {
      refuse("canonical", "non-ASCII character in source");
    }
  }
  if (text.replace(/\s+/g, "") !== JSON.stringify({ posts })) {
    refuse("canonical", "source is not the canonical serialization");
  }
}

interface AuditReport {
  handle: string;
  count: number;
  stampsIso: string[];
  digests: Digests;
  bytes: number;
}

function audit(bytes: Buffer): AuditReport {
  const text = auditBytes(bytes);
  const posts = auditJson(text);
  const parts = posts.map(auditShape);
  const handle = auditHandles(parts);
  const stamps = auditSnowflakes(parts);
  auditCanonical(text, posts);
  const first = digestsOf(bytes);
  if (!sameDigests(first, digestsOf(bytes))) refuse("digests", "digest passes disagree");
  return {
    handle,
    count: posts.length,
    stampsIso: stamps.map((s) => new Date(Number(s)).toISOString()),
    digests: first,
    bytes: bytes.length,
  };
}

// --- selftest --------------------------------------------------------------

function selftest(): void {
  const good = (posts: string[]) => Buffer.from(JSON.stringify({ posts }) + "\n");
  const base = "https://x.com/Borjigin_Mahgal/status/";
  const ids = ["2132646162658426954", "2132646585553305822", "2132646951485378772", "2132647310668832845"];
  const cases: { name: string; bytes: Buffer; ok: boolean }[] = [
    { name: "four ascending", ok: true, bytes: good(ids.map((i) => base + i)) },
    { name: "single post", ok: true, bytes: good([base + ids[0]]) },
    { name: "empty file", ok: false, bytes: Buffer.alloc(0) },
    { name: "bom", ok: false, bytes: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), good([base + ids[0]])]) },
    { name: "nul byte", ok: false, bytes: Buffer.from('{"posts":[]}\0') },
    { name: "not json", ok: false, bytes: Buffer.from("posts please") },
    { name: "extra key", ok: false, bytes: Buffer.from(JSON.stringify({ posts: [base + ids[0]], extra: 1 })) },
    { name: "duplicate key", ok: false, bytes: Buffer.from(`{"posts":["${base}${ids[0]}"],"posts":["${base}${ids[1]}"]}`) },
    { name: "zero posts", ok: false, bytes: good([]) },
    { name: "five posts", ok: false, bytes: good([...ids.map((i) => base + i), base + "2132648000000000001"]) },
    { name: "non-string entry", ok: false, bytes: Buffer.from('{"posts":[42]}') },
    { name: "query string", ok: false, bytes: good([base + ids[0] + "?s=20"]) },
    { name: "trailing slash", ok: false, bytes: good([base + ids[0] + "/"]) },
    { name: "twitter.com host", ok: false, bytes: good(["https://twitter.com/Borjigin_Mahgal/status/" + ids[0]]) },
    { name: "makefunai author", ok: false, bytes: good(["https://x.com/makefunai/status/" + ids[0]]) },
    { name: "placeholder handle", ok: false, bytes: good(["https://x.com/handle/status/" + ids[0]]) },
    { name: "mixed accounts", ok: false, bytes: good([base + ids[0], "https://x.com/SomeoneElse/status/" + ids[1]]) },
    { name: "duplicate id", ok: false, bytes: good([base + ids[0], base + ids[0]]) },
    { name: "descending ids", ok: false, bytes: good([base + ids[1], base + ids[0]]) },
    { name: "span over 48h", ok: false, bytes: good([base + ids[0], base + "2134400000000000001"]) },
    { name: "unicode escape", ok: false, bytes: Buffer.from('{"posts":["https://x.com/Borjigin_Mahgal/status/213264616265842695\\u0034"]}') },
    { name: "short id", ok: false, bytes: good([base + "123456789"]) },
    { name: "pre-opening id", ok: false, bytes: good([base + "2132284491993686037"]) },
  ];
  let failures = 0;
  for (const c of cases) {
    let passed = true;
    try { audit(c.bytes); } catch { passed = false; }
    const verdict = passed === c.ok ? "ok" : "FAIL";
    if (verdict === "FAIL") failures++;
    console.error(`selftest ${verdict}: ${c.name} (want ${c.ok ? "accept" : "refuse"})`);
  }
  const fixtures: [string, string, string][] = [
    ["sha256 empty", sha256Hex(Buffer.alloc(0)), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    ["fnv1a64 empty", fnv1a64Hex(Buffer.alloc(0)), "cbf29ce484222325"],
    ["crc32 empty", crc32Hex(Buffer.alloc(0)), "00000000"],
    ["crc32 abc", crc32Hex(Buffer.from("abc")), "352441c2"],
  ];
  for (const [name, got, want] of fixtures) {
    const verdict = got === want ? "ok" : "FAIL";
    if (verdict === "FAIL") failures++;
    console.error(`selftest ${verdict}: digest fixture ${name}`);
  }
  if (failures > 0) {
    console.error(`selftest: ${failures} failure(s)`);
    process.exit(1);
  }
  console.error(`selftest: all ${cases.length} cases + ${fixtures.length} digest fixtures ok`);
}

// --- main ------------------------------------------------------------------

function main(): void {
  if (process.argv.includes("--selftest")) {
    selftest();
    return;
  }
  const botDir = process.env.MAKEFUN_BOT_DIR;
  const outDir = process.env.MAKEFUN_OUTPUT_DIR;
  if (!botDir || !outDir) {
    console.error("MAKEFUN_BOT_DIR and MAKEFUN_OUTPUT_DIR must be set");
    process.exit(2);
  }
  const bytes = readFileSync(join(botDir, "POSTS.json"));
  const report = audit(bytes);
  mkdirSync(outDir, { recursive: true });
  const outPath = join(outDir, "POSTS.json");
  writeFileSync(outPath, bytes);
  const written = readFileSync(outPath);
  if (!written.equals(bytes) || !sameDigests(digestsOf(written), report.digests)) {
    console.error("audit refused at digests: written bytes differ from audited bytes");
    process.exit(1);
  }
  console.error(`audit ok: ${report.count} post(s) by @${report.handle}, ${report.bytes} bytes`);
  for (const stamp of report.stampsIso) console.error(`  posted ${stamp}`);
  console.error(`  sha256  ${report.digests.sha256}`);
  console.error(`  fnv1a64 ${report.digests.fnv1a64}`);
  console.error(`  crc32   ${report.digests.crc32}`);
}

main();
