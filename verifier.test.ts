// CAP never authorizes.
//
// In-package unit tests: red-capable checks over the parser-layer closures
// this package owns (strict I-JSON, canonical bytes, exact timestamps,
// registry gating) plus a tamper-proof of the corpus loader. Run:
//   node --test --experimental-strip-types --no-warnings verifier.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, cpSync, readFileSync, writeFileSync, rmSync, mkdirSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canonical, decodeJsonText, jsonProjection, readCaseFile, reportFor, selfChecks } from "./core.ts";

const here = dirname(fileURLToPath(import.meta.url));

test("self-check battery passes", () => {
  selfChecks();
});

test("strict I-JSON: noncharacters and lone surrogates reject", () => {
  assert.equal(decodeJsonText('"\uffff"').ok, false);
  assert.equal(decodeJsonText('"\ud800"').ok, false);
  assert.equal(decodeJsonText('{"a":1,"a":2}').ok, false);
  assert.equal(decodeJsonText("1 2").ok, false);
});

test("JSON checks limits and input type before bytes and streaming syntax", () => {
  assert.deepEqual(decodeJsonText(42 as any, { max_bytes: -1 }), { ok: false, code: "invalid_limits" });
  assert.deepEqual(decodeJsonText(42 as any, { max_bytes: 0 }), { ok: false, code: "invalid_type" });
  assert.deepEqual(decodeJsonText("{", { max_depth: 0 }), { ok: false, code: "invalid_syntax" });
  assert.deepEqual(decodeJsonText("[bad", { max_depth: 0 }), { ok: false, code: "limit_exceeded" });
  assert.deepEqual(decodeJsonText("{", { max_depth: 0, max_bytes: 0 }), { ok: false, code: "limit_exceeded" });
  const text = `"${"a".repeat(1_048_576)}"`;
  const decoded = decodeJsonText(text, { max_bytes: 2_097_152, max_string_bytes: 1_048_576 });
  assert.ok(decoded.ok);
});

test("number tagging follows the lexeme, never the value", () => {
  const decoded = decodeJsonText('{"a":0.0,"b":2e0,"c":5}');
  assert.ok(decoded.ok);
  const projected = jsonProjection(decoded.value) as { tag: string; members: [string, { tag: string }][] };
  const tag = (name: string) => projected.members.find(([key]) => key === name)?.[1].tag;
  assert.equal(tag("a"), "float");
  assert.equal(tag("b"), "float");
  assert.equal(tag("c"), "integer");
});

test("canonical bytes: member order by UTF-16 units, no whitespace", () => {
  assert.equal(canonical({ b: 1, a: 2 }), '{"a":2,"b":1}');
  assert.equal(canonical([1, "x", null, true]), '[1,"x",null,true]');
});

test("vendored certified corpus verifies green through the public API", () => {
  const report = reportFor(join(here, "conformance"));
  assert.equal(report.exitStatus, 0);
});

test("source and built CLIs find the certified corpus from any working directory", async () => {
  const { spawnSync } = await import("node:child_process");
  const scratch = mkdtempSync(join(tmpdir(), "cap-cli-"));
  const { total_cases } = JSON.parse(readFileSync(join(here, "conformance", "index.json"), "utf8"));
  try {
    const reports = ["cli.ts", "dist/cli.js"].map((filename) => {
      const args = filename.endsWith(".ts") ? ["--experimental-strip-types", "--no-warnings"] : [];
      const run = spawnSync(process.execPath, [...args, join(here, filename)], { cwd: scratch, encoding: "utf8" });
      assert.equal(run.status, 0, run.stderr || run.stdout);
      const report = JSON.parse(run.stdout);
      assert.equal(report.total, total_cases);
      assert.equal(report.agreed, total_cases);
      assert.equal(report.disagreed, 0);
      return run.stdout;
    });
    assert.equal(reports[0], reports[1]);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("a tampered corpus case cannot verify green", () => {
  const scratch = mkdtempSync(join(tmpdir(), "cap-verifier-tamper-"));
  cpSync(join(here, "conformance"), scratch, { recursive: true });
  const casePath = join(scratch, "cases", "base64url-decode.json");
  const document = JSON.parse(readFileSync(casePath, "utf8"));
  document.cases[0].expect = { status: "invalid", error_code: "base64url_invalid" };
  writeFileSync(casePath, canonical(document) + "\n");
  assert.throws(() => reportFor(scratch), /file hash|changed during read/);
  rmSync(scratch, { recursive: true, force: true });
});

test("a corpus whose index bytes are edited fails the certified pin", () => {
  const scratch = mkdtempSync(join(tmpdir(), "cap-verifier-pin-"));
  cpSync(join(here, "conformance"), scratch, { recursive: true });
  const indexPath = join(scratch, "index.json");
  const index = JSON.parse(readFileSync(indexPath, "utf8"));
  index.total_cases = 1;
  writeFileSync(indexPath, canonical(index) + "\n");
  assert.throws(() => reportFor(scratch), /uncertified index|identity|digest|file hash|shape|non-canonical/i);
  rmSync(scratch, { recursive: true, force: true });
});

test("duplicate members reject even before a distinct final member", () => {
  assert.deepEqual(decodeJsonText('{"a":1,"a":2,"b":3}'), { ok: false, code: "duplicate_member" });
  assert.deepEqual(decodeJsonText('{"outer":{"a":1,"a":2,"b":3}}'), { ok: false, code: "duplicate_member" });
});

test("integer-like members project in source order", () => {
  const decoded = decodeJsonText('{"10":1,"9":2,"nested":{"2":3,"1":4}}');
  assert.ok(decoded.ok);
  assert.deepEqual(jsonProjection(decoded.value), {
    tag: "object", members: [
      ["10", { tag: "integer", value: 1 }],
      ["9", { tag: "integer", value: 2 }],
      ["nested", { tag: "object", members: [["2", { tag: "integer", value: 3 }], ["1", { tag: "integer", value: 4 }]] }],
    ],
  });
  assert.equal(canonical(decoded.value), '{"10":1,"9":2,"nested":{"1":4,"2":3}}');
});

// The standalone integrity checker keeps its own copy of the case-class list
// and the required-cell floor, so it must accept the vendored corpus too.
test("compiled corpus floors match every required class in the certified index", () => {
  const index = JSON.parse(readFileSync(join(here, "conformance", "index.json"), "utf8"));
  const expected = Object.fromEntries(Object.entries(index.applicability).map(([surface, cells]) =>
    [surface, Object.entries(cells as Record<string, unknown>).filter(([, count]) => typeof count === "number").map(([name]) => name).sort()]));
  assert.deepEqual(expected["signing.prepare"], ["chain_invalid", "exact_bound", "invalid_constraint", "invalid_type", "maximum_plus_one", "profile_algorithm_outside", "profile_revision_outside", "valid"]);
  for (const [file, constant] of [["core.ts", "REQUIRED"], ["check-corpus.mjs", "required"]]) {
    const source = readFileSync(join(here, file), "utf8");
    const match = source.match(new RegExp(`const ${constant} = (\\{[\\s\\S]*?\\n\\});`));
    assert.ok(match, file);
    const floor = JSON.parse(match[1].replace(/,\s*([}\]])/g, "$1"));
    for (const classes of Object.values(floor)) (classes as string[]).sort();
    assert.deepEqual(floor, expected, file);
  }
});

test("case files admit only the two canonical byte layouts", () => {
  const format = '"format":"charter-agreement-protocol-conformance-cases"';
  const first = '{"n":2.0,"text":"]},{\\n"}';
  const second = '{"n":1}';
  const compact = `{"cases":[${first},${second}],${format}}`;
  const lined = `{"cases":[\n${first},\n${second}\n],${format}}\n`;
  const file = readCaseFile(Buffer.from(lined));
  assert.deepEqual(file, readCaseFile(Buffer.from(compact)));
  assert.deepEqual(file.cases[0].n, new Number(2));
  assert.deepEqual(readCaseFile(Buffer.from(`{"cases":[],${format}}\n`)).cases, []);

  for (const malformed of [compact + "\n", lined.trimEnd(), "\n" + lined,
    lined.replaceAll("\n", "\r\n"), lined.replace('"n":', '"n": '), lined.replace(",\n", ",")]) {
    assert.throws(() => readCaseFile(Buffer.from(malformed)), /case file/);
  }
});

test("check-corpus.mjs accepts the vendored corpus and reports its digest", async () => {
  const { spawnSync } = await import("node:child_process");
  const here = dirname(fileURLToPath(import.meta.url));
  const run = spawnSync(process.execPath, [join(here, "check-corpus.mjs"), join(here, "conformance")], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr || run.stdout);
  const index = JSON.parse(readFileSync(join(here, "conformance", "index.json"), "utf8"));
  assert.deepEqual(Object.keys(index.applicability["receipt.decode"]).filter((name) => typeof index.applicability["receipt.decode"][name] === "number").sort(), ["invalid_encoding", "valid"]);
  assert.equal(run.stdout.trim(), index.corpus_digest);
  for (const surface of ["acceptance.verify", "termination.verify", "receipt.verify"]) {
    for (const name of ["profile_narrow_valid", "profile_algorithm_outside", "profile_revision_outside"]) {
      assert.ok(index.applicability[surface][name] >= 1);
    }
  }
});

test("package build removes stale modules from its compiled public surface", async () => {
  const { spawnSync } = await import("node:child_process");
  const scratch = mkdtempSync(join(tmpdir(), "cap-build-"));
  try {
    for (const file of ["package.json", "tsconfig.json", "tsconfig.build.json", "core.ts", "index.ts", "cli.ts"]) cpSync(join(here, file), join(scratch, file));
    symlinkSync(join(here, "node_modules"), join(scratch, "node_modules"), "dir");
    mkdirSync(join(scratch, "dist", "internal"), { recursive: true });
    const stale = join(scratch, "dist", "internal", "obsolete.js");
    writeFileSync(stale, "export const obsolete = true;\n");
    const run = spawnSync("npm", ["run", "build"], { cwd: scratch, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr || run.stdout);
    const compiled = await import(pathToFileURL(join(scratch, "dist", "index.js")).href);
    assert.deepEqual(compiled.decodeJsonText("[]"), { ok: true, value: [] });
    await assert.rejects(import(pathToFileURL(stale).href), { code: "ERR_MODULE_NOT_FOUND" });
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
