import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

for (const shape of ["sparse", "proxy", "message", "other bytes", "ignored keys", "set bytes", "wide", "shared", "deep"]) {
  test(`entry copy bounds ${shape} input cost`, () => {
    const script = `
      import * as api from ${JSON.stringify(new URL("./core.ts", import.meta.url).href)};
      const empty = { revisions: [], acceptances: [], descriptors: [], terminations: [] };
      let run;
      let indexedReads = 0;
      if (${JSON.stringify(shape)} === "sparse") {
        run = () => api.verifyChain({ ...empty, revisions: Array(2 ** 32 - 1) });
      } else if (${JSON.stringify(shape)} === "proxy") {
        const list = new Proxy([], { get(target, key) {
          if (key === "length") return 2 ** 32 - 1;
          if (key === "0") { indexedReads++; throw new Error("oversized item read"); }
          return Reflect.get(target, key);
        } });
        run = () => api.verifyChain({ ...empty, revisions: list });
      } else if (${JSON.stringify(shape)} === "message") {
        const bytes = new Uint8Array(200 * 1024 * 1024);
        run = () => api.verifySignature(bytes, new Uint8Array(64), "AAAA", "Ed25519");
      } else if (${JSON.stringify(shape)} === "other bytes") {
        const bytes = new Int8Array(20_000_000);
        run = () => api.verifySignature(bytes, new Uint8Array(64), "AAAA", "Ed25519");
      } else if (${JSON.stringify(shape)} === "ignored keys") {
        const note = new Proxy({}, { ownKeys() { throw new Error("unread keys"); } });
        run = () => api.verifyChain({ ...empty, note });
      } else if (${JSON.stringify(shape)} === "set bytes") {
        const text = "é".repeat(4 * 1024 * 1024);
        const revisions = Array(api.MAXIMUM_LIMITS.max_artifact_set_items).fill(text);
        run = () => api.verifyChain({ ...empty, revisions }, { limits: {
          max_artifact_set_bytes: text.length, max_artifact_set_items: revisions.length,
        } });
      } else {
        let claims = {};
        if (${JSON.stringify(shape)} === "shared") {
          for (let i = 0; i < 40; i++) claims = { left: claims, right: claims };
        } else if (${JSON.stringify(shape)} === "deep") {
          for (let i = 0; i < 20000; i++) claims = { nested: claims };
        } else {
          claims = { items: Array.from({ length: 100000 }, (_, i) => ({ i, values: [i, i, i] })) };
        }
        run = () => api.prepareSigning("receipt", "k", claims, "AAAA", { revisions: [], acceptances: [], descriptors: [], terminations: [] });
      }
      const start = performance.now();
      const result = run();
      console.log(JSON.stringify({ result, indexedReads, elapsed: performance.now() - start }));
    `;
    const child = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", script], {
      encoding: "utf8", timeout: 4000,
    });
    assert.equal(child.status, 0, child.error?.message ?? child.stderr);
    const { result, indexedReads, elapsed } = JSON.parse(child.stdout);
    assert.deepEqual(result, ["message", "other bytes"].includes(shape) ? false : { ok: false, code:
      shape === "sparse" ? "invalid_type" : shape === "ignored keys" ? "chain_invalid" :
        ["wide", "shared", "deep"].includes(shape) ? "signing_input_invalid" : "limit_exceeded" });
    if (shape === "proxy") assert.equal(indexedReads, 0);
    assert.ok(elapsed < (["message", "other bytes", "ignored keys"].includes(shape) ? 100 : 1000), `${shape}: ${elapsed}ms`);
    console.log(`${shape}: ${elapsed.toFixed(2)}ms, ${JSON.stringify(result)}`);
  });
}
