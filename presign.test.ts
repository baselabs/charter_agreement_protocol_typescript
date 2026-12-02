import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";
import { runInNewContext } from "node:vm";
import * as api from "./index.ts";
import type { SigningOptions } from "./index.ts";

function fixture(file: string, id: string): any {
  const document = JSON.parse(readFileSync(new URL(`./conformance/cases/${file}.json`, import.meta.url), "utf8"));
  const found = document.cases.find((one: any) => one.id === id);
  assert.ok(found, id);
  return found.input;
}

function claimsOf(compact: string): any {
  return JSON.parse(Buffer.from(compact.split(".")[1], "base64url").toString());
}

test("receipt context types use invalid_type", () => {
  const receipt = fixture("receipt-verify", "receipt-signed-governing-match");
  for (const context of [null, 42, [], ["x"], {}, true]) {
    assert.deepEqual(api.verifyReceipt(receipt.compact, context as any), { ok: false, code: "invalid_type" });
  }
});

test("set-aware producers and refusal checks preserve the set error", () => {
  const view = fixture("chain-verify", "chain-dual-acceptance-valid");
  const acceptance = { ...claimsOf(view.acceptances[0]), protocol_revision: 2 };
  const termination = { ...claimsOf(fixture("termination-verify", "termination-valid").compact), protocol_revision: 2 };
  const broken = { ...view, descriptors: ["garbage"] };
  assert.deepEqual(api.verifyChain(broken), { ok: false, code: "compact_invalid" });
  for (const result of [api.acceptanceRefusal(acceptance, broken), api.terminationRefusal(termination, broken),
    api.acceptanceSigningInput("k", acceptance, broken), api.terminationSigningInput("k", termination, broken)]) {
    assert.deepEqual(result, { ok: false, code: "compact_invalid" });
  }
});

function generatedInputs(): any[] {
  let seed = 0x7051;
  const random = () => (seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0);
  const atoms = [null, undefined, false, 42, "x", [], {}, ["x"], [null], { lineage: null }];
  const values: any[] = [...atoms];
  const fields = ["lineage", "digest", "descriptor_digest", "claims", "revisions", "acceptances", "descriptors", "terminations", "limits", "profile", "algorithms", "revisions"];
  for (let i = 0; i < 250; i++) {
    const value: any = {};
    for (let j = 0; j < 1 + random() % 5; j++) value[fields[random() % fields.length]] = atoms[random() % atoms.length];
    values.push(value);
  }
  return values;
}

test("public verify functions return typed results for generated malformed inputs", () => {
  const descriptor = fixture("party_descriptor-verify", "party-descriptor-genesis-valid").compact;
  const acceptance = fixture("acceptance-verify", "acceptance-valid");
  const receipt = fixture("receipt-verify", "receipt-signed-governing-match");
  const calls = (value: any) => [
    () => api.verifyDescriptor(value), () => api.verifyDescriptor(descriptor, value), () => api.verifyDescriptor(descriptor, null, value),
    () => api.verifyDescriptorChain(value), () => api.verifyDescriptorChain([descriptor], value),
    () => api.verifyAcceptance(value, acceptance.revision_text, acceptance.descriptor_compacts),
    () => api.verifyAcceptance(acceptance.compact, value, acceptance.descriptor_compacts),
    () => api.verifyAcceptance(acceptance.compact, acceptance.revision_text, value),
    () => api.verifyAcceptance(acceptance.compact, acceptance.revision_text, acceptance.descriptor_compacts, value),
    () => api.verifyTermination(value, acceptance.revision_text, acceptance.descriptor_compacts),
    () => api.verifyTermination(acceptance.compact, value, acceptance.descriptor_compacts),
    () => api.verifyTermination(acceptance.compact, acceptance.revision_text, value),
    () => api.verifyTermination(acceptance.compact, acceptance.revision_text, acceptance.descriptor_compacts, value),
    () => api.verifyChain(value), () => api.verifyChain(receipt.chain, value),
    () => api.verifyReceipt(value, receipt.chain), () => api.verifyReceipt(receipt.compact, value), () => api.verifyReceipt(receipt.compact, receipt.chain, value),
    () => api.verifySignature(value, Buffer.alloc(64), "x", "Ed25519"),
    () => api.verifySignature(Buffer.alloc(1), value, "x", "Ed25519"),
    () => api.verifySignature(Buffer.alloc(1), Buffer.alloc(64), value, "Ed25519"),
    () => api.verifySignature(Buffer.alloc(1), Buffer.alloc(64), "x", value),
    () => api.verifySignature(Buffer.alloc(1), Buffer.alloc(64), "x", "Ed25519", value),
  ];
  for (const value of generatedInputs()) for (const call of calls(value)) {
    const result = call();
    if (typeof result === "boolean") continue;
    assert.equal(typeof result.ok, "boolean");
    if (!result.ok) assert.equal(typeof result.code, "string");
  }
});

test("signature guard requires canonical base64url", () => {
  const compact = fixture("party_descriptor-verify", "party-descriptor-genesis-valid").compact;
  const [header, payload, signature] = compact.split(".");
  const key = claimsOf(compact).verification_keys[0].public_key;
  const message = Buffer.from(`${header}.${payload}`);
  const bytes = Buffer.from(signature, "base64url");
  assert.equal(api.verifySignature(message, bytes, key, "EdDSA"), true);
  assert.equal(api.verifySignature(message, bytes, key + "=", "EdDSA"), false);
});

test("signature guard accepts plain and cross-realm Uint8Array bytes", () => {
  const compact = fixture("party_descriptor-verify", "party-descriptor-genesis-valid").compact;
  const [header, payload, signature] = compact.split(".");
  const publicKey = claimsOf(compact).verification_keys[0].public_key;
  const message = new Uint8Array(Buffer.from(`${header}.${payload}`));
  const bytes = new Uint8Array(Buffer.from(signature, "base64url"));
  assert.equal(Buffer.isBuffer(message), false);
  assert.equal(Buffer.isBuffer(bytes), false);
  assert.equal(api.verifySignature(message, bytes, publicKey, "EdDSA"), true);
  const foreign = runInNewContext("({ message: new Uint8Array(message), signature: new Uint8Array(signature) })", { message, signature: bytes });
  assert.equal(foreign.signature instanceof Uint8Array, false);
  assert.equal(api.verifySignature(foreign.message, foreign.signature, publicKey, "EdDSA"), true);
  for (const value of [bytes.buffer, new DataView(bytes.buffer), new Uint8ClampedArray(bytes), new Uint16Array(32)]) {
    assert.equal(api.verifySignature(message, value as any, publicKey, "EdDSA"), false);
    assert.equal(api.verifySignature(value as any, bytes, publicKey, "EdDSA"), false);
  }
});

test("runtime support checks declared types and known answers once per key algorithm", async () => {
  const { Session } = await import("node:inspector/promises");
  const fresh = await import(new URL("./core.ts?support-check", import.meta.url).href);
  const session = new Session();
  session.connect();
  try {
    await session.post("Profiler.enable");
    await session.post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
    fresh.capabilities();
    fresh.capabilities();
    const { result } = await session.post("Profiler.takePreciseCoverage");
    const core = result.find((script) => script.url.endsWith("core.ts?support-check"));
    assert.ok(core);
    const count = core.functions.filter((fn) => fn.functionName === "katVerifies").reduce((sum, fn) => sum + fn.ranges[0].count, 0);
    assert.equal(count, 8);
  } finally {
    await session.post("Profiler.stopPreciseCoverage");
    session.disconnect();
  }
});

function keyPair(algorithm = "Ed25519") {
  const pair = algorithm === "ML-DSA-65" ? generateKeyPairSync("ml-dsa-65") : generateKeyPairSync("ed25519");
  const raw = pair.publicKey.export({ format: "der", type: "spki" }).subarray(algorithm === "ML-DSA-65" ? 22 : 12);
  return { privateKey: pair.privateKey, publicKey: raw.toString("base64url") };
}

function signed(input: api.SigningInput, privateKey: KeyObject): string {
  const compact = api.assembleCompact(input, sign(null, input.message, privateKey));
  assert.ok(compact.ok, JSON.stringify(compact));
  return compact.compact;
}

function mintedSet(algorithm = "Ed25519", counterpartyAlgorithm = algorithm, counterpartyPad = "") {
  const base = fixture("chain-verify", "chain-dual-acceptance-valid");
  const revisionNumber = algorithm === "ML-DSA-65" ? 3 : 2;
  const parties = [keyPair(algorithm), keyPair(counterpartyAlgorithm)].map((pair, index) => {
    const alg = index === 0 ? algorithm : counterpartyAlgorithm;
    const claims = { ...claimsOf(base.descriptors[index]), protocol_revision: alg === "ML-DSA-65" ? 3 : alg === "EdDSA" ? 1 : 2,
      verification_keys: [{ key_id: "k", algorithm: alg === "EdDSA" ? "Ed25519" : alg, public_key: pair.publicKey, status: "active" }] };
    if (index === 1 && counterpartyPad) claims.extensions = { critical: {}, optional: { "com.example/pad": counterpartyPad } };
    // EdDSA is accepted but is not emitted by the build-only producers.
    const compact = alg === "EdDSA" ? rawCompact("descriptor", "k", claims, alg, pair.privateKey) : (() => {
      const built = api.descriptorSigningInput("k", claims, alg);
      assert.ok(built.ok, JSON.stringify(built));
      return signed(built.input, pair.privateKey);
    })();
    const digest = api.descriptorDigest(compact);
    assert.ok(digest.ok);
    return { ...pair, claims, compact, digest: digest.digest };
  });
  const revision = { ...JSON.parse(base.revisions[0]), protocol_revision: 2,
    parties: ["issuer", "acceptor"].map((role, index) => ({ role, party_descriptor_digest: parties[index].digest })) };
  const revisionText = api.canonical(revision);
  const digest = api.revisionDigest(revisionText);
  assert.ok(digest.ok, JSON.stringify(digest));
  const acceptance = (index: number) => ({ ...claimsOf(base.acceptances[index]), protocol_revision: revisionNumber,
    charter_id: digest.digest, revision_digest: digest.digest, party_descriptor_digest: parties[index].digest });
  const acceptances = parties.map((pair, index) => rawCompact("acceptance", "k", acceptance(index), index === 1 ? counterpartyAlgorithm : algorithm, pair.privateKey));
  const chain: api.ChainInput = { revisions: [revisionText], acceptances, descriptors: parties.map((pair) => pair.compact), terminations: [] };
  assert.ok(api.verifyChain(chain).ok);
  const termination = { ...claimsOf(fixture("termination-verify", "termination-valid").compact), protocol_revision: revisionNumber,
    charter_id: digest.digest, governing_revision_digest: digest.digest, party_descriptor_digest: parties[0].digest };
  const receipt = { ...claimsOf(fixture("receipt-verify", "receipt-signed-governing-match").compact), protocol_revision: revisionNumber,
    charter_id: digest.digest, revision_digest: digest.digest };
  return { parties, revision, revisionText, digest: digest.digest, chain, acceptance: acceptance(0), termination, receipt, algorithm };
}

function rawCompact(kind: string, kid: string, claims: any, algorithm: string, privateKey: KeyObject): string {
  const typ = { descriptor: "cap+party", acceptance: "cap+acceptance", termination: "cap+termination", receipt: "cap+receipt" }[kind];
  assert.ok(typ);
  const message = Buffer.from(`${Buffer.from(api.canonical({ alg: algorithm, kid, typ })).toString("base64url")}.${Buffer.from(api.canonical(claims)).toString("base64url")}`);
  return `${message}.${sign(null, message, privateKey).toString("base64url")}`;
}

function scopeKey(algorithm: string, kid: string) {
  const pair = keyPair(algorithm);
  const declaration = { key_id: kid, algorithm, public_key: pair.publicKey, status: "active" };
  const thumbprint = api.signerThumbprint(declaration);
  assert.ok(thumbprint.ok);
  return { ...pair, kid, declaration, thumbprint: thumbprint.value };
}

function scopedSet(algorithm: string, options: {
  emptyScopes?: boolean; issuerRole?: "arbiter" | "outside_quorum"; observer?: boolean;
} = {}) {
  const base = fixture("chain-verify", "chain-dual-acceptance-valid");
  const [issuer, restricted, acceptor] = ["issuer", "restricted", "acceptor"].map((kid) => scopeKey(algorithm, kid));
  const signingScopes = options.emptyScopes ? [] : [{ role: "issuer", signers: [
    { key_thumbprint: issuer.thumbprint, artifact_kinds: ["acceptance", "descriptor", "receipt", "termination"] },
    { key_thumbprint: restricted.thumbprint, artifact_kinds: [] },
  ].sort((a, b) => a.key_thumbprint < b.key_thumbprint ? -1 : 1) }];
  const descriptor = { ...claimsOf(base.descriptors[0]), protocol_revision: 8,
    verification_keys: [issuer.declaration, restricted.declaration], signing_scopes: signingScopes };
  const signAs = (kind: string, claims: any, key = issuer) =>
    rawCompact(kind, key.kid, claims, algorithm, key.privateKey);
  const root = signAs("descriptor", descriptor);
  const peer = signAs("descriptor", { ...claimsOf(base.descriptors[1]), protocol_revision: 8,
    verification_keys: [acceptor.declaration] }, acceptor);
  const digest = (compact: string) => api.taggedDigest("party_descriptor_content", Buffer.from(compact.split(".")[1], "base64url"));
  const rootDigest = digest(root);
  const peerDigest = digest(peer);
  const roles = ["acceptor", "issuer"];
  const acceptanceRoles = options.issuerRole ? ["acceptor"] : roles;
  const parties = [peerDigest, rootDigest].map((party_descriptor_digest, index) =>
    ({ party_descriptor_digest, role: roles[index], participation: index === 1 && options.issuerRole === "arbiter" ? "arbiter" : "acceptor" }));
  const descriptors = [root, peer];
  let observer: { signer: ReturnType<typeof scopeKey>; relay: ReturnType<typeof scopeKey>; digest: string } | undefined;
  if (options.observer) {
    const signer = scopeKey(algorithm, "observer");
    const relay = scopeKey(algorithm, "relay");
    const compact = signAs("descriptor", { ...descriptor, verification_keys: [signer.declaration, relay.declaration],
      signing_scopes: [{ role: "observer", signers: [{ key_thumbprint: signer.thumbprint, artifact_kinds: ["acceptance"] }] }] }, signer);
    observer = { signer, relay, digest: digest(compact) };
    parties.push({ party_descriptor_digest: observer.digest, role: "observer", participation: "arbiter" });
    descriptors.push(compact);
  }
  const revision = { ...JSON.parse(base.revisions[0]), protocol_revision: 8,
    parties,
    acceptance_quorum: { roles: acceptanceRoles, threshold: acceptanceRoles.length },
    termination_rules: { reason_codes: ["mutual"], quorum: { roles: ["issuer"], threshold: 1 } },
  };
  const revisionText = api.canonical(revision);
  const revisionDigest = api.taggedDigest("charter_revision_content", Buffer.from(revisionText));
  const acceptance = { ...claimsOf(base.acceptances[0]), protocol_revision: 8,
    charter_id: revisionDigest, revision_digest: revisionDigest, party_descriptor_digest: rootDigest };
  const peerAcceptance = signAs("acceptance", { ...acceptance, party_role: "acceptor", party_descriptor_digest: peerDigest }, acceptor);
  const termination = { ...claimsOf(fixture("termination-verify", "termination-valid").compact), protocol_revision: 8,
    charter_id: revisionDigest, governing_revision_digest: revisionDigest, party_descriptor_digest: rootDigest };
  const receipt = { ...claimsOf(fixture("receipt-verify", "receipt-signed-governing-match").compact),
    protocol_revision: algorithm === "ML-DSA-65" ? 3 : 2, charter_id: revisionDigest, revision_digest: revisionDigest };
  const chain = { revisions: [revisionText], descriptors,
    acceptances: [peerAcceptance, signAs("acceptance", acceptance)], terminations: [] };
  return { issuer, restricted, acceptor, descriptor, signingScopes, root, rootDigest, revision, revisionText, revisionDigest,
    acceptance, peerAcceptance, termination, receipt, observer, chain, signAs };
}

function assignmentSet(algorithm: string, world: ReturnType<typeof scopedSet>) {
  const { acceptor, rootDigest, revisionDigest, signAs } = world;
  const incoming = ["incoming", "alternate"].map((kid) => scopeKey(algorithm, kid));
  const assignee = signAs("descriptor", { ...world.descriptor, verification_keys: incoming.map((key) => key.declaration),
    signing_scopes: [{ role: "issuer", signers: [{ key_thumbprint: incoming[0].thumbprint, artifact_kinds: ["acceptance"] }] }] }, incoming[0]);
  const descriptor = api.descriptorDigest(assignee);
  assert.ok(descriptor.ok);
  const next = api.canonical({ ...world.revision,
    charter_id: revisionDigest, prev_revision_digest: revisionDigest, revision_number: 2,
    effective_from: "2026-08-25T13:00:00Z",
    acceptance_quorum: { roles: ["acceptor", "issuer"], threshold: 2 },
    parties: world.revision.parties.map((party: { role: string; party_descriptor_digest: string }) =>
      party.role === "issuer" ? { ...party, party_descriptor_digest: descriptor.digest } : party),
    party_replacements: [{ role: "issuer", assignor_party_id: rootDigest, assignor_descriptor_digest: rootDigest,
      assignee_descriptor_digest: descriptor.digest, assent_quorum: { roles: ["acceptor"], threshold: 1 } }],
  });
  const digest = api.revisionDigest(next);
  assert.ok(digest.ok);
  const vote = { ...world.acceptance, revision_number: 2, prev_revision_digest: revisionDigest, revision_digest: digest.digest };
  const departing = { ...vote, replacement_role: "issuer" };
  const arriving = { ...vote, party_descriptor_digest: descriptor.digest };
  const remaining = signAs("acceptance", { ...vote, party_role: "acceptor",
    party_descriptor_digest: world.revision.parties[0].party_descriptor_digest }, acceptor);
  const chain = { ...world.chain, revisions: [...world.chain.revisions, next], descriptors: [...world.chain.descriptors, assignee] };
  return { incoming, digest: digest.digest, departing, arriving, remaining, chain };
}

for (const algorithm of ["Ed25519", "ML-DSA-65"]) {
  test(`signed scopes govern votes and pre-sign checks with ${algorithm}`, () => {
    const world = scopedSet(algorithm);
    const { chain, issuer, restricted, root, revisionText, signAs, revisionDigest } = world;
    const options = { algorithm };
    const outside = { scope_status: "outside", signer_thumbprint: restricted.thumbprint };
    const refusal = { ok: false, code: "signing_refused" };
    const approved = api.verifyChain(chain);
    assert.ok(approved.ok);
    assert.equal(approved.facts.acceptances[1].scope_status, "matched");
    assert.equal(approved.facts.acceptances[1].credit, "not_required");
    assert.equal(approved.facts.acceptances[1].credit_reason, null);
    const vote = signAs("acceptance", world.acceptance, restricted);
    const acceptance = api.verifyAcceptance(vote, revisionText, [root]);
    assert.ok(acceptance.ok);
    assert.equal(acceptance.facts.scope_status, outside.scope_status);
    assert.equal(acceptance.facts.signer_thumbprint, outside.signer_thumbprint);
    assert.equal(acceptance.facts.credit, "not_evaluated");
    assert.equal(acceptance.facts.credit_reason, null);
    const replay = api.runConformanceCase({ surface: "acceptance.verify",
      input: { compact: vote, revision_text: revisionText, descriptor_compacts: [root] } });
    assert.deepEqual(replay, { status: "valid", output: { ...outside,
      acceptance_digest: api.taggedDigest("acceptance_content", Buffer.from(vote.split(".")[1], "base64url")),
      revision_digest: revisionDigest, party_descriptor_digest: world.rootDigest, descriptor_position: "head" } });
    const rejected = api.verifyChain({ ...chain, acceptances: [world.peerAcceptance, vote] });
    assert.ok(rejected.ok);
    assert.deepEqual(rejected.facts.acceptedDigests, []);
    assert.deepEqual(rejected.facts.signedDigests, [revisionDigest]);
    assert.equal(rejected.facts.acceptances[1].credit, "uncredited");
    assert.equal(rejected.facts.acceptances[1].credit_reason, "signer_outside_scope");
    assert.deepEqual(api.acceptanceSigningInput(restricted.kid, world.acceptance, chain, algorithm), refusal);

    const notice = signAs("termination", world.termination, restricted);
    const termination = api.verifyTermination(notice, revisionText, [root]);
    assert.ok(termination.ok);
    assert.equal(termination.facts.scope_status, "outside");
    const outsideTermination = { ...chain, terminations: [notice] };
    const retained = api.verifyChain(outsideTermination);
    assert.ok(retained.ok);
    assert.equal(retained.facts.terminations.length, 1);
    assert.equal(retained.facts.terminations[0].scope_status, "outside");
    assert.equal(retained.facts.terminations[0].signer_thumbprint, restricted.thumbprint);
    assert.deepEqual(api.governingRevision(outsideTermination, world.termination.effective_at),
      { ok: true, governing: revisionDigest });
    assert.deepEqual(api.governingRevision({ ...chain, terminations: [signAs("termination", world.termination)] },
      world.termination.effective_at), { ok: true, governing: "none" });
    assert.deepEqual(api.terminationSigningInput(restricted.kid, world.termination, chain, algorithm), refusal);

    const compact = signAs("receipt", world.receipt, restricted);
    const receipt = api.verifyReceipt(compact, chain);
    assert.ok(receipt.ok);
    assert.equal(receipt.facts.scope_status, "outside");
    assert.equal(receipt.facts.signer_thumbprint, restricted.thumbprint);
    assert.deepEqual(api.verifyReceipt(compact, revisionText as never), { ok: false, code: "signature_unverifiable" });
    assert.ok(api.decodeReceipt(compact).ok);
    const unrecognized = api.verifyReceipt(signAs("receipt", { ...world.receipt, revision_digest: world.rootDigest }), chain);
    assert.ok(unrecognized.ok);
    assert.equal(unrecognized.facts.scope_status, "not_verified");

    for (const kind of ["acceptance", "termination", "receipt"] as const) {
      assert.deepEqual(api.prepareSigning(kind, restricted.kid, world[kind], restricted.publicKey, chain, options), refusal);
      const prepared = api.prepareSigning(kind, issuer.kid, world[kind], issuer.publicKey, chain, options);
      assert.ok(prepared.ok, JSON.stringify(prepared));
      assert.ok(api.finishSigning(prepared.plan, sign(null, prepared.plan.input.message, issuer.privateKey)).ok);
      const compact = signAs(kind, world[kind]);
      const input = kind === "receipt" ? { compact, chain } :
        { compact, revision_text: revisionText, descriptor_compacts: [root] };
      const result = api.runConformanceCase({ surface: `${kind}.verify`, input });
      assert.ok(result.status === "valid");
      const projected = result.output as { scope_status: string; signer_thumbprint: string };
      assert.equal(projected.scope_status, "matched");
      assert.equal(projected.signer_thumbprint, issuer.thumbprint);
    }
  });

  test(`empty scopes match neither a verified acceptance nor a termination with ${algorithm}`, () => {
    const world = scopedSet(algorithm, { emptyScopes: true });
    for (const [kind, verify] of [["acceptance", api.verifyAcceptance], ["termination", api.verifyTermination]] as const) {
      const result = verify(world.signAs(kind, world[kind]), world.revisionText, [world.root]);
      assert.ok(result.ok);
      assert.equal(result.facts.scope_status, "outside");
      assert.equal(result.facts.signer_thumbprint, world.issuer.thumbprint);
    }
  });

  test(`role eligibility precedes scope when evaluating acceptance credit with ${algorithm}`, () => {
    for (const [issuerRole, reason] of [
      ["arbiter", "arbiter_not_counted"], ["outside_quorum", "role_outside_quorum"],
    ] as const) {
      const { chain, acceptance, restricted, signAs } = scopedSet(algorithm, { issuerRole });
      const verified = api.verifyChain({ ...chain,
        acceptances: [chain.acceptances[0], signAs("acceptance", acceptance, restricted)] });
      assert.ok(verified.ok);
      assert.equal(verified.facts.acceptances[1].scope_status, "outside");
      assert.equal(verified.facts.acceptances[1].credit, "uncredited");
      assert.equal(verified.facts.acceptances[1].credit_reason, reason);
    }
  });

  test(`an ordinary vote can remain eligible under the predecessor rule with ${algorithm}`, () => {
    const { chain, revision, revisionDigest, acceptance, acceptor, signAs } = scopedSet(algorithm);
    const narrowed = api.canonical({ ...revision, charter_id: revisionDigest, prev_revision_digest: revisionDigest,
      revision_number: 2, acceptance_quorum: { roles: ["acceptor"], threshold: 1 } });
    const digest = api.revisionDigest(narrowed);
    assert.ok(digest.ok);
    const vote = { ...acceptance, revision_number: 2, prev_revision_digest: revisionDigest, revision_digest: digest.digest };
    const peer = { ...vote, party_role: "acceptor", party_descriptor_digest: revision.parties[0].party_descriptor_digest };
    const verified = api.verifyChain({ ...chain, revisions: [...chain.revisions, narrowed],
      acceptances: [...chain.acceptances, signAs("acceptance", peer, acceptor), signAs("acceptance", vote)] });
    assert.ok(verified.ok);
    assert.ok(verified.facts.acceptedDigests.includes(digest.digest));
    assert.equal(verified.facts.acceptances[3].credit, "not_required");
    assert.equal(verified.facts.acceptances[3].credit_reason, null);
  });

  test(`descriptor continuity uses predecessor scopes and preserves historical pins with ${algorithm}`, () => {
    const world = scopedSet(algorithm);
    const { issuer, restricted, acceptor, rootDigest, signAs } = world;
    const root = api.verifyDescriptor(world.root);
    assert.ok(root.ok);
    const replacement = { ...world.descriptor, descriptor_number: 2, party_id: rootDigest,
      prev_descriptor_digest: rootDigest, effective_from: "2026-08-25T11:00:00Z",
      signing_scopes: [], verification_keys: [{ ...acceptor.declaration, key_id: "next" }] };
    const failure = { ok: false, code: "descriptor_chain_invalid" };
    const denied = signAs("descriptor", replacement, restricted);
    assert.deepEqual(api.verifyDescriptor(denied, root.facts), failure);
    assert.deepEqual(api.verifyDescriptorChain([world.root, denied]), failure);
    assert.deepEqual(api.prepareSigning("descriptor", restricted.kid, replacement, restricted.publicKey, root.facts, { algorithm }), failure);
    const next = signAs("descriptor", replacement);
    assert.ok(api.prepareSigning("descriptor", issuer.kid, replacement, issuer.publicKey, root.facts, { algorithm }).ok);
    assert.ok(api.verifyDescriptor(next, root.facts).ok);
    const chain = { ...world.chain, descriptors: [...world.chain.descriptors, next] };
    const acceptance = api.verifyAcceptance(signAs("acceptance", world.acceptance), world.revisionText, [world.root, next]);
    const termination = api.verifyTermination(signAs("termination", world.termination), world.revisionText, [world.root, next]);
    for (const result of [acceptance, termination]) {
      assert.ok(result.ok);
      assert.equal(result.facts.descriptor_position, "superseded");
      assert.equal(result.facts.scope_status, "matched");
      assert.equal(result.facts.signer_thumbprint, issuer.thumbprint);
    }
    const receipt = api.verifyReceipt(signAs("receipt", world.receipt), chain);
    assert.ok(receipt.ok);
    assert.equal(receipt.facts.scope_status, "matched");
    assert.deepEqual(api.signerThumbprint({ ...issuer.declaration, key_id: "renamed" }), { ok: true, value: issuer.thumbprint });
  });

  test(`outside assignor and assignee votes leave an assignment pending with ${algorithm}`, () => {
    const world = scopedSet(algorithm);
    const { issuer, restricted, signAs } = world;
    const { incoming, digest, departing, arriving, remaining, chain } = assignmentSet(algorithm, world);
    for (const [assignor, assignee, status] of [
      [issuer, incoming[0], "accepted"], [restricted, incoming[0], "pending"], [issuer, incoming[1], "pending"],
    ] as const) {
      const verified = api.verifyChain({ ...chain, acceptances: [...chain.acceptances, remaining,
        signAs("acceptance", departing, assignor), signAs("acceptance", arriving, assignee)] });
      assert.ok(verified.ok, JSON.stringify(verified));
      assert.equal(verified.facts.assignmentStatuses[digest].status, status);
      assert.equal(verified.facts.acceptedDigests.includes(digest), status === "accepted");
    }
    assert.deepEqual(api.prepareSigning("party_replacement", restricted.kid, departing, restricted.publicKey, chain, { algorithm }),
      { ok: false, code: "signing_refused" });
  });

  test(`a replacement vote gets its credit eligibility from the predecessor with ${algorithm}`, () => {
    const world = scopedSet(algorithm, { issuerRole: "outside_quorum" });
    const { incoming, digest, departing, arriving, remaining, chain } = assignmentSet(algorithm, world);
    const votes = [remaining, world.signAs("acceptance", departing), world.signAs("acceptance", arriving, incoming[0])];
    const verified = api.verifyChain({ ...chain, acceptances: [...chain.acceptances, ...votes] });
    assert.ok(verified.ok);
    assert.equal(verified.facts.acceptances[3].scope_status, "matched");
    assert.equal(verified.facts.acceptances[3].credit, "uncredited");
    assert.equal(verified.facts.acceptances[3].credit_reason, "role_outside_quorum");
    assert.equal(verified.facts.assignmentStatuses[digest].status, "pending");
    assert.deepEqual(api.prepareSigning("party_replacement", world.issuer.kid, departing, world.issuer.publicKey, chain,
      { algorithm }), { ok: false, code: "signing_refused" });
  });

  test(`ordinary assignment assent applies scope even for an arbiter with ${algorithm}`, () => {
    const world = scopedSet(algorithm, { observer: true });
    assert.ok(world.observer);
    const { signer, relay, digest: observerDigest } = world.observer;
    const { incoming, digest, departing, arriving, remaining, chain } = assignmentSet(algorithm, world);
    const votes = [remaining, world.signAs("acceptance", departing), world.signAs("acceptance", arriving, incoming[0])];
    const claims = { ...arriving, party_role: "observer", party_descriptor_digest: observerDigest };
    const partial = { ...chain, acceptances: [...chain.acceptances, ...votes] };
    for (const [key, scope, status] of [[signer, "matched", "accepted"], [relay, "outside", "pending"]] as const) {
      const vote = world.signAs("acceptance", claims, key);
      const verified = api.verifyChain({ ...partial, acceptances: [...partial.acceptances, vote] });
      assert.ok(verified.ok);
      const facts = verified.facts.acceptances.find((fact: any) => fact.claims.party_role === "observer");
      assert.equal(facts.scope_status, scope);
      assert.equal(facts.credit, "uncredited");
      assert.equal(facts.credit_reason, "arbiter_not_counted");
      assert.equal(verified.facts.assignmentStatuses[digest].status, status);
    }
    assert.ok(api.prepareSigning("acceptance", signer.kid, claims, signer.publicKey, partial, { algorithm }).ok);
    assert.deepEqual(api.prepareSigning("acceptance", relay.kid, claims, relay.publicKey, partial, { algorithm }),
      { ok: false, code: "signing_refused" });
  });

  test(`scope grammar is closed and admits only sorted active thumbprints with ${algorithm}`, () => {
    const { descriptor, issuer, restricted, signAs, signingScopes } = scopedSet(algorithm);
    const [scope] = signingScopes;
    const invalid = [
      [Array.from({ length: 65 }, (_, index) => ({ role: String(index), signers: [] })), "cardinality_violation"],
      [[{ ...scope, signers: Array(33).fill(scope.signers[0]) }], "nested_invalid"],
      [[{ ...scope, signers: [{ key_thumbprint: issuer.thumbprint, artifact_kinds: Array(5).fill("descriptor") }] }], "nested_invalid"],
      [[{ ...scope, unexpected: true }], "nested_invalid"],
      [[{ ...scope, role: "" }], "nested_invalid"],
      [[{ ...scope, role: "é".repeat(64) + "a" }], "nested_invalid"],
      [[scope, scope], "descriptor_invalid"],
      [[scope, { role: "acceptor", signers: [] }], "descriptor_invalid"],
      [[{ ...scope, signers: [...scope.signers].reverse() }], "descriptor_invalid"],
      [[{ ...scope, signers: [scope.signers[0], scope.signers[0]] }], "descriptor_invalid"],
      [[{ ...scope, signers: [{ key_thumbprint: issuer.thumbprint, artifact_kinds: ["receipt", "acceptance"] }] }], "descriptor_invalid"],
      [[{ ...scope, signers: [{ key_thumbprint: issuer.thumbprint, artifact_kinds: ["unknown"] }] }], "descriptor_invalid"],
      [[{ ...scope, signers: [{ key_thumbprint: issuer.thumbprint, artifact_kinds: [null] }] }], "descriptor_invalid"],
      [[{ ...scope, signers: [{ key_thumbprint: api.taggedDigest("signer_key", Buffer.from("absent")), artifact_kinds: [] }] }], "descriptor_invalid"],
    ] as const;
    for (const [signing_scopes, code] of invalid) {
      assert.deepEqual(api.verifyDescriptor(signAs("descriptor", { ...descriptor, signing_scopes })), { ok: false, code });
    }
    assert.ok(api.verifyDescriptor(signAs("descriptor", {
      ...descriptor, signing_scopes: [{ ...scope, role: "é".repeat(64) }],
    })).ok);
    assert.deepEqual(api.verifyDescriptor(signAs("descriptor", {
      ...descriptor, protocol_revision: algorithm === "Ed25519" ? 2 : 3,
    })),
      { ok: false, code: "unknown_member" });
    assert.deepEqual(api.verifyDescriptor(signAs("descriptor", { ...descriptor,
      verification_keys: [issuer.declaration, { ...restricted.declaration, status: "retired" }] })),
    { ok: false, code: "descriptor_invalid" });
  });
}

for (const algorithm of ["Ed25519", "ML-DSA-65"]) test(`prepare and real finish for every kind with ${algorithm}`, () => {
  const set = mintedSet(algorithm);
  for (const [kind, claims, context] of [
    ["descriptor", set.parties[0].claims, null], ["acceptance", set.acceptance, set.chain],
    ["termination", set.termination, set.chain], ["receipt", set.receipt, set.chain],
  ] as const) {
    const prepared = api.prepareSigning(kind, "k", claims, set.parties[0].publicKey, context, { algorithm });
    assert.ok(prepared.ok, JSON.stringify(prepared));
    assert.ok(prepared.plan instanceof api.SigningPlan);
    assert.equal(prepared.plan.kind, kind);
    assert.equal(prepared.plan.key, "matched");
    const request = prepared.plan.request;
    assert.equal(request.kind, kind === "descriptor" ? "party_descriptor" : kind);
    assert.equal(request.purpose, kind === "descriptor" ? "descriptor_continuity" : kind);
    assert.equal(request.kid, "k");
    assert.equal(request.alg, algorithm);
    assert.equal(request.protocol_revision, claims.protocol_revision);
    assert.deepEqual(request.transcript, prepared.plan.input.message);
    const finished = api.finishSigning(prepared.plan, new Uint8Array(sign(null, request.transcript, set.parties[0].privateKey)));
    assert.ok(finished.ok, JSON.stringify(finished));
    assert.equal(api.decodeArtifact(finished.compact).ok, true);
  }
});

test("prepare orders limits profile context build key shape context claims membership", () => {
  const set = mintedSet();
  const prepare = (changes: any = {}) => api.prepareSigning(changes.kind ?? "descriptor", changes.kid ?? "k", changes.claims ?? set.parties[0].claims,
    changes.publicKey ?? set.parties[0].publicKey, Object.hasOwn(changes, "context") ? changes.context : null, changes.options);
  for (const [changes, code] of [
    [{ context: 42, claims: {}, publicKey: "x", options: { limits: { max_bytes: -1 }, profile: null } }, "invalid_limits"],
    [{ context: 42, claims: {}, publicKey: "x", options: { profile: null } }, "invalid_profile"],
    [{ context: 42, claims: {}, publicKey: "x" }, "invalid_type"], [{ claims: {}, publicKey: "x" }, "signing_input_invalid"],
    [{ publicKey: "x", context: {} }, "invalid_type"],
    [{ publicKey: "x", context: { descriptor_digest: set.parties[0].digest, lineage: ["garbage"] } }, "signing_key_invalid"],
    [{ publicKey: set.parties[0].publicKey + "=" }, "signing_key_invalid"],
    [{ publicKey: keyPair().publicKey }, "signing_key_mismatch"], [{ kid: "missing" }, "signing_key_mismatch"],
    [{ options: { profile: { algorithms: ["EdDSA"] } }, kid: "missing" }, "algorithm_outside_profile"],
    [{ kind: "acceptance", claims: set.acceptance, context: { ...set.chain, descriptors: ["garbage"] } }, "compact_invalid"],
    [{ kind: "acceptance", claims: { ...set.acceptance, revision_digest: "sha-256:" + "A".repeat(43) }, context: set.chain }, "signing_refused"],
  ] as const) assert.deepEqual(prepare(changes), { ok: false, code });
  for (const kind of ["descriptor", "acceptance", "termination", "receipt", "other"] as const) {
    for (const context of [null, 42, [], ["x"], false, "x"]) {
      if (kind === "descriptor" && context === null || kind === "receipt" && typeof context === "string") continue;
      assert.deepEqual(prepare({ kind, context }), { ok: false, code: "invalid_type" });
    }
  }
  for (const value of [null, {}, [], 42, Object.create(api.SigningPlan.prototype)]) {
    assert.deepEqual(api.finishSigning(value as any, Buffer.alloc(64)), { ok: false, code: "invalid_type" });
  }
});

test("a rejected descriptor key is refused by prepare", () => {
  const set = mintedSet();
  const publicKey = Buffer.from("01" + "00".repeat(31), "hex").toString("base64url");
  const claims = { ...set.parties[0].claims, verification_keys: [{ ...set.parties[0].claims.verification_keys[0], public_key: publicKey }] };
  assert.equal(api.descriptorSigningInput("k", claims).ok, true);
  assert.deepEqual(api.prepareSigning("descriptor", "k", claims, publicKey, null), { ok: false, code: "signing_key_invalid" });
});

test("successor requires a verified predecessor and uses its active key", () => {
  for (const algorithm of ["Ed25519", "ML-DSA-65"]) {
    const set = mintedSet(algorithm);
    const previous = api.verifyDescriptor(set.parties[0].compact);
    assert.ok(previous.ok);
    const claims = { ...set.parties[0].claims, descriptor_number: 2, party_id: set.parties[0].digest, prev_descriptor_digest: set.parties[0].digest };
    assert.equal(api.descriptorSigningInput("k", claims, algorithm).ok, true);
    assert.deepEqual(api.prepareSigning("descriptor", "k", claims, set.parties[0].publicKey, null, { algorithm }), { ok: false, code: "descriptor_chain_invalid" });
    const prepared = api.prepareSigning("descriptor", "k", claims, set.parties[0].publicKey, previous.facts, { algorithm });
    assert.ok(prepared.ok, JSON.stringify(prepared));
    assert.ok(api.finishSigning(prepared.plan, sign(null, prepared.plan.input.message, set.parties[0].privateKey)).ok);
    const wrong = api.verifyDescriptor(set.parties[1].compact);
    assert.ok(wrong.ok);
    assert.deepEqual(api.prepareSigning("descriptor", "k", claims, set.parties[0].publicKey, wrong.facts, { algorithm }), { ok: false, code: "descriptor_chain_invalid" });
  }
});

test("malformed predecessor history returns invalid_type", () => {
  const set = mintedSet();
  for (const predecessor of [{ lineage: [42] }, { lineage: null }, {},
    { descriptor_digest: set.parties[0].digest, lineage: [42] },
    { descriptor_digest: set.parties[0].digest, lineage: null },
    { descriptor_digest: set.parties[0].digest, lineage: [] }]) {
    assert.deepEqual(api.verifyDescriptor(set.parties[0].compact, predecessor as any), { ok: false, code: "invalid_type" });
    assert.deepEqual(api.prepareSigning("descriptor", "k", set.parties[0].claims, set.parties[0].publicKey,
      predecessor as any), { ok: false, code: "invalid_type" });
  }
});

test("prepare keeps the retained context and signing input private", () => {
  const set = mintedSet();
  const options: api.VerificationOptions = { profile: { algorithms: ["Ed25519"] } };
  const prepared = api.prepareSigning("acceptance", "k", set.acceptance, set.parties[0].publicKey, set.chain, options);
  assert.ok(prepared.ok);
  const message = Buffer.from(prepared.plan.input.message);
  for (const array of Object.values(set.chain)) array.splice(0);
  options.profile!.algorithms!.splice(0);
  prepared.plan.input.message.fill(0);
  set.acceptance.party_role = "changed";
  assert.deepEqual(prepared.plan.input.message, message);
  assert.ok(api.finishSigning(prepared.plan, sign(null, message, set.parties[0].privateKey)).ok);
  assert.deepEqual(Object.keys(prepared.plan).sort(), ["key", "kind"]);
  assert.deepEqual(api.finishSigning(prepared.plan, "x" as any), { ok: false, code: "invalid_type" });
  assert.deepEqual(api.finishSigning(prepared.plan, Buffer.alloc(63)), { ok: false, code: "signature_invalid" });
  assert.deepEqual(api.finishSigning(prepared.plan, sign(null, message, set.parties[1].privateKey)), { ok: false, code: "signature_invalid" });
});

test("receipt preparation copies the view before reading its artifact lists", () => {
  const set = mintedSet();
  let reads = 0;
  const context = { ...set.chain, get descriptors() {
    reads++;
    return reads <= 2 ? set.chain.descriptors : ["garbage"];
  } };
  const prepared = api.prepareSigning("receipt", "k", set.receipt, set.parties[0].publicKey, context);
  assert.ok(prepared.ok, JSON.stringify(prepared));
  const finished = api.finishSigning(prepared.plan, sign(null, prepared.plan.input.message, set.parties[0].privateKey));
  assert.ok(finished.ok, JSON.stringify(finished));
  assert.equal(reads, 1);
});

test("receipt preparation retains copies of every artifact list", () => {
  const set = mintedSet();
  const prepared = api.prepareSigning("receipt", "k", set.receipt, set.parties[0].publicKey, set.chain);
  assert.ok(prepared.ok);
  for (const array of Object.values(set.chain)) array.splice(0);
  assert.ok(api.finishSigning(prepared.plan, sign(null, prepared.plan.input.message, set.parties[0].privateKey)).ok);
});

test("public verify and preparation keep hostile reads inside the result boundary", () => {
  const set = mintedSet();
  const receipt = rawCompact("receipt", "k", set.receipt, "Ed25519", set.parties[0].privateKey);
  const options = {};
  const calls: Array<[string, (...args: any[]) => any, any[]]> = [
    ["descriptor", api.verifyDescriptor, [set.parties[0].compact, null, options]],
    ["descriptor chain", api.verifyDescriptorChain, [[set.parties[0].compact], options]],
    ["acceptance", api.verifyAcceptance, [set.chain.acceptances[0], set.revisionText, [set.parties[0].compact], options]],
    ["termination", api.verifyTermination, [rawCompact("termination", "k", set.termination, "Ed25519", set.parties[0].privateKey), set.revisionText, [set.parties[0].compact], options]],
    ["chain", api.verifyChain, [set.chain, options]],
    ["receipt", api.verifyReceipt, [receipt, set.chain, options]],
    ["signature", api.verifySignature, [Buffer.from("message"), Buffer.alloc(64), set.parties[0].publicKey, "Ed25519", options]],
  ];
  for (const kind of ["descriptor", "acceptance", "termination", "receipt"] as const) {
    calls.push([`prepare ${kind}`, api.prepareSigning, [kind, "k", kind === "descriptor" ? set.parties[0].claims : set[kind],
      set.parties[0].publicKey, kind === "descriptor" ? null : set.chain, options]]);
  }
  const throwing = () => { throw new Error("input read failed"); };
  const revoked = Proxy.revocable({}, {});
  revoked.revoke();
  const hostile = [
    new Proxy({}, { ownKeys: throwing }),
    new Proxy({ lineage: [] }, { get: throwing }),
    new Proxy(["x"], { get: throwing }),
    new Proxy({ lineage: [] }, { getOwnPropertyDescriptor: throwing }),
    new Proxy({}, { getPrototypeOf: throwing }),
    Object.defineProperty({}, "profile", { get: throwing, enumerable: true }),
    { get lineage() { return throwing(); } },
    { limits: { get max_bytes() { return throwing(); } } },
    { profile: { get algorithms() { return throwing(); } } },
    { extensions: { optional: { get value() { return throwing(); } } } },
    revoked.proxy,
  ];
  const escaped: string[] = [];
  const unexpected: string[] = [];
  let count = 0;
  for (const [label, call, args] of calls) for (let position = 0; position < args.length; position++) for (const value of hostile) {
    const input = [...args];
    input[position] = value;
    count++;
    try {
      const result = call(...input);
      if (label === "signature" ? typeof result !== "boolean" :
        typeof result.ok !== "boolean" || (!result.ok && typeof result.code !== "string")) unexpected.push(`${label}[${position}]`);
    } catch (error) {
      escaped.push(`${label}[${position}]: ${String(error)}`);
    }
  }
  assert.deepEqual(escaped, [], `${escaped.length} of ${count} calls threw`);
  assert.deepEqual(unexpected, [], "hostile reads must return typed results");
});

test("SigningPlan construction requires preparation", () => {
  const set = mintedSet();
  const input = api.descriptorSigningInput("k", set.parties[0].claims);
  assert.ok(input.ok);
  const settings = { limits: api.DEFAULT_LIMITS, profile: { algorithms: ["Ed25519"], minRevision: 1, maxRevision: 3 } };
  assert.throws(() => Reflect.construct(api.SigningPlan, ["descriptor", input.input, "matched", set.parties[0].publicKey,
    { kind: "descriptor", predecessor: null }, settings]), { name: "TypeError", message: "SigningPlan requires prepareSigning" });
});

test("finish accepts a Uint8Array from a real vm context", () => {
  const set = mintedSet();
  const options: SigningOptions = { algorithm: "Ed25519" };
  const prepared = api.prepareSigning("descriptor", "k", set.parties[0].claims, set.parties[0].publicKey, null, options);
  assert.ok(prepared.ok);
  const signature = sign(null, prepared.plan.input.message, set.parties[0].privateKey);
  const foreign = runInNewContext("new Uint8Array(bytes)", { bytes: signature });
  assert.equal(foreign instanceof Uint8Array, false);
  assert.ok(api.finishSigning(prepared.plan, foreign).ok);
  for (const value of [foreign.buffer, runInNewContext("new DataView(bytes.buffer)", { bytes: foreign }),
    new Uint8ClampedArray(signature), new Uint16Array(32)]) {
    assert.deepEqual(api.finishSigning(prepared.plan, value as any), { ok: false, code: "invalid_type" });
  }
});

test("prepare returns typed results for generated malformed inputs in every position", () => {
  const set = mintedSet();
  for (const value of generatedInputs()) for (const kind of ["descriptor", "acceptance", "termination", "receipt"] as const) {
    const claims = kind === "descriptor" ? set.parties[0].claims : set[kind];
    const context = kind === "descriptor" ? null : set.chain;
    for (const args of [[value, "k", claims, set.parties[0].publicKey, context], [kind, value, claims, set.parties[0].publicKey, context],
      [kind, "k", value, set.parties[0].publicKey, context], [kind, "k", claims, value, context],
      [kind, "k", claims, set.parties[0].publicKey, value], [kind, "k", claims, set.parties[0].publicKey, context, value]]) {
      const result = (api.prepareSigning as Function)(...args);
      assert.equal(typeof result.ok, "boolean");
      if (!result.ok) assert.equal(typeof result.code, "string");
    }
  }
});

function rotatedSet(holdSuccessor = true) {
  const set = mintedSet();
  const nextKey = keyPair();
  const descriptorClaims = { ...set.parties[0].claims, descriptor_number: 2, party_id: set.parties[0].digest, prev_descriptor_digest: set.parties[0].digest,
    verification_keys: [{ key_id: "k", algorithm: "Ed25519", public_key: nextKey.publicKey, status: "active" }] };
  const descriptorCompact = rawCompact("descriptor", "k", descriptorClaims, "Ed25519", set.parties[0].privateKey);
  const descriptorDigest = api.descriptorDigest(descriptorCompact);
  assert.ok(descriptorDigest.ok);
  const revision = { ...set.revision, revision_number: 2, charter_id: set.digest, prev_revision_digest: set.digest,
    parties: [{ role: "issuer", party_descriptor_digest: descriptorDigest.digest }, set.revision.parties[1]] };
  const revisionText = api.canonical(revision);
  const revisionDigest = api.revisionDigest(revisionText);
  assert.ok(revisionDigest.ok);
  const acceptance = { ...set.acceptance, revision_digest: revisionDigest.digest, revision_number: 2, prev_revision_digest: set.digest,
    party_descriptor_digest: descriptorDigest.digest };
  const chain = { ...set.chain, revisions: [...set.chain.revisions, revisionText],
    descriptors: holdSuccessor ? [...set.chain.descriptors, descriptorCompact] : [...set.chain.descriptors],
    acceptances: [...set.chain.acceptances, ...(holdSuccessor ? [rawCompact("acceptance", "k", acceptance, "Ed25519", nextKey.privateKey),
      rawCompact("acceptance", "k", { ...acceptance, party_role: "acceptor", party_descriptor_digest: set.parties[1].digest }, "Ed25519", set.parties[1].privateKey)] : [])] };
  assert.ok(api.verifyChain(chain).ok);
  return { ...set, chain, nextKey, acceptance, nextRevisionText: revisionText };
}

test("receipt preparation resolves same-kid keys against the named accepted revision", () => {
  const set = rotatedSet();
  const successor = { ...set.receipt, revision_number: 2, revision_digest: set.acceptance.revision_digest };
  for (const [pair, other, claims] of [
    [set.parties[0], set.nextKey, set.receipt],
    [set.nextKey, set.parties[0], successor],
  ] as const) {
    const compact = rawCompact("receipt", "k", claims, "Ed25519", pair.privateKey);
    assert.ok(api.verifyReceipt(compact, set.chain).ok);
    const prepared = api.prepareSigning("receipt", "k", claims, pair.publicKey, set.chain);
    assert.ok(prepared.ok, JSON.stringify(prepared));
    const finished = api.finishSigning(prepared.plan, sign(null, prepared.plan.request.transcript, pair.privateKey));
    assert.ok(finished.ok);
    assert.equal(finished.compact, compact);
    assert.deepEqual(api.prepareSigning("receipt", "k", claims, other.publicKey, set.chain),
      { ok: false, code: "signing_key_mismatch" });
  }
  assert.deepEqual(api.prepareSigning("receipt", "absent", set.receipt, set.parties[0].publicKey, set.chain),
    { ok: false, code: "signing_key_mismatch" });
});

test("an unheld successor descriptor reports acceptance_claims_mismatch", () => {
  const set = rotatedSet(false);
  assert.equal(api.acceptanceSigningInput("k", set.acceptance, set.chain).ok, true);
  const compact = rawCompact("acceptance", "k", set.acceptance, "Ed25519", set.nextKey.privateKey);
  assert.deepEqual(api.verifyAcceptance(compact, set.nextRevisionText, [set.parties[0].compact]), { ok: false, code: "acceptance_claims_mismatch" });
  assert.deepEqual(api.prepareSigning("acceptance", "k", set.acceptance, set.nextKey.publicKey, set.chain), { ok: false, code: "acceptance_claims_mismatch" });
});

test("acceptance and termination profiles cover the routed context and artifact", () => {
  const set = mintedSet("Ed25519", "EdDSA");
  const options = { profile: { algorithms: ["Ed25519"], revisions: { min: 2, max: 2 } } };
  assert.deepEqual(api.verifyChain(set.chain, options), { ok: false, code: "algorithm_outside_profile" });
  for (const kind of ["acceptance", "termination"] as const) {
    const prepared = api.prepareSigning(kind, "k", set[kind], set.parties[0].publicKey, set.chain, options);
    assert.ok(prepared.ok, JSON.stringify(prepared));
    assert.ok(api.finishSigning(prepared.plan, sign(null, prepared.plan.input.message, set.parties[0].privateKey)).ok);
    assert.deepEqual(api.prepareSigning(kind, "k", set[kind], set.parties[0].publicKey, set.chain, { profile: { algorithms: ["EdDSA"] } }), { ok: false, code: "algorithm_outside_profile" });
    assert.deepEqual(api.prepareSigning(kind, "k", set[kind], set.parties[0].publicKey, set.chain, { profile: { revisions: { min: 1, max: 1 } } }), { ok: false, code: "revision_outside_profile" });
  }
  assert.deepEqual(api.prepareSigning("receipt", "k", set.receipt, set.parties[0].publicKey, set.chain, options), { ok: false, code: "algorithm_outside_profile" });
});

test("limits cover the whole set including the counterparty descriptor", () => {
  const set = mintedSet("Ed25519", "Ed25519", "x".repeat(5000));
  for (const kind of ["acceptance", "termination"] as const) {
    const compact = rawCompact(kind, "k", set[kind], "Ed25519", set.parties[0].privateKey);
    const options = { limits: { max_bytes: 4000 } };
    const verify = kind === "acceptance" ? api.verifyAcceptance : api.verifyTermination;
    assert.ok(verify(compact, set.revisionText, [set.parties[0].compact], options).ok);
    assert.deepEqual(api.prepareSigning(kind, "k", set[kind], set.parties[0].publicKey, set.chain, options), { ok: false, code: "limit_exceeded" });
  }
});

test("receipt preparation reads the retained set under strict caller limits", () => {
  const set = mintedSet("Ed25519", "Ed25519", "x".repeat(5000));
  const options = { limits: { max_bytes: 4000 } };
  const compact = rawCompact("receipt", "k", set.receipt, "Ed25519", set.parties[0].privateKey);
  assert.ok(Buffer.byteLength(compact) < options.limits.max_bytes);
  assert.ok(api.prepareSigning("receipt", "k", set.receipt, set.parties[0].publicKey, set.chain).ok);
  assert.deepEqual(api.verifyReceipt(compact, set.chain, options), { ok: false, code: "limit_exceeded" });
  assert.deepEqual(api.prepareSigning("receipt", "k", set.receipt, set.parties[0].publicKey, set.chain, options), { ok: false, code: "limit_exceeded" });
});

test("bare-revision receipt preparation refuses despite a valid narrow profile", () => {
  const set = mintedSet("ML-DSA-65");
  const options = { algorithm: "ML-DSA-65", profile: { revisions: { min: 3, max: 3 } } };
  assert.equal(set.receipt.protocol_revision, 3);
  assert.equal(set.revision.protocol_revision, 2);
  assert.deepEqual(api.prepareSigning("receipt", "k", set.receipt, set.parties[0].publicKey, set.revisionText as never, options),
    { ok: false, code: "signing_refused" });
});

test("raised limits build and finish a 1601202-byte receipt", () => {
  const set = mintedSet();
  const claims = { ...set.receipt, extensions: { critical: {}, optional: { "com.example/pad": "" } } };
  // Keep every padding string below the default string bound.
  claims.extensions.optional = Object.fromEntries(Array.from({ length: 24 }, (_, i) => [`com.example/pad${i}`, "x".repeat(49900)]));
  let compact = rawCompact("receipt", "k", claims, "Ed25519", set.parties[0].privateKey);
  const difference = 1_601_202 - Buffer.byteLength(compact);
  claims.extensions.optional["com.example/pad0"] += "x".repeat(Math.floor(difference * 3 / 4));
  compact = rawCompact("receipt", "k", claims, "Ed25519", set.parties[0].privateKey);
  assert.equal(Buffer.byteLength(compact), 1_601_202);
  assert.deepEqual(api.receiptSigningInput("k", claims), { ok: false, code: "signing_input_invalid" });
  const options = { limits: { max_bytes: 4 * 1024 * 1024 } };
  assert.ok(api.verifyReceipt(compact, set.chain, options).ok);
  const prepared = api.prepareSigning("receipt", "k", claims, set.parties[0].publicKey, set.chain, options);
  assert.ok(prepared.ok, JSON.stringify(prepared));
  assert.deepEqual(api.assembleCompact(prepared.plan.input, sign(null, prepared.plan.input.message, set.parties[0].privateKey)), { ok: false, code: "signing_input_invalid" });
  const finished = api.finishSigning(prepared.plan, sign(null, prepared.plan.input.message, set.parties[0].privateKey));
  assert.ok(finished.ok, JSON.stringify(finished));
  assert.equal(finished.compact, compact);
});

test("max_bytes counts the final signature segment at the exact bound", () => {
  for (const algorithm of ["Ed25519", "ML-DSA-65"]) {
    const set = mintedSet(algorithm);
    for (const kind of ["descriptor", "receipt"] as const) {
      // Pad the receipt past every chain artifact so the exact bound is the receipt's own.
      const padding = Object.fromEntries(Array.from({ length: 8 }, (_unused, index) => [`com.example/pad-${index}`, "x".repeat(4000)]));
      const claims = kind === "descriptor" ? set.parties[0].claims :
        { ...set.receipt, extensions: { critical: {}, optional: padding } };
      const context = kind === "descriptor" ? null : set.chain;
      const compact = rawCompact(kind, "k", claims, algorithm, set.parties[0].privateKey);
      const max_bytes = Buffer.byteLength(compact);
      const prepared = api.prepareSigning(kind, "k", claims, set.parties[0].publicKey, context, { algorithm, limits: { max_bytes } });
      assert.ok(prepared.ok, JSON.stringify(prepared));
      assert.ok(api.finishSigning(prepared.plan, sign(null, prepared.plan.input.message, set.parties[0].privateKey)).ok);
      assert.deepEqual(api.prepareSigning(kind, "k", claims, set.parties[0].publicKey, context, { algorithm, limits: { max_bytes: max_bytes - 1 } }), { ok: false, code: "signing_input_invalid" });
    }
  }
});

test("raised string and depth limits apply to the build and set reads", () => {
  const set = mintedSet();
  let nested: any = "x";
  for (let i = 0; i < 70; i++) nested = { child: nested };
  const receipt = { ...set.receipt, extensions: { critical: {}, optional: { "com.example/deep": nested } } };
  assert.equal(api.receiptSigningInput("k", receipt).ok, false);
  assert.ok(api.prepareSigning("receipt", "k", receipt, set.parties[0].publicKey, set.chain, { limits: { max_depth: 128 } }).ok);
  const revision = { ...set.revision, extensions: { critical: {}, optional: { "com.example/pad": "x".repeat(70000) } } };
  const revisionText = api.canonical(revision);
  const digest = api.taggedDigest("charter_revision_content", Buffer.from(revisionText));
  const chain = { ...set.chain, revisions: [revisionText], acceptances: [] };
  const acceptance = { ...set.acceptance, charter_id: digest, revision_digest: digest };
  assert.deepEqual(api.acceptanceSigningInput("k", acceptance, chain), { ok: false, code: "limit_exceeded" });
  const prepared = api.prepareSigning("acceptance", "k", acceptance, set.parties[0].publicKey, chain, { limits: { max_string_bytes: 100000 } });
  assert.ok(prepared.ok, JSON.stringify(prepared));
  assert.ok(api.finishSigning(prepared.plan, sign(null, prepared.plan.input.message, set.parties[0].privateKey)).ok);
});

test("browser shim reports unavailable ML-DSA preparation", async () => {
  const set = mintedSet("ML-DSA-65");
  const scratch = mkdtempSync(join(tmpdir(), "cap-presign-browser-"));
  try {
    const outfile = join(scratch, "verifier.mjs");
    await build({ entryPoints: ["index.ts"], bundle: true, outfile, format: "esm", platform: "browser", target: "es2022",
      alias: { "node:crypto": "./web/shim/node-crypto.ts", "node:fs": "./web/shim/node-fs.ts", "node:path": "./web/shim/node-path.ts" }, inject: ["./web/shim/buffer-global.ts"] });
    const browser = await import(pathToFileURL(outfile).href);
    for (const [kid, publicKey] of [["k", keyPair("ML-DSA-65").publicKey], ["missing", set.parties[0].publicKey]]) {
      assert.deepEqual(browser.prepareSigning("descriptor", kid, set.parties[0].claims, publicKey, null, { algorithm: "ML-DSA-65" }),
        { ok: false, code: "signing_key_mismatch" });
    }
    for (const [kind, claims, context] of [["descriptor", set.parties[0].claims, null],
      ["acceptance", set.acceptance, set.chain], ["termination", set.termination, set.chain], ["receipt", set.receipt, set.chain]]) {
      assert.deepEqual(browser.prepareSigning(kind, "k", claims, set.parties[0].publicKey, context, { algorithm: "ML-DSA-65" }), { ok: false, code: "algorithm_unsupported_on_substrate" });
    }
    const ed = mintedSet();
    const prepared = browser.prepareSigning("descriptor", "k", ed.parties[0].claims, ed.parties[0].publicKey, null);
    assert.ok(prepared.ok, JSON.stringify(prepared));
    assert.ok(browser.finishSigning(prepared.plan, sign(null, Buffer.from(prepared.plan.input.message), ed.parties[0].privateKey)).ok);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("prepare shares descriptor and receipt checks up to the signature step", () => {
  const set = mintedSet();
  const pair = set.parties[0];
  for (const [kind, claims, context, options, verify] of [
    ["descriptor", pair.claims, null, {}, (c: string) => api.verifyDescriptor(c)],
    ["descriptor", pair.claims, null, { profile: { algorithms: ["EdDSA"] } }, (c: string) => api.verifyDescriptor(c, null, { profile: { algorithms: ["EdDSA"] } })],
    ["descriptor", { ...pair.claims, descriptor_number: 2, party_id: pair.digest, prev_descriptor_digest: pair.digest }, null, {}, (c: string) => api.verifyDescriptor(c)],
    ["receipt", set.receipt, set.chain, {}, (c: string) => api.verifyReceipt(c, set.chain)],
    ["receipt", { ...set.receipt, deployment_digest: "sha-256:" + "A".repeat(43) }, set.chain, {}, (c: string) => api.verifyReceipt(c, set.chain)],
    ["receipt", set.receipt, set.chain, { profile: { algorithms: ["EdDSA"] } }, (c: string) => api.verifyReceipt(c, set.chain, { profile: { algorithms: ["EdDSA"] } })],
  ] as const) {
    const compact = rawCompact(kind, "k", claims, "Ed25519", pair.privateKey);
    const result = verify(compact);
    const prepared = api.prepareSigning(kind, "k", claims, pair.publicKey, context, options as api.VerificationOptions);
    if (result.ok) {
      assert.ok(prepared.ok, JSON.stringify(prepared));
      assert.equal(prepared.plan.input.message.toString(), compact.split(".").slice(0, 2).join("."));
      const signatureOnly = verify(compact.split(".").slice(0, 2).join(".") + "." + Buffer.alloc(64).toString("base64url"));
      assert.deepEqual(signatureOnly, { ok: false, code: "signature_invalid" });
      const other = api.prepareSigning(kind, "k", claims, keyPair().publicKey, context, options as api.VerificationOptions);
      assert.deepEqual(other, { ok: false, code: "signing_key_mismatch" });
    } else {
      assert.deepEqual(prepared, { ok: false, code: result.code });
    }
  }
});

test("snapshot key algorithm and bytes must match an active descriptor key", () => {
  const set = mintedSet();
  const publicKey = keyPair("ML-DSA-65").publicKey;
  const claims = { ...set.parties[0].claims, protocol_revision: 3 };
  assert.equal(api.descriptorSigningInput("k", claims, "ML-DSA-65").ok, true);
  assert.deepEqual(api.prepareSigning("descriptor", "k", claims, publicKey, null, { algorithm: "ML-DSA-65" }), { ok: false, code: "signing_key_mismatch" });
  const retired = { ...set.parties[0].claims, verification_keys: [{ ...set.parties[0].claims.verification_keys[0], status: "retired" },
    { ...set.parties[0].claims.verification_keys[0], key_id: "other" }] };
  const compact = rawCompact("descriptor", "k", retired, "Ed25519", set.parties[0].privateKey);
  assert.deepEqual(api.verifyDescriptor(compact), { ok: false, code: "descriptor_key_invalid" });
  assert.deepEqual(api.prepareSigning("descriptor", "k", retired, set.parties[0].publicKey, null), { ok: false, code: "signing_key_mismatch" });
});

test("verify context fields tolerate generated wrong shapes", () => {
  const set = mintedSet();
  const compact = rawCompact("receipt", "k", set.receipt, "Ed25519", set.parties[0].privateKey);
  const previous = api.verifyDescriptor(set.parties[0].compact);
  assert.ok(previous.ok);
  for (const value of generatedInputs()) {
    for (const field of ["revisions", "acceptances", "descriptors", "terminations"] as const) for (const replacement of [value, [value]]) {
      const context = { ...set.chain, [field]: replacement };
      for (const result of [api.verifyChain(context as any), api.verifyReceipt(compact, context),
        api.prepareSigning("receipt", "k", set.receipt, set.parties[0].publicKey, context as any),
        api.prepareSigning("acceptance", "k", set.acceptance, set.parties[0].publicKey, context as any),
        api.prepareSigning("termination", "k", set.termination, set.parties[0].publicKey, context as any)]) {
        assert.equal(typeof result.ok, "boolean");
        if (!result.ok) assert.equal(typeof result.code, "string");
      }
    }
    const predecessor = { ...previous.facts, lineage: value };
    const result = api.prepareSigning("descriptor", "k", set.parties[0].claims, set.parties[0].publicKey, predecessor);
    assert.equal(typeof result.ok, "boolean");
    if (!result.ok) assert.equal(typeof result.code, "string");
  }
});

test("prepare rejects cyclic and invalid JSON claims without throwing", () => {
  const set = mintedSet();
  const cycle: any = {};
  cycle.child = cycle;
  for (const value of [cycle, 9007199254740992, 9007199254740993n, () => 1]) {
    const claims = { ...set.receipt, extensions: { critical: {}, optional: { "com.example/value": value } } };
    assert.deepEqual(api.prepareSigning("receipt", "k", claims, set.parties[0].publicKey, set.chain), { ok: false, code: "signing_input_invalid" });
  }
});

test("descriptor possession signs the final claims once per active key", () => {
  const world = scopedSet("Ed25519");
  const { issuer, restricted } = world;
  const retired = scopeKey("Ed25519", "retired");
  const claims = { ...world.descriptor, protocol_revision: 9,
    verification_keys: [restricted.declaration, issuer.declaration, { ...retired.declaration, status: "retired" }] };
  const request = api.descriptorPossessionSigningInputs(claims);
  assert.ok(request.ok);
  const digest = api.taggedDigest("party_descriptor_content", Buffer.from(api.canonical(claims)));
  const keys = [issuer, restricted].sort((a, b) => a.thumbprint < b.thumbprint ? -1 : 1);
  const possession_proofs = request.value.map((item, index) => {
    const key = keys[index];
    const transcript = Buffer.from("charter-agreement-protocol/descriptor-possession\0" + api.canonical({
      descriptor_digest: digest, algorithm: "Ed25519", key_thumbprint: key.thumbprint,
    }));
    assert.deepEqual(item, {
      purpose: "descriptor_possession", kind: "party_descriptor", protocol_revision: 9,
      kid: key.kid, alg: "Ed25519", transcript,
    });
    return { key_thumbprint: key.thumbprint, signature: sign(null, transcript, key.privateKey).toString("base64url") };
  });
  const proven = { ...claims, possession_proofs };
  const prepared = api.prepareSigning("descriptor", issuer.kid, proven, issuer.publicKey, null);
  assert.ok(prepared.ok);
  assert.equal(prepared.plan.request.purpose, "descriptor_continuity");
  const transcript = prepared.plan.request.transcript;
  prepared.plan.request.transcript.fill(0);
  assert.deepEqual(prepared.plan.request.transcript, transcript);
  assert.deepEqual(api.finishSigning(prepared.plan, sign(null, transcript, restricted.privateKey)), { ok: false, code: "signature_invalid" });
  const finished = api.finishSigning(prepared.plan, sign(null, transcript, issuer.privateKey));
  assert.ok(finished.ok);
  const verified = api.verifyDescriptor(finished.compact);
  assert.ok(verified.ok);
  assert.equal(verified.facts.party_id, digest);
  assert.equal(verified.facts.descriptor_digest, digest);
  assert.equal(verified.facts.envelope_digest, api.taggedDigest("compact_envelope", Buffer.from(finished.compact)));
  assert.deepEqual(api.descriptorDigest(finished.compact), { ok: true, digest });

  const otherEnvelope = world.signAs("descriptor", proven, restricted);
  const alternate = api.verifyDescriptor(otherEnvelope);
  assert.ok(alternate.ok);
  assert.equal(alternate.facts.descriptor_digest, digest);
  assert.notEqual(alternate.facts.envelope_digest, verified.facts.envelope_digest);
  assert.deepEqual(api.verifyDescriptorChain([finished.compact, otherEnvelope]),
    { ok: false, code: "descriptor_chain_invalid" });

  const retiredProof = { ...possession_proofs[0], key_thumbprint: retired.thumbprint };
  for (const changed of [
    { ...proven, possession_proofs: possession_proofs.slice(1) },
    { ...proven, possession_proofs: [...possession_proofs].reverse() },
    { ...proven, possession_proofs: [...possession_proofs, possession_proofs[0]] },
    { ...proven, possession_proofs: [...possession_proofs, retiredProof] },
    { ...proven, possession_proofs: possession_proofs.map((proof) => ({ ...proof, signature: Buffer.alloc(64).toString("base64url") })) },
    { ...proven, effective_from: "2026-08-26T00:00:00Z" },
  ]) {
    // Re-sign the outer envelope so only the possession evidence is wrong.
    const compact = world.signAs("descriptor", changed);
    const error = { ok: false, code: "descriptor_possession_invalid" };
    assert.deepEqual(api.verifyDescriptor(compact), error);
    assert.deepEqual(api.decodePartyDescriptor(compact), error);
    assert.deepEqual(api.decodeArtifact(compact), error);
    assert.deepEqual(api.descriptorDigest(compact), error);
    assert.deepEqual(api.prepareSigning("descriptor", issuer.kid, changed, issuer.publicKey, null), { ok: false, code: "signing_input_invalid" });
  }
});

test("a promised descriptor can fork across revisions and each branch keeps its floor", () => {
  const world = scopedSet("Ed25519");
  const { issuer, restricted, signAs } = world;
  const promise = api.descriptorNextKeyCommitment([issuer.declaration, restricted.declaration]);
  assert.ok(promise.ok);
  const genesis = signAs("descriptor", { ...world.descriptor, next_key_commitment: promise.value });
  const first = api.verifyDescriptor(genesis);
  assert.ok(first.ok);
  const root = first.facts.descriptor_digest;
  const claims = { ...world.descriptor, protocol_revision: 9, descriptor_number: 2,
    party_id: root, prev_descriptor_digest: root, effective_from: "2026-08-26T00:00:00Z" };
  const proofRequests = api.descriptorPossessionSigningInputs(claims);
  assert.ok(proofRequests.ok);
  const possession_proofs = proofRequests.value.map((request) => {
    const key = request.kid === issuer.kid ? issuer : restricted;
    return { key_thumbprint: key.thumbprint, signature: sign(null, request.transcript, key.privateKey).toString("base64url") };
  });
  const modern = signAs("descriptor", { ...claims, possession_proofs });
  const legacy = signAs("descriptor", { ...claims, protocol_revision: 8 });
  const modernFacts = api.verifyDescriptor(modern, first.facts, { descriptor_checkpoint: root });
  const legacyFacts = api.verifyDescriptor(legacy, first.facts);
  assert.ok(modernFacts.ok && legacyFacts.ok);
  const modernDigest = modernFacts.facts.descriptor_digest;
  const legacyDigest = legacyFacts.facts.descriptor_digest;

  const lost = { ...claims, verification_keys: [issuer.declaration], signing_scopes: [] as typeof world.signingScopes };
  const lostRequests = api.descriptorPossessionSigningInputs(lost);
  assert.ok(lostRequests.ok);
  const lostCompact = signAs("descriptor", { ...lost, possession_proofs: [{
    key_thumbprint: issuer.thumbprint,
    signature: sign(null, lostRequests.value[0].transcript, issuer.privateKey).toString("base64url"),
  }] });
  assert.deepEqual(api.verifyDescriptor(lostCompact, first.facts), { ok: false, code: "descriptor_commitment_mismatch" });

  for (const compacts of [[genesis, modern, legacy], [legacy, genesis, modern]]) {
    const fork = api.verifyDescriptorChain(compacts);
    assert.ok(fork.ok);
    assert.equal(fork.facts.topology, "forked");
    assert.equal(fork.facts.fork_point, root);
    assert.deepEqual(fork.facts.positions, { [root]: "superseded", [modernDigest]: "contested", [legacyDigest]: "contested" });
    assert.deepEqual(fork.facts.branches, { [modernDigest]: modernDigest, [legacyDigest]: legacyDigest });
  }
  assert.deepEqual(api.verifyDescriptorChain([genesis, legacy], { descriptor_checkpoint: modernDigest }),
    { ok: false, code: "descriptor_checkpoint_mismatch" });
  const downgraded = signAs("descriptor", { ...claims, protocol_revision: 8, descriptor_number: 3, prev_descriptor_digest: modernDigest });
  assert.deepEqual(api.verifyDescriptor(downgraded, modernFacts.facts), { ok: false, code: "descriptor_revision_downgrade" });
  assert.deepEqual(api.verifyDescriptorChain([downgraded, modern, genesis]), { ok: false, code: "descriptor_revision_downgrade" });

  const base = world.chain;
  const common = api.verifyChain({ ...base, descriptors: [...base.descriptors, signAs("descriptor", {
    ...world.descriptor, descriptor_number: 2, party_id: world.rootDigest, prev_descriptor_digest: world.rootDigest,
  }), signAs("descriptor", {
    ...world.descriptor, descriptor_number: 2, party_id: world.rootDigest, prev_descriptor_digest: world.rootDigest,
    effective_from: "2026-08-27T00:00:00Z",
  })] });
  assert.ok(common.ok);
  assert.equal(common.facts.descriptor_topology, "forked");
  assert.deepEqual(common.facts.acceptedDigests, [world.revisionDigest]);

  const peer = base.descriptors[1];
  const branchRevision = api.canonical({ ...world.revision, parties: world.revision.parties.map((binding: { role: string; party_descriptor_digest: string }) =>
    binding.role === "issuer" ? { ...binding, party_descriptor_digest: modernDigest } : binding) });
  const revisionDigest = api.taggedDigest("charter_revision_content", Buffer.from(branchRevision));
  const issuerVote = signAs("acceptance", { ...world.acceptance, charter_id: revisionDigest,
    revision_digest: revisionDigest, party_descriptor_digest: modernDigest });
  const peerVote = signAs("acceptance", { ...claimsOf(world.peerAcceptance), charter_id: revisionDigest,
    revision_digest: revisionDigest }, world.acceptor);
  const contested = api.verifyChain({
    revisions: [branchRevision], descriptors: [genesis, modern, legacy, peer],
    acceptances: [issuerVote, peerVote], terminations: [],
  });
  assert.ok(contested.ok);
  assert.deepEqual(contested.facts.signedDigests, [revisionDigest]);
  assert.deepEqual(contested.facts.acceptedDigests, []);
  const vote = contested.facts.acceptances.find((one: { claims: { party_role: string } }) => one.claims.party_role === "issuer");
  assert.equal(vote.credit, "uncredited");
  assert.equal(vote.credit_reason, "descriptor_contested");
});

test("publication allows a bounded large compact for a possession history", () => {
  const sample = mintedSet();
  const root = sample.parties[0];
  const keys = Array.from({ length: 8 }, (_, index) => {
    const pair = generateKeyPairSync("ml-dsa-87");
    return { privateKey: pair.privateKey, declaration: {
      key_id: "key-" + index, algorithm: "ML-DSA-87", status: "active",
      public_key: pair.publicKey.export({ format: "der", type: "spki" }).subarray(22).toString("base64url"),
    } };
  });
  const claims = { ...root.claims, protocol_revision: 9, descriptor_number: 2,
    party_id: root.digest, prev_descriptor_digest: root.digest, effective_from: "2026-08-27T00:00:00Z",
    verification_keys: keys.map((key) => key.declaration) };
  const requests = api.descriptorPossessionSigningInputs(claims);
  assert.ok(requests.ok);
  const possession_proofs = requests.value.map((request) => {
    const key = keys.find((entry) => entry.declaration.key_id === request.kid)!;
    const thumbprint = api.signerThumbprint(key.declaration);
    assert.ok(thumbprint.ok);
    return { key_thumbprint: thumbprint.value, signature: sign(null, request.transcript, key.privateKey).toString("base64url") };
  });
  const compact = rawCompact("descriptor", "k", { ...claims, possession_proofs }, "Ed25519", root.privateKey);
  assert.ok(Buffer.byteLength(compact) > api.DEFAULT_LIMITS.max_string_bytes);
  const digest = api.descriptorDigest(compact);
  assert.ok(digest.ok);
  const document = {
    protocol_revision: 9, party_id: root.digest, current_descriptor_digest: root.digest,
    next_descriptor_digest: digest.digest, descriptors: [root.compact, compact],
  };
  const encoded = api.encodeDescriptorPublication(document);
  assert.ok(encoded.ok);
  assert.ok(api.verifyDescriptorPublication(encoded.value, { party_id: root.digest, descriptor_checkpoint: digest.digest }).ok);
  assert.deepEqual(api.verifyDescriptorPublication(encoded.value, { party_id: digest.digest }), { ok: false, code: "descriptor_party_mismatch" });
  assert.deepEqual(api.verifyDescriptorPublication(encoded.value, { limits: { max_bytes: Buffer.byteLength(encoded.value) - 1 } }),
    { ok: false, code: "limit_exceeded" });
  assert.deepEqual(api.encodeDescriptorPublication({ ...document, protocol_revision: 8 }), { ok: false, code: "limit_exceeded" });
  assert.deepEqual(api.verifyDescriptorPublication(api.canonical({ ...document, protocol_revision: 8 }),
    { limits: { max_string_bytes: Buffer.byteLength(compact) } }), { ok: false, code: "descriptor_publication_invalid" });
});

test("receipt preparation refuses a proposed or absent revision while verification reports it", () => {
  const world = mintedSet();
  const draft = { ...world.revision, charter_id: world.digest, prev_revision_digest: world.digest, revision_number: 2 };
  const draftText = api.canonical(draft);
  const draftDigest = api.taggedDigest("charter_revision_content", Buffer.from(draftText));
  const claims = { ...world.receipt, revision_number: 2, revision_digest: draftDigest };
  const { publicKey, privateKey } = world.parties[0];
  const compact = rawCompact("receipt", "k", claims, "Ed25519", privateKey);
  const cases: Array<[typeof world.chain, string]> = [
    [world.chain, "absent_above_head"],
    [{ ...world.chain, revisions: [...world.chain.revisions, draftText] }, "proposed"],
  ];
  for (const [chain, named] of cases) {
    const verified = api.verifyReceipt(compact, chain);
    assert.ok(verified.ok);
    assert.equal(verified.facts.named_revision, named);
    assert.equal(verified.facts.view_fork, "none");
    assert.equal(verified.facts.deployment_digest_matched, false);
    assert.deepEqual(api.prepareSigning("receipt", "k", claims, publicKey, chain), { ok: false, code: "signing_refused" });
  }
});

test("receipt key provenance follows key material across labels and retirement", () => {
  const set = mintedSet();
  const original = set.parties[0];
  const replacement = keyPair();
  const rotated = rawCompact("descriptor", "k", {
    ...original.claims, descriptor_number: 2, prev_descriptor_digest: original.digest, party_id: original.digest,
    verification_keys: [
      { key_id: "current", algorithm: "Ed25519", public_key: replacement.publicKey, status: "active" },
      { ...original.claims.verification_keys[0], key_id: "archived", status: "retired" },
    ],
  }, "Ed25519", original.privateKey);
  const rotation = api.descriptorDigest(rotated);
  assert.ok(rotation.ok);
  const compact = rawCompact("receipt", "k", set.receipt, "Ed25519", original.privateKey);
  const result = api.verifyReceipt(compact, { ...set.chain, descriptors: [...set.chain.descriptors, rotated] });
  assert.ok(result.ok);
  const thumbprint = api.signerThumbprint(original.claims.verification_keys[0]);
  assert.ok(thumbprint.ok);
  assert.equal(result.facts.signing_key_thumbprint, thumbprint.value);
  assert.deepEqual(result.facts.signing_key_descriptors, [
    { descriptor_digest: original.digest, descriptor_position: "superseded", key_status: "active" },
    { descriptor_digest: rotation.digest, descriptor_position: "head", key_status: "retired" },
  ].sort((a, b) => a.descriptor_digest < b.descriptor_digest ? -1 : 1));
});
