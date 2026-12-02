import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join, relative, sep } from "node:path";

const indexFormat = "charter-agreement-protocol-conformance-corpus-index";
const caseFormat = "charter-agreement-protocol-conformance-cases";
const separator = "charter-agreement-protocol/corpus-index";
const maximumCorpusFiles = 64;
const maximumCorpusBytes = 33_554_432;

const surfaces = [
  "base64url.decode",
  "json.decode",
  "canonicalization.encode",
  "digest.hash",
  "schema.validate",
  "party_descriptor.verify",
  "descriptor_chain.verify",
  "descriptor_publication.verify",
  "charter_revision.decode",
  "acceptance.verify",
  "acceptance.equivocation",
  "termination.verify",
  "chain.verify",
  "chain.verify_profile",
  "governing_revision",
  "receipt.verify",
  "receipt.decode",
  "receipt.inspect",
  "signing.prepare",
];

const classes = [
  "valid",
  "boundary_near",
  "exact_bound",
  "maximum_plus_one",
  "invalid_encoding",
  "invalid_type",
  "invalid_constraint",
  "invalid_cardinality",
  "unknown_member",
  "missing_required",
  "non_canonical_bytes",
  "digest_mismatch",
  "signature_invalid",
  "chain_invalid",
  "descriptor_superseded",
  "descriptor_fork",
  "equivocation",
  "chain_fork",
  "profile_algorithm_outside",
  "profile_revision_outside",
  "profile_narrow_valid",
  "supersession",
  "precedence_selection",
  "terminated",
  "outcome_indeterminate",
  "extension_unknown_critical",
  "extension_optional_roundtrip",
  "extension_invalid",
];

const required = {
  "acceptance.equivocation": ["equivocation", "invalid_constraint", "invalid_type"],
  "acceptance.verify": ["valid", "invalid_constraint", "signature_invalid", "unknown_member", "profile_narrow_valid", "profile_algorithm_outside", "profile_revision_outside", "invalid_type"],
  "base64url.decode": ["valid", "exact_bound", "invalid_encoding", "invalid_type"],
  "canonicalization.encode": ["valid", "invalid_encoding", "invalid_type", "non_canonical_bytes"],
  "chain.verify": ["valid", "exact_bound", "maximum_plus_one", "chain_fork", "supersession", "chain_invalid", "invalid_type"],
  "chain.verify_profile": ["profile_algorithm_outside", "profile_revision_outside", "profile_narrow_valid", "invalid_type"],
  "charter_revision.decode": ["valid", "invalid_encoding", "invalid_type", "invalid_constraint", "invalid_cardinality", "unknown_member", "missing_required", "non_canonical_bytes", "extension_unknown_critical", "extension_invalid"],
  "descriptor_chain.verify": ["signature_invalid", "chain_invalid", "descriptor_superseded", "descriptor_fork", "invalid_type"],
  "descriptor_publication.verify": ["valid", "invalid_type", "invalid_constraint", "unknown_member", "non_canonical_bytes", "maximum_plus_one", "signature_invalid", "profile_revision_outside", "profile_algorithm_outside"],
  "digest.hash": ["valid", "invalid_type", "digest_mismatch"],
  "governing_revision": ["precedence_selection", "terminated", "invalid_type"],
  "json.decode": ["valid", "boundary_near", "exact_bound", "maximum_plus_one", "invalid_encoding", "invalid_type"],
  "party_descriptor.verify": ["valid", "signature_invalid", "invalid_encoding", "unknown_member", "invalid_constraint", "profile_narrow_valid", "profile_algorithm_outside", "profile_revision_outside", "invalid_type"],
  "receipt.verify": ["valid", "maximum_plus_one", "invalid_constraint", "signature_invalid", "unknown_member", "chain_fork", "terminated", "outcome_indeterminate", "extension_optional_roundtrip", "invalid_encoding", "extension_invalid", "profile_narrow_valid", "profile_algorithm_outside", "profile_revision_outside", "invalid_type"],
  "receipt.decode": ["valid", "invalid_encoding"],
  "receipt.inspect": ["valid", "invalid_type", "invalid_constraint", "signature_invalid", "chain_fork", "terminated", "maximum_plus_one"],
  "schema.validate": ["valid", "invalid_type", "invalid_constraint", "invalid_cardinality", "unknown_member", "missing_required", "maximum_plus_one"],
  "signing.prepare": ["valid", "exact_bound", "maximum_plus_one", "invalid_type", "invalid_constraint", "chain_invalid", "profile_algorithm_outside", "profile_revision_outside"],
  "termination.verify": ["valid", "invalid_constraint", "signature_invalid", "unknown_member", "profile_narrow_valid", "profile_algorithm_outside", "profile_revision_outside", "invalid_type"],
};

function canonical(value, preserveFloats = false) {
  if (value instanceof Number) {
    const text = JSON.stringify(value.valueOf());
    return preserveFloats && /^-?[0-9]+$/.test(text) ? `${text}.0` : text;
  }
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number" && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonical(item, preserveFloats)).join(",")}]`;
  if (typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key], preserveFloats)}`).join(",")}}`;
  }
  throw new Error("unsupported JSON value");
}

function hash(bytes) {
  return createHash("sha256").update(bytes).digest("base64url");
}

function corpusDigest(index) {
  const without = { ...index };
  delete without.corpus_digest;
  const preimage = Buffer.concat([Buffer.from(separator), Buffer.from([0]), Buffer.from(canonical(without))]);
  return `sha-256:${hash(preimage)}`;
}

function walk(root, directory = root) {
  return readdirSync(directory).flatMap((name) => {
    const path = join(directory, name);
    const stat = lstatSync(path);
    if (stat.isDirectory()) return walk(root, path);
    if (!stat.isFile()) throw new Error("non-regular corpus entry");
    return [{ path: relative(root, path).split(sep).join("/"), size: stat.size }];
  });
}

function exactKeys(object, keys) {
  return object && typeof object === "object" && !Array.isArray(object) &&
    JSON.stringify(Object.keys(object).sort()) === JSON.stringify([...keys].sort());
}

function check(root) {
  const observedEntries = walk(root);
  if (observedEntries.length === 0 || observedEntries.length > maximumCorpusFiles ||
      observedEntries.reduce((total, entry) => total + entry.size, 0) > maximumCorpusBytes) {
    throw new Error("corpus filesystem bounds");
  }
  const observedSizes = new Map(observedEntries.map((entry) => [entry.path, entry.size]));
  const indexBytes = readFileSync(join(root, "index.json"));
  if (indexBytes.length !== observedSizes.get("index.json")) throw new Error("index changed during read");
  const index = JSON.parse(indexBytes);
  if (canonical(index) !== indexBytes.toString()) throw new Error("non-canonical index");
  if (!exactKeys(index, ["applicability", "corpus_digest", "files", "format", "registry_digest", "total_cases"])) throw new Error("index shape");
  if (index.format !== indexFormat || index.corpus_digest !== corpusDigest(index)) throw new Error("index identity");
  if (!Number.isInteger(index.total_cases) || index.total_cases < 1 || !Array.isArray(index.files)) throw new Error("empty corpus");

  const expectedFiles = ["index.json", ...index.files.map((entry) => entry.path)].sort();
  if (JSON.stringify(observedEntries.map((entry) => entry.path).sort()) !== JSON.stringify(expectedFiles)) throw new Error("file set");

  const allCases = [];
  for (const entry of index.files) {
    if (!exactKeys(entry, ["cases", "path", "sha256_base64url"])) throw new Error("file entry");
    const bytes = readFileSync(join(root, entry.path));
    if (bytes.length !== observedSizes.get(entry.path)) throw new Error("case file changed during read");
    if (hash(bytes) !== entry.sha256_base64url) throw new Error("file hash");
    const file = JSON.parse(bytes, (_key, value, context) =>
      typeof value === "number" && context?.source && /[.eE]/.test(context.source) ? new Number(value) : value);
    if (!exactKeys(file, ["cases", "format"]) || file.format !== caseFormat || !Array.isArray(file.cases)) throw new Error("case file");
    const compact = canonical(file, true);
    if (!Buffer.from(compact).equals(bytes)) {
      const cases = file.cases.length === 0 ? "[]" : `[\n${file.cases.map((one) => canonical(one, true)).join(",\n")}\n]`;
      const lined = `{"cases":${cases},"format":${canonical(caseFormat)}}\n`;
      if (bytes.toString().replaceAll("\n", "") !== compact || !Buffer.from(lined).equals(bytes)) throw new Error("case file");
    }
    if (entry.cases !== file.cases.length) throw new Error("file count");
    allCases.push(...file.cases);
  }

  if (allCases.length !== index.total_cases) throw new Error("total count");
  const ids = new Set();
  const observed = new Map();

  for (const one of allCases) {
    const keys = ["class", "expect", "id", "input", "surface"];
    if (Object.hasOwn(one, "expect_limited")) {
      keys.push("expect_limited");
      const limited = one.expect_limited;
      if (!exactKeys(limited, ["error_code", "status"]) || limited.status !== "invalid" ||
          limited.error_code !== "algorithm_unsupported_on_substrate") throw new Error("limited expectation");
    }
    if (!exactKeys(one, keys) || typeof one.id !== "string" || one.id === "") throw new Error("case shape");
    if (!surfaces.includes(one.surface) || !classes.includes(one.class)) throw new Error("unknown cell");
    if (ids.has(one.id)) throw new Error("duplicate id");
    ids.add(one.id);
    const valid = exactKeys(one.expect, ["output", "status"]) && one.expect.status === "valid";
    const invalid = exactKeys(one.expect, ["error_code", "status"]) && one.expect.status === "invalid" && typeof one.expect.error_code === "string" && one.expect.error_code !== "";
    if (!valid && !invalid) throw new Error("vacuous expectation");
    const cell = `${one.surface}\u0000${one.class}`;
    observed.set(cell, (observed.get(cell) || 0) + 1);
  }

  if (!exactKeys(index.applicability, surfaces)) throw new Error("applicability surfaces");
  for (const surface of surfaces) {
    const cells = index.applicability[surface];
    if (!exactKeys(cells, classes)) throw new Error("applicability classes");
    for (const name of classes) {
      const count = observed.get(`${surface}\u0000${name}`) || 0;
      if (required[surface].includes(name)) {
        if (!Number.isInteger(cells[name]) || cells[name] < 1 || cells[name] !== count) throw new Error("required cell");
      } else if (!exactKeys(cells[name], ["n_a"]) || typeof cells[name].n_a !== "string" || cells[name].n_a === "" || count !== 0) {
        throw new Error("not-applicable cell");
      }
    }
  }

  return index.corpus_digest;
}

try {
  console.log(check(process.argv[2] || "priv/conformance"));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
