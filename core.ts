import { createHash, createPublicKey, verify as nodeVerifySignature } from "node:crypto";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join, relative, sep } from "node:path";

const INDEX_FORMAT = "charter-agreement-protocol-conformance-corpus-index";
const CASE_FORMAT = "charter-agreement-protocol-conformance-cases";
const REPORT_FORMAT = "charter-agreement-protocol-conformance-report";
const MAXIMUM_CORPUS_FILES = 64;
const MAXIMUM_CORPUS_BYTES = 33_554_432;
// The raw index SHA-256 must also match corpus_source in reference.json.
export const CERTIFIED_INDEX_SHA256_BASE64URL = "fGRe4FhRXTkWdYmzTLmDKhwK1sfedcXH4bnV_c99J2E";
export const CERTIFIED_REGISTRY_DIGEST = "sha-256:u754joyHGcLCTm1LYV2s6eHauUUdDfJDwwyhbAbxvzc";
// The fourth certified identity — the specification digest over the spec
// set — is pinned in priv/release-metadata.json and enforced by the
// release-candidate gate; corpus verification does not consume it.

// The closed algorithm registry (docs/reference/api.md#algorithms-and-limits)
// mirrors CharterAgreementProtocol.Algorithm with one row per
// accepted alg name, the minimum protocol_revision it is legal at, and the
// key algorithm it verifies with. RFC 9864's fully-specified Ed25519 names
// exactly the EdDSA-with-Ed25519-key operation, so both rows verify Ed25519.
const ALG_ROWS = [
  { name: "EdDSA", issuance: "verify_only" as const, minProtocolRevision: 1, keyAlgorithm: "Ed25519", publicKeyBytes: 32, signatureBytes: 64 },
  { name: "Ed25519", issuance: "emit" as const, minProtocolRevision: 2, keyAlgorithm: "Ed25519", publicKeyBytes: 32, signatureBytes: 64 },
  { name: "ML-DSA-44", issuance: "verify_only" as const, minProtocolRevision: 3, keyAlgorithm: "ML-DSA-44", publicKeyBytes: 1312, signatureBytes: 2420 },
  { name: "ML-DSA-65", issuance: "emit" as const, minProtocolRevision: 3, keyAlgorithm: "ML-DSA-65", publicKeyBytes: 1952, signatureBytes: 3309 },
  { name: "ML-DSA-87", issuance: "emit" as const, minProtocolRevision: 3, keyAlgorithm: "ML-DSA-87", publicKeyBytes: 2592, signatureBytes: 4627 },
];
const ACCEPTED_PROTOCOL_REVISIONS = [1, 2, 3, 8, 9];

// The per-artifact binding rule: EdDSA at any accepted revision, Ed25519
// from revision 2, unknown revisions fail closed. Views mix revisions
// freely; the rule binds within one artifact.
function algBinds(alg: string, protocolRevision: number): boolean {
  const row = ALG_ROWS.find((one) => one.name === alg);
  return row !== undefined && ACCEPTED_PROTOCOL_REVISIONS.includes(protocolRevision) && protocolRevision >= row.minProtocolRevision;
}

const SEPARATORS = {
  signer_key: "charter-agreement-protocol/signer-key",
  compact_envelope: "charter-agreement-protocol/compact-envelope",
  descriptor_next_keys: "charter-agreement-protocol/descriptor-next-keys",
  descriptor_publication_content: "charter-agreement-protocol/descriptor-publication-content",
  party_descriptor_content: "charter-agreement-protocol/party-descriptor-content",
  charter_revision_content: "charter-agreement-protocol/charter-revision-content",
  acceptance_content: "charter-agreement-protocol/acceptance-content",
  termination_content: "charter-agreement-protocol/termination-content",
  receipt_content: "charter-agreement-protocol/receipt-content",
  legal_text: "charter-agreement-protocol/legal-text",
  signature: "charter-agreement-protocol/signature",
  extension_schema: "charter-agreement-protocol/extension-schema",
  extension_registry: "charter-agreement-protocol/extension-registry",
  signature_registry: "charter-agreement-protocol/signature-registry",
  conformance_report: "charter-agreement-protocol/conformance-report",
  corpus_index: "charter-agreement-protocol/corpus-index",
};

const SURFACES = [
  "base64url.decode", "json.decode", "canonicalization.encode", "digest.hash",
  "schema.validate", "party_descriptor.verify", "descriptor_chain.verify", "descriptor_publication.verify",
  "charter_revision.decode", "acceptance.verify", "acceptance.equivocation",
  "termination.verify", "chain.verify", "chain.verify_profile", "governing_revision", "receipt.verify", "receipt.decode", "receipt.inspect",
  "signing.prepare",
];

const CLASSES = [
  "valid", "boundary_near", "exact_bound", "maximum_plus_one", "invalid_encoding",
  "invalid_type", "invalid_constraint", "invalid_cardinality", "unknown_member",
  "missing_required", "non_canonical_bytes", "digest_mismatch", "signature_invalid",
  "chain_invalid", "descriptor_superseded", "descriptor_fork", "equivocation",
  "chain_fork", "profile_algorithm_outside", "profile_revision_outside", "profile_narrow_valid",
  "supersession", "precedence_selection", "terminated", "outcome_indeterminate",
  "extension_unknown_critical", "extension_optional_roundtrip", "extension_invalid",
];

const REQUIRED = {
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

// ---------------------------------------------------------------------------
// Public typed shapes
// ---------------------------------------------------------------------------

export type CanonicalValue =
  | null
  | boolean
  | number
  | string
  | CanonicalValue[]
  | { [key: string]: CanonicalValue }
  // Boxed numbers carry float-ness through the reader when the lexeme had a
  // fraction or exponent; canonical() unwraps them before serialization.
  | Number;

export type Projection =
  | { tag: "null" }
  | { tag: "boolean"; value: boolean }
  | { tag: "integer"; value: number }
  | { tag: "float"; value: number }
  | { tag: "string"; value: string }
  | { tag: "array"; items: Projection[] }
  | { tag: "object"; members: [string, Projection][] };

export type DecodeResult = { ok: true; value: CanonicalValue } | { ok: false; code: string };
export type CaseResult = { status: "valid"; output: unknown } | { status: "invalid"; error_code: string };
export type CorpusFile = { path: string; sha256_base64url: string; cases: number };
export type CorpusIndex = {
  format: string;
  corpus_digest: string;
  registry_digest: string;
  total_cases: number;
  files: CorpusFile[];
  applicability: Record<string, Record<string, unknown>>;
};
export type ConformanceCase = {
  id: string;
  surface: string;
  class: string;
  input: Record<string, any>;
  expect: CaseResult;
  expect_limited?: CaseResult;
};
export type LoadedCorpus = { index: CorpusIndex; indexBytes: Buffer; cases: ConformanceCase[] };
export type CaseOutcome = { id: string; surface: string; agree: boolean; expected: CaseResult; actual: CaseResult };
export type ConformanceReport = {
  format: string;
  agreement: boolean;
  exit_status: number;
  total: number;
  agreed: number;
  disagreed: number;
  corpus_digest: string;
  registry_digest: string;
  index_sha256_base64url: string;
  results: CaseOutcome[];
};
export type ReportOutput = { bytes: string; exitStatus: number };

type Result<T> = { ok: true; value: T } | { ok: false; code: string };
const ok = <T,>(value: T): { ok: true; value: T } => ({ ok: true, value });
const fail = (code: string): { ok: false; code: string } => ({ ok: false, code });
const valid = (output: unknown): CaseResult => ({ status: "valid", output });
const invalid = (code: string): CaseResult => ({ status: "invalid", error_code: code });
const project = <T,>(result: { ok: true; value: T } | { ok: false; code: string }, projector: (value: T) => unknown): CaseResult =>
  result.ok ? valid(projector(result.value)) : invalid(result.code);

// ---------------------------------------------------------------------------
// Internal working types — payload views are any-valued records: the JSON
// surfaces are validated at runtime by the closed grammar checks, and the
// exported API above stays strictly typed.
// ---------------------------------------------------------------------------

type AnyRecord = Record<string, any>;

const NOT_VERIFIED_FLOOR = ["tenancy", "live_policy", "authority", "effect_ownership", "execution", "billing", "evaluation_truth", "legal_validity", "term_satisfaction", "view_completeness", "counterparty_view", "wall_clock"];
function factsRecord<T extends AnyRecord>(attrs: T, additions: string[] = []): T & { not_verified: string[]; protocol_revision: number | null; alg: string | null } {
  return { protocol_revision: null, alg: null, ...attrs, not_verified: [...new Set([...NOT_VERIFIED_FLOOR, ...additions])] };
}

interface JsonReader {
  status: string;
  value?: unknown;
  index?: number;
  code?: string;
  deferredCode?: string;
}

interface CorpusEntry { path: string; size: number; }

type Domain = keyof typeof SEPARATORS;

export function canonical(value: CanonicalValue): string {
  if (value instanceof Number) return JSON.stringify(Number.prototype.valueOf.call(value));
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number" && Number.isFinite(value)) {
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) throw new Error("integer_magnitude");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  }
  throw new Error("unsupported JSON value");
}

function rawHash(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("base64url");
}

function taggedHash(domain: Domain, bytes: Buffer): string {
  const preimage = Buffer.concat([Buffer.from(SEPARATORS[domain]), Buffer.from([0]), bytes]);
  return `sha-256:${rawHash(preimage)}`;
}

function exactKeys(object: unknown, keys: string[]): boolean {
  if (!object || typeof object !== "object" || Array.isArray(object)) return false;
  return canonical(Object.keys(object).sort() as string[]) === canonical([...keys].sort());
}

function walk(root: string, directory: string = root): CorpusEntry[] {
  return readdirSync(directory).flatMap((name) => {
    const path = join(directory, name);
    const stat = lstatSync(path);
    if (stat.isDirectory()) return walk(root, path);
    if (!stat.isFile()) throw new Error("non-regular corpus entry");
    return [{ path: relative(root, path).split(sep).join("/"), size: stat.size }];
  });
}

function strictBase64url(text: unknown): Result<Buffer> {
  if (typeof text !== "string") return fail("invalid_type");
  if (text.includes("=")) return fail("base64url_padded");
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return fail("base64url_invalid");
  const bytes = Buffer.from(text, "base64url");
  return bytes.toString("base64url") === text ? ok(bytes) : fail("base64url_invalid");
}

// The I-JSON decoder mirror: duplicate member names, trailing
// non-whitespace, integer literals beyond the ECMAScript safe range, and
// numbers that cannot round-trip a double are rejected with the decoder's
// closed codes, in the decoder's own order.
const MAXIMUM_SAFE_INTEGER = 9007199254740991n;
const NUMBER_TOKEN = /(?:-?(?:0|[1-9][0-9]*))(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
// Retain text order separately from JavaScript's integer-key enumeration.
// Plain property access remains compatible with existing artifact consumers.
const JSON_MEMBER_ORDER = new WeakMap<object, string[]>();

function readJsonValue(text: string, index: number, limits: Limits, depth = 0, bytes?: Buffer): JsonReader {
  index = skipWhitespace(text, index);
  const char = text[index];
  if (char === undefined) return { status: "need-character" };
  if (char === "{") {
    const members = new Map<string, unknown>();
    let duplicate = false;
    let count = 0;
    let cursor = skipWhitespace(text, index + 1);
    if (text[cursor] !== "}" && text[cursor] !== '"') return { status: "syntax" };
    if (depth + 1 > limits.max_depth) return { status: "error", code: "limit_exceeded" };
    if (text[cursor] === "}") return { status: "ok", value: {}, index: cursor + 1 };
    for (;;) {
      if (text[cursor] !== '"') return { status: "syntax" };
      const key = readJsonString(text, cursor, bytes);
      if (key.status !== "ok") return key;
      if (Buffer.byteLength(key.value) > limits.max_string_bytes) return { status: "error", code: "limit_exceeded" };
      cursor = skipWhitespace(text, key.index);
      if (text[cursor] !== ":") return { status: "syntax" };
      const item = readJsonValue(text, skipWhitespace(text, cursor + 1), limits, depth + 1, bytes);
      if (item.status !== "ok") return item;
      cursor = skipWhitespace(text, item.index);
      if (text[cursor] !== "," && text[cursor] !== "}") return { status: "syntax" };
      if (item.deferredCode) return { status: "error", code: item.deferredCode };
      if (++count > limits.max_object_members) return { status: "error", code: "limit_exceeded" };
      duplicate ||= members.has(key.value);
      members.set(key.value, item.value);
      if (text[cursor] === ",") { cursor = skipWhitespace(text, cursor + 1); continue; }
      if (text[cursor] === "}") {
        if (duplicate) return { status: "error", code: "duplicate_member" };
        const object = Object.fromEntries(members);
        JSON_MEMBER_ORDER.set(object, [...members.keys()]);
        return { status: "ok", value: object, index: cursor + 1 };
      }
      return { status: "syntax" };
    }
  }
  if (char === "[") {
    const items: unknown[] = [];
    let cursor = skipWhitespace(text, index + 1);
    if (text[cursor] === undefined) return { status: "syntax" };
    if (depth + 1 > limits.max_depth) return { status: "error", code: "limit_exceeded" };
    if (text[cursor] === "]") return { status: "ok", value: items, index: cursor + 1 };
    for (;;) {
      const item = readJsonValue(text, cursor, limits, depth + 1, bytes);
      if (item.status !== "ok") return item;
      cursor = skipWhitespace(text, item.index);
      if (text[cursor] !== "," && text[cursor] !== "]") return { status: "syntax" };
      if (item.deferredCode) return { status: "error", code: item.deferredCode };
      if (items.length >= limits.max_array_items) return { status: "error", code: "limit_exceeded" };
      items.push(item.value);
      if (text[cursor] === ",") { cursor = skipWhitespace(text, cursor + 1); continue; }
      if (text[cursor] === "]") return { status: "ok", value: items, index: cursor + 1 };
      return { status: "syntax" };
    }
  }
  if (char === '"') {
    const string = readJsonString(text, index, bytes);
    if (string.status === "ok" && Buffer.byteLength(string.value) > limits.max_string_bytes) return { status: "error", code: "limit_exceeded" };
    return string.status === "ok" ? { status: "ok", value: string.value, index: string.index } : string;
  }
  for (const [literal, value] of [["true", true], ["false", false], ["null", null]] as [string, boolean | null][]) {
    if (text.startsWith(literal, index)) return { status: "ok", value, index: index + literal.length };
  }
  NUMBER_TOKEN.lastIndex = index;
  const token = NUMBER_TOKEN.exec(text);
  if (token) {
    const literal = token[0];
    // A fraction or exponent that starts without its digits is a syntax error,
    // as in the reference: "1." and "1e" are invalid_syntax, while a "." after
    // a fraction or an "e" after an exponent is ordinary trailing input.
    const next = text[index + literal.length];
    if ((next === "." && !/[.eE]/.test(literal)) || ((next === "e" || next === "E") && !/[eE]/.test(literal))) return { status: "syntax" };
    const numberError = (code: string): JsonReader => ({ status: "ok", deferredCode: code, index: index + literal.length });
    if (/^-?[0-9]+$/.test(literal)) {
      if (literal.replace(/^-/, "").length > 21) return numberError("number_not_double_expressible");
      const magnitude = BigInt(literal);
      if (magnitude > MAXIMUM_SAFE_INTEGER || magnitude < -MAXIMUM_SAFE_INTEGER) {
        if (JSON.stringify(Number(literal)) !== literal) return numberError("number_not_double_expressible");
        return { status: "ok", value: new Number(Number(literal)), index: index + literal.length };
      }
    } else {
      if (literal.length > 32) return numberError("number_not_double_expressible");
      if (!Number.isFinite(Number(literal))) return numberError("invalid_number");
    }
    // Float-ness follows the lexeme (fraction or exponent), never the value:
    // "0.0" and "2e0" are floats even though their double is integral, so the
    // tagged projection matches the reference decoder instead of collapsing.
    const boxed: CanonicalValue = /[.eE]/.test(literal) ? new Number(Number(literal)) : Number(literal);
    return { status: "ok", value: boxed, index: NUMBER_TOKEN.lastIndex };
  }
  return { status: "syntax" };
}

function readJsonString(text: string, index: number, bytes?: Buffer):
  { status: "ok"; value: string; index: number } | { status: "syntax" } | { status: "error"; code: string } {
  if (text[index] !== '"') return { status: "syntax" };
  let end = index + 1;
  while (end < text.length) {
    if (text[end] === "\\") { end += 2; continue; }
    if (text[end] === '"') break;
    end += 1;
  }
  if (text[end] !== '"') return { status: "syntax" };
  try {
    let literal = text.slice(index, end + 1);
    if (bytes) {
      try {
        literal = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(index, end + 1));
      } catch (_error) {
        return { status: "error", code: "invalid_encoding" };
      }
    }
    const value = JSON.parse(literal);
    if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(value)) {
      return { status: "syntax" };
    }
    for (const codepoint of value) {
      const unit = codepoint.codePointAt(0);
      if ((unit >= 0xfdd0 && unit <= 0xfdef) || (unit & 0xfffe) === 0xfffe) {
        return { status: "error", code: "invalid_encoding" };
      }
    }
    return { status: "ok", value, index: end + 1 };
  } catch (_error) {
    return { status: "syntax" };
  }
}

const JSON_WHITESPACE = /[ \t\n\r]/;

function skipWhitespace(text: any, index: any) {
  while (JSON_WHITESPACE.test(text[index])) index += 1;
  return index;
}

export function decodeJsonText(text: string, selected: Partial<Limits> = {}): Result<CanonicalValue> {
  try {
    selected = readOptionMembers(selected, Object.keys(DEFAULT_LIMITS));
  } catch (_error) {
    return fail("invalid_type");
  }
  if (!validLimits(selected)) return fail("invalid_limits");
  if (typeof text !== "string") return fail("invalid_type");
  return decodeBoundedJsonText(text, { ...DEFAULT_LIMITS, ...selected });
}

function decodeBoundedJsonText(text: string, limits: Limits): Result<CanonicalValue> {
  if (Buffer.byteLength(text) > limits.max_bytes) return fail("limit_exceeded");
  const value = readJsonValue(text, 0, limits);
  if (value.status === "need-character" || value.status === "syntax") return fail("invalid_syntax");
  if (value.status === "error") return fail(value.code as string);
  if (value.index === undefined || skipWhitespace(text, value.index) !== text.length) return fail("trailing_bytes");
  if (value.deferredCode) return fail(value.deferredCode);
  return ok(value.value as CanonicalValue);
}

function decodeJsonBytes(bytes: Buffer, limits: Limits = DEFAULT_LIMITS): Result<CanonicalValue> {
  try {
    if (bytes.length > limits.max_bytes) return fail("limit_exceeded");
    // Byte offsets stay intact while syntax and container callbacks run.
    // Decode UTF-8 only when the parser reaches a string token.
    const text = bytes.toString("latin1");
    const value = readJsonValue(text, 0, limits, 0, bytes);
    if (value.status === "error") return fail(value.code as string);
    if (value.status === "need-character" || value.status === "syntax") {
      // The reference classifies a parse failure by the input's encoding.
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
      return fail("invalid_syntax");
    }
    if (value.index === undefined || skipWhitespace(text, value.index) !== text.length) return fail("trailing_bytes");
    if (value.deferredCode) return fail(value.deferredCode);
    return ok(value.value as CanonicalValue);
  } catch (_error) {
    return fail("invalid_encoding");
  }
}

export type Limits = {
  max_bytes: number; max_depth: number; max_object_members: number; max_array_items: number; max_string_bytes: number; max_artifact_set_items: number; max_artifact_set_bytes: number;
};
export type Profile = { algorithms?: string[]; revisions?: { min: number; max: number } };
export type VerificationOptions = { limits?: Partial<Limits>; profile?: Profile };
export type DescriptorVerificationOptions = VerificationOptions & { descriptor_checkpoint?: string };
export type PublicationVerificationOptions = DescriptorVerificationOptions & { party_id?: string };
export type ChainVerificationOptions = VerificationOptions & {
  expect?: { head_digest?: string; min_revision_number?: number };
};
export type ObservationOptions = VerificationOptions & { observed_at?: string };
type VerifierOptions = PublicationVerificationOptions & ChainVerificationOptions & ObservationOptions;

export const DEFAULT_LIMITS: Readonly<Limits> = Object.freeze({
  max_bytes: 1_048_576,
  max_depth: 64,
  max_object_members: 1_024,
  max_array_items: 4_096,
  max_string_bytes: 65_536,
  max_artifact_set_items: 1_024,
  max_artifact_set_bytes: 67_108_864,
});
const JSON_DEFAULT_LIMITS = DEFAULT_LIMITS;

// The compiled maximums mirror lib/charter_agreement_protocol/limits.ex: the
// greatest caller-selectable value per field, not the defaults.
export const MAXIMUM_LIMITS: Readonly<Limits> = Object.freeze({
  max_bytes: 16_777_216,
  max_depth: 128,
  max_object_members: 65_536,
  max_array_items: 65_536,
  max_string_bytes: 1_048_576,
  max_artifact_set_items: 4_096,
  max_artifact_set_bytes: 1_073_741_824,
});
const LIMIT_MAXIMUMS = MAXIMUM_LIMITS;

function validLimits(selected: AnyRecord): boolean {
  if (!isRecord(selected)) return false;
  const maximums: Record<string, number> = LIMIT_MAXIMUMS;
  return Object.entries(selected).every(([name, value]) =>
    Object.hasOwn(maximums, name) && Number.isInteger(value) && value >= 0 && value <= maximums[name]
  );
}

function jsonWithinLimits(value: any, bytes: Buffer, selected: AnyRecord = {}): Result<unknown> {
  const limits: Record<string, number> = { ...JSON_DEFAULT_LIMITS, ...selected };
  if (bytes.length > limits.max_bytes) return fail("limit_exceeded");

  function visit(item: any, depth: any) {
    if (typeof item === "string") {
      if (Buffer.byteLength(item) > limits.max_string_bytes) throw new Error("limit");
      return;
    }
    if (Array.isArray(item)) {
      if (depth + 1 > limits.max_depth || item.length > limits.max_array_items) throw new Error("limit");
      item.forEach((child) => visit(child, depth + 1));
      return;
    }
    if (item && typeof item === "object" && !(item instanceof Number)) {
      const entries = Object.entries(item);
      if (depth + 1 > limits.max_depth || entries.length > limits.max_object_members) throw new Error("limit");
      entries.forEach(([key, child]) => {
        if (Buffer.byteLength(key) > limits.max_string_bytes) throw new Error("limit");
        visit(child, depth + 1);
      });
    }
  }

  try {
    visit(value, 0);
    return ok(value);
  } catch (_limit) {
    return fail("limit_exceeded");
  }
}

export function jsonProjection(value: any): Projection {
  if (value === null) return { tag: "null" };
  if (value instanceof Number) return { tag: "float", value: Number.prototype.valueOf.call(value) };
  if (Number.isInteger(value)) return { tag: "integer", value };
  if (Array.isArray(value)) return { tag: "array", items: value.map(jsonProjection) };
  if (value && typeof value === "object") return { tag: "object", members: (JSON_MEMBER_ORDER.get(value) ?? Object.keys(value)).map((key) => [key, jsonProjection(value[key])]) };
  if (typeof value === "string") return { tag: "string", value };
  if (typeof value === "boolean") return { tag: "boolean", value };
  return { tag: "float", value };
}

const PROTECTED_MEMBERS = ["alg", "kid", "typ"];

function canonicalTextError(value: CanonicalValue, text: string): string | null {
  try {
    return canonical(value) === text ? null : "non_canonical_bytes";
  } catch (error) {
    return error instanceof Error ? error.message : "invalid_type";
  }
}

function decodeJws(compact: unknown, limits: Limits = DEFAULT_LIMITS, expectedTyp?: string): Result<{ header: Record<string, string>; payload: AnyRecord; payloadBytes: Buffer; signature: Buffer; signingInput: Buffer }> {
  if (typeof compact !== "string") return fail("compact_invalid");
  if (Buffer.byteLength(compact) > limits.max_bytes) return fail("limit_exceeded");
  const segments = compact.split(".");
  if (segments.length !== 3) return fail("compact_invalid");
  const protectedBytes = strictBase64url(segments[0]);
  const payloadBytes = strictBase64url(segments[1]);
  const signatureBytes = strictBase64url(segments[2]);
  if (!protectedBytes.ok || !payloadBytes.ok) return fail("compact_invalid");
  if (!signatureBytes.ok) return fail("signature_invalid");
  const headerValue = decodeJsonBytes(protectedBytes.value, limits);
  if (!headerValue.ok || !isRecord(headerValue.value) || canonicalTextError(headerValue.value, protectedBytes.value.toString())) return fail("protected_header_invalid");
  const header = headerValue.value as Record<string, string>;
  if (!exactKeys(header, PROTECTED_MEMBERS) || typeof header.alg !== "string" || !ALG_ROWS.some((row) => row.name === header.alg) ||
      typeof header.typ !== "string" || (expectedTyp !== undefined && header.typ !== expectedTyp) ||
      typeof header.kid !== "string" || !/^[A-Za-z0-9._~-]{1,128}$/.test(header.kid)) return fail("protected_header_invalid");
  const payloadValue = decodeJsonBytes(payloadBytes.value, limits);
  if (!payloadValue.ok) return fail("non_canonical_bytes");
  const integerError = integerTokenError(payloadValue.value, schemaForType(expectedTyp));
  if (integerError) return fail(integerError);
  if (canonicalTextError(payloadValue.value, payloadBytes.value.toString())) return fail("non_canonical_bytes");
  if (!isRecord(payloadValue.value)) return fail("protected_header_invalid");
  const payload = payloadValue.value as AnyRecord;
  if (payload.protocol_revision === 9 && header.typ !== "cap+party") return fail("protected_header_invalid");
  if (payload.protocol_revision === 8 && !["cap+party", "cap+acceptance", "cap+termination"].includes(header.typ)) return fail("protected_header_invalid");
  if (typeof payload.protocol_revision !== "number" || !Number.isInteger(payload.protocol_revision) || !algBinds(header.alg, payload.protocol_revision)) return fail("protected_header_invalid");
  const row = ALG_ROWS.find((one) => one.name === header.alg)!;
  if (signatureBytes.value.length !== row.signatureBytes) return fail("signature_invalid");
  return ok({ header, payload, payloadBytes: payloadBytes.value, signature: signatureBytes.value, signingInput: Buffer.from(`${segments[0]}.${segments[1]}`) });
}

const ED25519_FIELD_PRIME = 2n ** 255n - 19n;
const ED25519_SUBGROUP_ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;
const ED25519_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const ED25519_SQRT_MINUS_ONE = 0x2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0n;

function ed25519Field(value: bigint): bigint {
  const reduced = value % ED25519_FIELD_PRIME;
  return reduced < 0n ? reduced + ED25519_FIELD_PRIME : reduced;
}

function squareEd25519(value: bigint, count: number): bigint {
  for (let i = 0; i < count; i++) value = value * value % ED25519_FIELD_PRIME;
  return value;
}

// Fixed addition chain for (p - 5) / 8 = 2^252 - 3: 251 squarings and 11 multiplies.
function ed25519Power(base: bigint): bigint {
  const x2 = squareEd25519(base, 1);
  const x9 = squareEd25519(x2, 2) * base % ED25519_FIELD_PRIME;
  const x11 = x9 * x2 % ED25519_FIELD_PRIME;
  const x31 = squareEd25519(x11, 1) * x9 % ED25519_FIELD_PRIME;
  const x10 = squareEd25519(x31, 5) * x31 % ED25519_FIELD_PRIME;
  const x20 = squareEd25519(x10, 10) * x10 % ED25519_FIELD_PRIME;
  const x40 = squareEd25519(x20, 20) * x20 % ED25519_FIELD_PRIME;
  const x50 = squareEd25519(x40, 10) * x10 % ED25519_FIELD_PRIME;
  const x100 = squareEd25519(x50, 50) * x50 % ED25519_FIELD_PRIME;
  const x200 = squareEd25519(x100, 100) * x100 % ED25519_FIELD_PRIME;
  const x250 = squareEd25519(x200, 50) * x50 % ED25519_FIELD_PRIME;
  return squareEd25519(x250, 2) * base % ED25519_FIELD_PRIME;
}

// Homogeneous Edwards coordinates keep the doublings free of division.
function doubleEd25519Point([x, y, z]: [bigint, bigint, bigint]): [bigint, bigint, bigint] {
  const xSquared = ed25519Field(x * x);
  const ySquared = ed25519Field(y * y);
  const sum = ed25519Field(ySquared - xSquared);
  const difference = ed25519Field(sum - 2n * z * z);
  return [ed25519Field(2n * x * y * difference), ed25519Field(-sum * (xSquared + ySquared)), ed25519Field(sum * difference)];
}

function decodeLittleEndian(buffer: Buffer): bigint {
  let value = 0n;
  for (let index = buffer.length - 1; index >= 0; index -= 1) value = (value << 8n) | BigInt(buffer[index]);
  return value;
}

// Decode a canonical curve point, reject negative zero and small order,
// and admit mixed order. Keys and signature R share this rule.
function strictEd25519Point(point: Buffer): boolean {
  if (point.length !== 32) return false;
  const y = decodeLittleEndian(point) & ((1n << 255n) - 1n);
  const sign = BigInt(point[31] >> 7);
  if (y >= ED25519_FIELD_PRIME) return false;
  const ySquared = ed25519Field(y * y);
  const numerator = ed25519Field(ySquared - 1n);
  const denominator = ed25519Field(ED25519_D * ySquared + 1n);
  if (denominator === 0n) return false;
  // RFC 8032 section 5.1.3 combines inversion and square root in one exponentiation.
  const cubed = ed25519Field(denominator * denominator * denominator);
  const seventh = ed25519Field(cubed * cubed * denominator);
  let root = ed25519Field(numerator * cubed * ed25519Power(ed25519Field(numerator * seventh)));
  if (ed25519Field(denominator * root * root) !== numerator) root = ed25519Field(root * ED25519_SQRT_MINUS_ONE);
  if (ed25519Field(denominator * root * root) !== numerator || (root === 0n && sign === 1n)) return false;
  const x = (root & 1n) === sign ? root : ed25519Field(-root);
  const [x8, y8, z8] = doubleEd25519Point(doubleEd25519Point(doubleEd25519Point([x, y, 1n])));
  return !(x8 === 0n && ed25519Field(y8 - z8) === 0n);
}

function strictEd25519Signature(signature: Buffer): boolean {
  return signature.length === 64 && strictEd25519Point(signature.subarray(0, 32)) &&
    decodeLittleEndian(signature.subarray(32)) < ED25519_SUBGROUP_ORDER;
}

const ML_DSA_SPKI_PREFIXES = {
  "ML-DSA-44": Buffer.from("30820532300b06096086480165030403110382052100", "hex"),
  "ML-DSA-65": Buffer.from("308207b2300b0609608648016503040312038207a100", "hex"),
  "ML-DSA-87": Buffer.from("30820a32300b060960864801650304031303820a2100", "hex"),
};

function mldsa(keyAlgorithm: string, rawKey: string, message: Buffer, signature: Buffer): boolean {
  try {
    const key = Buffer.from(rawKey, "base64url");
    const prefixes: Record<string, Buffer> = ML_DSA_SPKI_PREFIXES;
    const prefix = prefixes[keyAlgorithm];
    if (!prefix || !signature || signature.length === 0) return false;
    const spki = createPublicKey({ key: Buffer.concat([prefix, key]), format: "der", type: "spki" });
    return nodeVerifySignature(null, message, spki, signature);
  } catch (_error) {
    return false;
  }
}

// Key resolution follows the registry: the kid-resolved active key's
// algorithm must equal the envelope row's keyAlgorithm, and its decoded
// byte length must equal the row's exact value.
function keyMatchesRow(key: AnyRecord | undefined, row: AlgRow): boolean {
  if (!key || key.algorithm !== row.keyAlgorithm || key.status !== "active") return false;
  return validPublicKey(key.public_key, row);
}

function validPublicKey(rawKey: unknown, row: AlgRow): boolean {
  const decoded = strictBase64url(rawKey);
  return decoded.ok && decoded.value.length === row.publicKeyBytes &&
    (row.keyAlgorithm !== "Ed25519" || strictEd25519Point(decoded.value));
}

function envelopeDigest(compact: string): string {
  return taggedHash("compact_envelope", Buffer.from(compact));
}

function verifyDecodedJws(decoded: { header: Record<string, string>; payload: AnyRecord; signingInput: Buffer; signature: Buffer }, typ: string, keys: any[], settings: Settings = DEFAULT_SETTINGS): Result<null> {
  const admission = profileError(decoded.header.alg, decoded.payload.protocol_revision, settings);
  if (admission) return fail(admission);
  const row = ALG_ROWS.find((one) => one.name === decoded.header.alg);
  if (!row || decoded.header.typ !== typ || typeof decoded.header.kid !== "string") return fail("signature_invalid");
  const key = keys.find((one) => one.key_id === decoded.header.kid && keyMatchesRow(one, row));
  if (!key) return fail("signature_invalid");
  return verifyRawSignature(decoded.signingInput, decoded.signature, key.public_key, row);
}

function verifyRawSignature(message: Buffer, signature: Buffer, publicKey: string, row: AlgRow): Result<null> {
  const bytes = Buffer.from(publicKey, "base64url");
  if (signature.length !== row.signatureBytes) return fail("signature_invalid");
  if (row.keyAlgorithm === "Ed25519" && !strictEd25519Signature(signature)) return fail("signature_invalid");
  if (!runtimeSupportsAlgorithm(row.keyAlgorithm)) return fail("algorithm_unsupported_on_substrate");
  try {
    const prefix = row.keyAlgorithm === "Ed25519" ? Buffer.from("302a300506032b6570032100", "hex") : ML_DSA_SPKI_PREFIXES[row.keyAlgorithm as keyof typeof ML_DSA_SPKI_PREFIXES];
    const spki = createPublicKey({ key: Buffer.concat([prefix, bytes]), format: "der", type: "spki" });
    const verified = nodeVerifySignature(null, message, spki, signature);
    return verified ? ok(null) : fail("signature_invalid");
  } catch (_error) {
    return fail(runtimeSupportsAlgorithm(row.keyAlgorithm) ? "signature_invalid" : "algorithm_unsupported_on_substrate");
  }
}

type DecodedJws = Extract<ReturnType<typeof decodeJws>, { ok: true }>["value"];
type PreparedArtifact<F extends AnyRecord = AnyRecord> = { decoded: DecodedJws; keys: AnyRecord[]; holderKeys?: AnyRecord[]; facts: F; missingKeyCode: string; scopeStatus: ScopeStatus };

function preparedArtifact<F extends AnyRecord>(decoded: DecodedJws, keys: AnyRecord[], facts: F, missingKeyCode: string, scopeStatus: ScopeStatus = facts.scope_status ?? "not_required"): Result<PreparedArtifact<F>> {
  return ok({ decoded, keys: keys.filter((key) => key.key_id === decoded.header.kid && key.status === "active"), facts, missingKeyCode, scopeStatus });
}

function finishPreparedArtifact<F extends AnyRecord>(prepared: Result<PreparedArtifact<F>>, settings: Settings): Result<F> {
  if (!prepared.ok) return prepared;
  const { decoded, keys, facts, missingKeyCode, scopeStatus } = prepared.value;
  if (keys.length === 0) return fail(missingKeyCode);
  const signature = verifyDecodedJws(decoded, decoded.header.typ, keys, settings);
  if (!signature.ok) return signature;
  if (decoded.header.typ === "cap+party" && scopeStatus === "outside") return fail("descriptor_chain_invalid");
  return ok(facts);
}

function verifiedReceiptKey(prepared: PreparedArtifact, settings: Settings): Result<AnyRecord> {
  const { decoded, keys } = prepared;
  const candidates = keys.map((key) => ({ key, result: verifyDecodedJws(decoded, "cap+receipt", [key], settings) }));
  const verified = candidates.filter((one) => one.result.ok);
  if (verified.length !== 1) {
    const diagnostic = candidates.find((one) => !one.result.ok && ["algorithm_outside_profile", "revision_outside_profile", "algorithm_unsupported_on_substrate"].includes(one.result.code));
    return fail(verified.length === 0 && diagnostic && !diagnostic.result.ok ? diagnostic.result.code : "signature_invalid");
  }
  const holders = prepared.holderKeys ?? keys;
  const key = verified[0].key;
  return holders.some((holder) => holder.public_key === key.public_key && holder.algorithm === key.algorithm)
    ? ok(key) : fail("receipt_claims_mismatch");
}

const TIMESTAMP_GRAMMAR = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z$/;

// Exact RFC 3339 UTC parse mirroring Timestamp.ex: real calendar date, hour
// 0..23, minute 0..59, second 0..59 with :60 reserved for 23:59 on June 30 and
// December 31, fractions kept as trimmed decimal strings. The tick coordinate
// preserves the leap-second slot; fraction comparison pads to equal width, so
// sub-millisecond precision never truncates the way Date.parse does.
function parseTimestamp(value: unknown): { ticks: number; fraction: string } | null {
  if (typeof value !== "string") return null;
  const match = TIMESTAMP_GRAMMAR.exec(value);
  if (!match) return null;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  const utc = date.getTime();
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) return null;
  if (hour > 23 || minute > 59 || second > 60) return null;
  if (second === 60 && !(hour === 23 && minute === 59 && ((month === 6 && day === 30) || (month === 12 && day === 31)))) return null;
  const days = Math.floor(utc / 86400000);
  const base = days * 86400 + hour * 3600 + minute * 60 + Math.min(second, 59);
  return { ticks: base * 2 + (second === 60 ? 1 : 0), fraction: (match[7] || "").replace(/0+$/, "") };
}

function observation(options: ObservationOptions): Result<ReturnType<typeof parseTimestamp>> {
  if (!Object.hasOwn(options, "observed_at")) return ok(null);
  const value = options.observed_at;
  const parsed = typeof value === "string" && Buffer.byteLength(value) <= 64 ? parseTimestamp(value) : null;
  return parsed ? ok(parsed) : fail("invalid_type");
}

function issuerTimeOrdering(issued: string, observed: ReturnType<typeof parseTimestamp>): "before" | "equal" | "after" | null {
  if (!observed) return null;
  const order = compareTimestamps(parseTimestamp(issued)!, observed);
  return order < 0 ? "before" : order > 0 ? "after" : "equal";
}

function compareTimestamps(left: { ticks: number; fraction: string }, right: { ticks: number; fraction: string }): number {
  if (left.ticks !== right.ticks) return left.ticks < right.ticks ? -1 : 1;
  const width = Math.max(left.fraction.length, right.fraction.length);
  const paddedLeft = left.fraction.padEnd(width, "0");
  const paddedRight = right.fraction.padEnd(width, "0");
  if (paddedLeft === paddedRight) return 0;
  return paddedLeft < paddedRight ? -1 : 1;
}

function prepareDescriptor(compact: string, predecessor: { digest: string; payload: AnyRecord; lineage?: string[] } | null = null, settings: Settings = DEFAULT_SETTINGS) {
  const decoded = decodeJws(compact, settings.limits, "cap+party");
  if (!decoded.ok) return decoded;
  const grammar = descriptorClaimsError(decoded.value.payload);
  if (grammar) return fail(grammar);
  return prepareDecodedDescriptor(compact, decoded.value, predecessor, settings);
}

type DecodedDescriptorEnvelope = Extract<ReturnType<typeof decodeJws>, { ok: true }>["value"];
type PreviousDescriptor = { digest: string; payload: AnyRecord; lineage?: string[] };

function prepareDecodedDescriptor(
  compact: string,
  decoded: DecodedDescriptorEnvelope,
  predecessor: PreviousDescriptor | null,
  settings: Settings,
  digest = descriptorContentDigest(decoded),
) {
  const { payload } = decoded;
  const keys = predecessor ? predecessor.payload.verification_keys : payload.verification_keys;
  if (payload.descriptor_number === 1) {
    if (predecessor) return fail("descriptor_chain_invalid");
    if (payload.prev_descriptor_digest !== undefined) return fail("descriptor_invalid");
  } else if (!predecessor || payload.prev_descriptor_digest !== predecessor.digest || payload.descriptor_number !== predecessor.payload.descriptor_number + 1 || payload.party_id !== (predecessor.payload.party_id ?? predecessor.digest)) {
    return fail("descriptor_chain_invalid");
  }
  if (predecessor?.payload.protocol_revision === 9 && payload.protocol_revision < 9) return fail("descriptor_revision_downgrade");
  // The envelope is admitted before its kid is looked up, as in the
  // reference, so an out-of-profile artifact whose kid names no key reports
  // the profile code. Acceptances and terminations do the same.
  const descriptorAdmission = profileError(decoded.header.alg, payload.protocol_revision, settings);
  if (descriptorAdmission) return fail(descriptorAdmission);
  const promise = predecessor?.payload.next_key_commitment;
  if (promise !== undefined &&
      (![8, 9].includes(payload.protocol_revision) || !equalDigest(promise, commitmentDigest(payload.verification_keys)))) {
    return fail("descriptor_commitment_mismatch");
  }
  if (!parseTimestamp(payload.effective_from)) {
    return fail("timestamp_invalid");
  }
  const proofs = verifyPossession(payload, digest, settings.profile);
  if (!proofs.ok) return proofs;
  const facts = factsRecord({ ...decoded, digest, envelope_digest: envelopeDigest(compact), compact, lineage: [compact, ...(predecessor?.lineage ?? [])], protocol_revision: payload.protocol_revision, alg: decoded.header.alg });
  const scopeStatus = predecessor?.payload.signing_scopes === undefined ? "not_required" :
    scopeForKey(predecessor.payload, decoded.header.kid, null, "descriptor").scope_status;
  return preparedArtifact(decoded, keys, facts, "descriptor_key_invalid", scopeStatus);
}

function descriptorContentDigest(decoded: DecodedJws): string {
  if (decoded.payload.protocol_revision !== 9) return taggedHash("party_descriptor_content", decoded.payloadBytes);
  return possessionContentDigest(decoded.payload);
}

function possessionContentDigest(payload: AnyRecord): string {
  const claims = { ...payload };
  delete claims.possession_proofs;
  return taggedHash("party_descriptor_content", Buffer.from(canonical(claims)));
}

function possessionKeys(payload: AnyRecord): { thumbprint: string; key: AnyRecord }[] {
  return payload.verification_keys.filter((key: AnyRecord) => key.status === "active")
    .map((key: AnyRecord) => ({ thumbprint: keyThumbprint(key), key }))
    .sort((a: { thumbprint: string }, b: { thumbprint: string }) => a.thumbprint < b.thumbprint ? -1 : a.thumbprint > b.thumbprint ? 1 : 0);
}

function possessionTranscript(descriptorDigest: string, thumbprint: string, algorithm: string): Buffer {
  return Buffer.from("charter-agreement-protocol/descriptor-possession\0" +
    canonical({ descriptor_digest: descriptorDigest, algorithm, key_thumbprint: thumbprint }));
}

function verifyPossession(payload: AnyRecord, digest: string, profile: ParsedProfile): Result<null> {
  if (payload.protocol_revision !== 9) return ok(null);
  const keys = possessionKeys(payload);
  const proofs = payload.possession_proofs;
  if (proofs.length !== keys.length || keys.some(({ thumbprint }, i) => proofs[i].key_thumbprint !== thumbprint)) {
    return fail("descriptor_possession_invalid");
  }
  for (const [i, { thumbprint, key }] of keys.entries()) {
    if (!profile.algorithms.includes(key.algorithm)) return fail("algorithm_outside_profile");
    const row = ALG_ROWS.find((candidate) => candidate.name === key.algorithm)!;
    const signature = strictBase64url(proofs[i].signature);
    if (!signature.ok || !validPublicKey(key.public_key, row)) return fail("descriptor_possession_invalid");
    const result = verifyRawSignature(possessionTranscript(digest, thumbprint, key.algorithm), signature.value, key.public_key, row);
    if (!result.ok) return result.code === "algorithm_unsupported_on_substrate" ? result : fail("descriptor_possession_invalid");
  }
  return ok(null);
}

function equalDigest(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let i = 0; i < left.length; i++) difference |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return difference === 0;
}

function keyThumbprint(key: AnyRecord): string {
  return taggedHash("signer_key", Buffer.from(canonical({ algorithm: key.algorithm, public_key: key.public_key })));
}

function activeThumbprints(keys: AnyRecord[]): string[] {
  return keys.filter((key) => key.status === "active").map(keyThumbprint);
}

function commitmentDigest(keys: AnyRecord[]): string {
  return taggedHash("descriptor_next_keys", Buffer.from(canonical(activeThumbprints(keys).sort())));
}

const SCOPE_KINDS = ["acceptance", "descriptor", "receipt", "termination"] as const;
type ScopeKind = (typeof SCOPE_KINDS)[number];
type ScopeStatus = "not_required" | "matched" | "outside" | "not_verified";
type ScopeFacts = { scope_status: ScopeStatus; signer_thumbprint: string | null };
type SigningScope = { role: string; signers: { key_thumbprint: string; artifact_kinds: ScopeKind[] }[] };
const UNVERIFIED_SCOPE: ScopeFacts = { scope_status: "not_verified", signer_thumbprint: null };

function scopeForKey(descriptor: AnyRecord | undefined, kid: string, role: string | null, kind: ScopeKind): ScopeFacts {
  const key = descriptor?.verification_keys.find((one: AnyRecord) => one.key_id === kid && one.status === "active");
  if (!key) return UNVERIFIED_SCOPE;
  const thumbprint = keyThumbprint(key);
  const scopes: SigningScope[] | undefined = descriptor?.signing_scopes;
  if (scopes === undefined) return { scope_status: "not_required", signer_thumbprint: thumbprint };
  const matched = scopes.some((scope) => (kind === "descriptor" || scope.role === role) &&
    scope.signers.some((signer) => signer.key_thumbprint === thumbprint && signer.artifact_kinds.includes(kind)));
  return { scope_status: matched ? "matched" : "outside", signer_thumbprint: thumbprint };
}

function scopeProjection(facts: AnyRecord): Partial<ScopeFacts> {
  const { scope_status, signer_thumbprint } = facts;
  return scope_status === "matched" || scope_status === "outside" ? { scope_status, signer_thumbprint } : {};
}

function descriptorFromCompact(compact: string, predecessor: { digest: string; payload: AnyRecord; lineage?: string[] } | null = null, settings: Settings = DEFAULT_SETTINGS) {
  return finishPreparedArtifact(prepareDescriptor(compact, predecessor, settings), settings);
}

// The nested schema admits registry encoding lengths; extraction checks
// the decoded bytes against the selected algorithm and canonical spelling.
// Those extraction failures use descriptor_invalid.
function keyGrammarError(payload: AnyRecord): string | null {
  if (!Array.isArray(payload.verification_keys) || payload.verification_keys.length === 0) {
    return "nested_invalid";
  }
  for (const one of payload.verification_keys) {
    // Malformed entries carry the typed code, never a dereference throw -
    // the pre-sign claims gate and the verify path share this walk.
    if (!one || typeof one !== "object" || typeof one.algorithm !== "string" || typeof one.public_key !== "string") {
      return "nested_invalid";
    }
    const row = ALG_ROWS.find((candidate) => candidate.name === one.algorithm && candidate.keyAlgorithm === one.algorithm);
    if (!row) return "nested_invalid";
    if (payload.protocol_revision === 9 && row.issuance !== "emit") return "descriptor_invalid";
    const bytes = Buffer.from(one.public_key, "base64url");
    if (bytes.length !== row.publicKeyBytes || bytes.toString("base64url") !== one.public_key) {
      return "descriptor_invalid";
    }
    if (one.algorithm !== "Ed25519" &&
        !(Number.isInteger(payload.protocol_revision) && payload.protocol_revision >= 3)) {
      return "descriptor_invalid";
    }
  }
  return null;
}

type DescriptorPosition = "head" | "superseded" | "contested";

function checkpointOption(options: DescriptorVerificationOptions): Result<string | undefined> {
  if (!Object.hasOwn(options, "descriptor_checkpoint")) return ok(undefined);
  return validTaggedDigest(options.descriptor_checkpoint) ? ok(options.descriptor_checkpoint) : fail("invalid_type");
}

function checkCheckpoint(checkpoint: string | undefined, digests: Iterable<string>): Result<null> {
  return checkpoint === undefined || new Set(digests).has(checkpoint) ? ok(null) : fail("descriptor_checkpoint_mismatch");
}

function descriptorChain(compacts: string[], settings: Settings = DEFAULT_SETTINGS, checkpoint?: string) {
  if (!Array.isArray(compacts) || compacts.length === 0) return fail("descriptor_chain_invalid");
  if (compacts.length > settings.limits.max_artifact_set_items) return fail("limit_exceeded");
  const entries = [];
  for (const compact of compacts) {
    const decoded = decodeJws(compact, settings.limits, "cap+party");
    if (!decoded.ok || descriptorClaimsError(decoded.value.payload)) return fail("descriptor_chain_invalid");
    entries.push({ compact, digest: descriptorContentDigest(decoded.value), payload: decoded.value.payload });
  }
  const roots = entries.filter((entry) => entry.payload.descriptor_number === 1);
  if (roots.length !== 1 || new Set(entries.map((entry) => entry.digest)).size !== entries.length) return fail("descriptor_chain_invalid");
  const root = descriptorFromCompact(roots[0].compact, null, settings);
  if (!root.ok) return root;
  const pending = [root.value];
  const descriptors: typeof pending = [];
  const children = new Map<string, typeof entries>();
  for (const entry of entries) {
    const prev = entry.payload.prev_descriptor_digest;
    if (prev) children.set(prev, [...(children.get(prev) ?? []), entry]);
  }
  while (pending.length > 0) {
    const predecessor = pending.pop()!;
    descriptors.push(predecessor);
    const siblings = children.get(predecessor.digest) ?? [];
    const results = siblings.map((entry) => descriptorFromCompact(entry.compact, predecessor, settings));
    const failures = results.filter((result) => !result.ok).map((result) => result.code);
    if (failures.length > 0) return historyFailure(failures);
    // Complete each child's branch before evaluating the next child's descendants.
    for (const result of results.reverse()) if (result.ok) pending.push(result.value);
  }
  if (descriptors.length !== entries.length) return fail("descriptor_chain_invalid");
  const pinned = checkCheckpoint(checkpoint, descriptors.map((entry) => entry.digest));
  if (!pinned.ok) return pinned;
  const splits = [...children].filter(([, group]) => group.length > 1);
  const siblings = splits.flatMap(([, group]) => group.map((entry) => entry.digest));
  descriptors.sort((a, b) => a.payload.descriptor_number - b.payload.descriptor_number ||
    (a.digest < b.digest ? -1 : a.digest > b.digest ? 1 : 0));
  const splitParents = new Set(splits.map(([digest]) => digest));
  const forkPoint = descriptors.find((entry) => splitParents.has(entry.digest))?.digest ?? null;
  const branches: Record<string, string> = {};
  const positions: Record<string, DescriptorPosition> = {};
  const positioned = descriptors.map((descriptor) => {
    const parent = descriptor.payload.prev_descriptor_digest;
    const branchId = forkPoint && parent === forkPoint ? descriptor.digest : branches[parent] ?? null;
    if (branchId) branches[descriptor.digest] = branchId;
    const position = branchId ? "contested" : children.has(descriptor.digest) ? "superseded" : "head";
    positions[descriptor.digest] = position;
    return { ...descriptor, descriptor_position: position, branch_id: branchId };
  });
  const siblingDescriptors = [...new Set(siblings)].sort();
  const fork_evidence = forkPoint ? factsRecord({ kind: "sibling_descriptors", sibling_descriptors: siblingDescriptors }) : null;
  return ok(factsRecord({ descriptors: positioned, topology: forkPoint ? "forked" : "linear", positions, siblingDescriptors, fork_evidence, fork_point: forkPoint, branches }));
}

function historyFailure(codes: string[]): Result<never> {
  for (const code of ["descriptor_revision_downgrade", "descriptor_possession_invalid"]) {
    if (codes.every((candidate) => candidate === code)) return fail(code);
  }
  const ordered = ["algorithm_outside_profile", "revision_outside_profile", "algorithm_unsupported_on_substrate"];
  if (codes.some((code) => !ordered.includes(code))) return fail("descriptor_chain_invalid");
  return fail(ordered.find((code) => codes.includes(code))!);
}

function descriptorViews(compacts: string[], settings: Settings = DEFAULT_SETTINGS) {
  if (!Array.isArray(compacts)) return fail("chain_invalid");
  const groups = new Map<string, string[]>();
  for (const compact of compacts) {
    const decoded = decodeJws(compact, settings.limits, "cap+party");
    if (!decoded.ok) return decoded;
    const shape = descriptorClaimsError(decoded.value.payload);
    if (shape) return fail(shape);
    const id = decoded.value.payload.party_id ?? descriptorContentDigest(decoded.value);
    groups.set(id, [...(groups.get(id) ?? []), compact]);
  }
  if (groups.size < 2) return fail("chain_invalid");
  const histories = [];
  for (const id of [...groups.keys()].sort()) {
    const chain = descriptorChain(groups.get(id)!, settings);
    if (!chain.ok) return chain;
    histories.push(chain.value);
  }
  return ok(factsRecord({ histories, descriptors: histories.flatMap((chain) => chain.descriptors),
    positions: Object.assign({}, ...histories.map((chain) => chain.positions)),
    siblingDescriptors: histories.flatMap((chain) => chain.siblingDescriptors),
    topology: histories.some((chain) => chain.topology === "forked") ? "forked" : "linear" }));
}

const EXTENSION_PROFILES = [
  { namespace: "com.example/pricing-indexed", owner: "Example Charter Profiles", criticality: "critical", state: "active", schema_digest: "sha-256:W88CU79l5r7YYCv2vuUTELifnM4GDKfbZPULSpDgQ2Y", a2a_uri: "https://example.com/charter-profiles/pricing-indexed", promoted_at_revision: null, surface: "charter_revision" },
  { namespace: "com.example/pricing-indexed-observation", owner: "Example Charter Profiles", criticality: "optional", state: "active", schema_digest: "sha-256:6e4emU-CATXhAVFi9XaIIZUzZbCAQBcGkVwJpkZzWk8", a2a_uri: "https://example.com/charter-profiles/pricing-indexed-observation", promoted_at_revision: null, surface: "receipt" },
  { namespace: "com.example.charter/default", owner: "Example Charter Profiles", criticality: "optional", state: "active", schema_digest: null, a2a_uri: "https://example.com/charter-profiles/com.example.charter/default", promoted_at_revision: null, surface: "receipt" },
  { namespace: "com.example/identity-vlei", owner: "Example Charter Profiles", criticality: "optional", state: "reserved", schema_digest: null, a2a_uri: "https://example.com/charter-profiles/identity-vlei", promoted_at_revision: null, surface: "party_descriptor" },
  { namespace: "com.example/identity-eidas-qeaa", owner: "Example Charter Profiles", criticality: "optional", state: "reserved", schema_digest: null, a2a_uri: "https://example.com/charter-profiles/identity-eidas-qeaa", promoted_at_revision: null, surface: "party_descriptor" },
  { namespace: "com.example/retired-profile", owner: "Example Charter Profiles", criticality: "critical", state: "retired", schema_digest: null, a2a_uri: "https://example.com/charter-profiles/retired-profile", promoted_at_revision: 1, surface: "charter_revision" },
];

function criticalRevisionProfile(namespace: string) {
  return EXTENSION_PROFILES.find((profile) =>
    profile.namespace === namespace && profile.criticality === "critical" &&
    profile.state === "active" && profile.surface === "charter_revision"
  ) || null;
}

function extensionRegistryDigest(): string {
  const document = Object.fromEntries(EXTENSION_PROFILES.map((profile) => [
    profile.namespace,
    {
      namespace: profile.namespace,
      owner: profile.owner,
      criticality: profile.criticality,
      state: profile.state,
      schema_digest: profile.schema_digest,
      a2a_uri: profile.a2a_uri,
      promoted_at_revision: profile.promoted_at_revision,
    },
  ]));
  return taggedHash("extension_registry", Buffer.from(canonical(document)));
}

type FieldRule = {
  name: string;
  type: "string" | "integer" | "object" | "array";
  required: boolean;
  constraint?: (value: any) => boolean;
  cardinality?: [number, number];
  nested?: FieldRule[];
};

function isRecord(value: unknown): value is AnyRecord {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Number);
}

function isCanonicalObject(value: CanonicalValue): value is { [key: string]: CanonicalValue } {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Number);
}

function field(name: string, type: FieldRule["type"], constraint?: FieldRule["constraint"], required = true): FieldRule {
  return { name, type, constraint, required };
}
const stringBytes = (min: number, max: number) => (value: string) => Buffer.byteLength(value) >= min && Buffer.byteLength(value) <= max;
const integerRange = (min: number, max: number) => (value: number) => value >= min && value <= max;
const oneOf = (...values: string[]) => (value: string) => values.includes(value);
const digestPattern = (value: string) => /^sha-256:[A-Za-z0-9_-]{43}$/.test(value);
const digestField = (name: string, required = true) => field(name, "string", digestPattern, required);
const safeIntegerField = (name: string) => field(name, "integer", integerRange(1, Number.MAX_SAFE_INTEGER));
const roleField = (name: string) => field(name, "string", stringBytes(1, 128));
const timeField = (name: string, required = true) => field(name, "string", stringBytes(1, 64), required);
const nestedField = (name: string, type: "object" | "array", nested: FieldRule[], cardinality?: [number, number]): FieldRule => ({ name, type, required: true, nested, cardinality });

function schemaError(value: unknown, fields: FieldRule[]): string | null {
  if (!isRecord(value)) return "invalid_type";
  if (Object.keys(value).some((name) => !fields.some((rule) => rule.name === name))) return "unknown_member";
  if (fields.some((rule) => rule.required && !Object.hasOwn(value, rule.name))) return "missing_required";
  const present = fields.filter((rule) => Object.hasOwn(value, rule.name));
  for (const rule of present) {
    const item = value[rule.name];
    const typed = rule.type === "object" ? isRecord(item) : rule.type === "array" ? Array.isArray(item) :
      rule.type === "integer" ? typeof item === "number" && Number.isInteger(item) : typeof item === "string";
    if (!typed) return "invalid_type";
  }
  if (present.some((rule) => rule.constraint && !rule.constraint(value[rule.name]))) return "constraint_violation";
  if (present.some((rule) => rule.cardinality && (value[rule.name].length < rule.cardinality[0] || value[rule.name].length > rule.cardinality[1]))) return "cardinality_violation";
  for (const rule of present) {
    if (!rule.nested) continue;
    const items = rule.type === "array" ? value[rule.name] : [value[rule.name]];
    if (items.some((item: unknown) => schemaError(item, rule.nested!) !== null)) return "nested_invalid";
  }
  return null;
}

function schemaForType(typ: string | undefined): FieldRule[] {
  switch (typ) {
    case "cap+party": return DESCRIPTOR_SCHEMA;
    case "cap+acceptance": return ACCEPTANCE_SCHEMA;
    case "cap+termination": return TERMINATION_SCHEMA;
    case "cap+receipt": return RECEIPT_SCHEMA;
    default: return [];
  }
}

function integerTokenError(value: unknown, fields: FieldRule[]): string | null {
  if (!isRecord(value)) return null;
  for (const rule of fields) {
    const item = value[rule.name];
    if (rule.type === "integer" && item instanceof Number) return "invalid_type";
    if (!rule.nested) continue;
    const children = rule.type === "array" ? item : [item];
    if (!Array.isArray(children)) continue;
    for (const child of children) {
      const error = integerTokenError(child, rule.nested);
      if (error) return error;
    }
  }
  return null;
}

const REVISION_SCHEMA: FieldRule[] = [
  field("protocol_revision", "integer", integerRange(1, 2)), digestField("charter_id", false),
  safeIntegerField("revision_number"), digestField("prev_revision_digest", false),
  nestedField("parties", "array", [digestField("party_descriptor_digest"), roleField("role")], [2, 2]),
  nestedField("legal_text", "object", [digestField("content_digest"), field("media_type", "string", stringBytes(1, 255)), field("uri_hint", "string", stringBytes(1, 2048), false)]),
  field("precedence_declaration", "string", oneOf("legal_text_governs", "machine_terms_govern")),
  nestedField("attribution_declaration", "object", [field("basis", "string", oneOf("bound_deployments", "legal_text")), digestField("detail_digest", false)]),
  timeField("effective_from"), timeField("effective_until", false),
  nestedField("termination_rules", "object", [{ name: "reason_codes", type: "array", required: true, cardinality: [1, 64] }]),
  nestedField("abp_bindings", "array", [roleField("party_role"), field("blueprint_id", "string", (v) => stringBytes(3, 512)(v) && /^[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*$/.test(v)), safeIntegerField("release_number"), digestField("content_digest"), digestField("deployment_digest")], [0, 64]),
  field("receipt_profile", "string", (v) => stringBytes(3, 512)(v) && /^[a-z0-9][a-z0-9.-]*\/[a-z0-9][a-z0-9.-]*$/.test(v)),
  { name: "supersedes", type: "array", required: false, cardinality: [0, 8] }, field("extensions", "object"),
];

const QUORUM_FIELDS: FieldRule[] = [
  { name: "roles", type: "array", required: true, cardinality: [0, 64] },
  field("threshold", "integer", integerRange(0, 64)),
];
const QUORUM_REVISION_SCHEMA: FieldRule[] = [
  ...REVISION_SCHEMA.map((rule) => {
    if (rule.name === "protocol_revision") return field("protocol_revision", "integer", integerRange(8, 8));
    if (rule.name === "parties") {
      return nestedField("parties", "array", [
        digestField("party_descriptor_digest"), roleField("role"),
        field("participation", "string", oneOf("acceptor", "arbiter")),
      ], [2, 64]);
    }
    if (rule.name === "termination_rules") {
      return nestedField("termination_rules", "object", [
        ...(rule.nested ?? []), nestedField("quorum", "object", QUORUM_FIELDS),
      ]);
    }
    return rule;
  }),
  nestedField("acceptance_quorum", "object", QUORUM_FIELDS),
  { ...nestedField("party_replacements", "array", [
    roleField("role"), digestField("assignor_party_id"),
    digestField("assignor_descriptor_digest"), digestField("assignee_descriptor_digest"),
    nestedField("assent_quorum", "object", QUORUM_FIELDS),
  ], [0, 64]), required: false },
];

const VERIFICATION_KEY_FIELDS: FieldRule[] = [
  field("key_id", "string", (v) => /^[A-Za-z0-9._~-]{1,128}$/.test(v)),
  field("algorithm", "string", oneOf("Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")),
  field("public_key", "string", (v) => /^(?:[A-Za-z0-9_-]{43}|[A-Za-z0-9_-]{1750}|[A-Za-z0-9_-]{2603}|[A-Za-z0-9_-]{3456})$/.test(v)),
  field("status", "string", oneOf("active", "retired")),
];

const DESCRIPTOR_SCHEMA: FieldRule[] = [
  field("protocol_revision", "integer", integerRange(1, 3)), digestField("party_id", false),
  safeIntegerField("descriptor_number"), digestField("prev_descriptor_digest", false),
  nestedField("verification_keys", "array", VERIFICATION_KEY_FIELDS, [1, 32]),
  nestedField("attestation_hints", "array", [field("kind", "string", stringBytes(1, 64)), field("uri", "string", stringBytes(1, 2048))], [0, 16]),
  field("extensions", "object"), timeField("effective_from"),
];
const COMMITTED_DESCRIPTOR_SCHEMA = [
  ...DESCRIPTOR_SCHEMA.map((rule) => rule.name === "protocol_revision"
    ? field("protocol_revision", "integer", integerRange(8, 8))
    : rule),
  digestField("next_key_commitment", false),
  { ...nestedField("signing_scopes", "array", [
    roleField("role"),
    nestedField("signers", "array", [
      field("key_thumbprint", "string", (value) => value.length === 51 && digestPattern(value)),
      { name: "artifact_kinds", type: "array", required: true, cardinality: [0, 4] },
    ], [0, 32]),
  ], [0, 64]), required: false },
];
const POSSESSION_CLAIMS_SCHEMA = COMMITTED_DESCRIPTOR_SCHEMA.map((rule) => rule.name === "protocol_revision"
  ? field("protocol_revision", "integer", integerRange(9, 9)) : rule);
const POSSESSION_DESCRIPTOR_SCHEMA = [
  ...POSSESSION_CLAIMS_SCHEMA,
  nestedField("possession_proofs", "array", [
    digestField("key_thumbprint"), field("signature", "string", stringBytes(1, 6170)),
  ], [1, 32]),
];
const ACCEPTANCE_SCHEMA: FieldRule[] = [
  field("protocol_revision", "integer", integerRange(1, 3)), digestField("charter_id"),
  safeIntegerField("revision_number"), digestField("revision_digest"), digestField("prev_revision_digest", false),
  digestField("party_descriptor_digest"), roleField("party_role"), timeField("accepted_at"),
];
const TERMINATION_SCHEMA: FieldRule[] = [
  field("protocol_revision", "integer", integerRange(1, 3)), digestField("charter_id"),
  digestField("governing_revision_digest"), digestField("party_descriptor_digest"),
  roleField("party_role"), roleField("reason_code"), timeField("effective_at"), timeField("issued_at"), digestField("detail_digest", false),
];
const quorumRevisionField = (rule: FieldRule) => rule.name === "protocol_revision"
  ? field("protocol_revision", "integer", integerRange(8, 8))
  : rule;
const QUORUM_ACCEPTANCE_SCHEMA = [
  ...ACCEPTANCE_SCHEMA.map(quorumRevisionField),
  field("replacement_role", "string", stringBytes(1, 128), false),
];
const QUORUM_TERMINATION_SCHEMA = TERMINATION_SCHEMA.map(quorumRevisionField);
const RECEIPT_SCHEMA: FieldRule[] = [
  field("protocol_revision", "integer", integerRange(1, 3)), digestField("charter_id"),
  safeIntegerField("revision_number"), digestField("revision_digest"), roleField("issuing_party_role"), roleField("agent_party_role"), digestField("deployment_digest"),
  nestedField("grant", "object", [field("scheme", "string", oneOf("bap", "host")), field("id", "string", stringBytes(1, 512)), digestField("grant_digest", false)]),
  field("invocation_id", "string", stringBytes(1, 512)), field("decision", "string", oneOf("accepted", "rejected")),
  field("outcome", "string", oneOf("effect_committed", "no_effect", "indeterminate")),
  timeField("occurred_at"), timeField("recorded_at"), field("extensions", "object"),
];

const INDEXED_CURRENCIES = new Set("AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BHD BIF BMD BND BOB BOV BRL BSD BTN BWP BYN BZD CAD CDF CHE CHF CHW CLF CLP CNY COP COU CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD USN UYI UYU UYW UZS VED VES VND VUV WST XAD XAF XAG XAU XBA XBB XBC XBD XCD XCG XDR XOF XPD XPF XPT XSU XTS XUA XXX YER ZAR ZMW ZWG".split(" "));
const INDEXED_TERMS_SCHEMA: FieldRule[] = [
  field("currency", "string", (v) => INDEXED_CURRENCIES.has(v)),
  field("base_amount_minor", "integer", integerRange(0, Number.MAX_SAFE_INTEGER)),
  nestedField("index", "object", [digestField("series_document_digest"), field("series_id", "string", stringBytes(1, 128)), field("observation_lag_days", "integer", integerRange(0, 90))]),
  field("formula", "string", oneOf("index_plus_spread")),
  field("spread_bps", "integer", integerRange(-10000, 10000)),
  field("floor_amount_minor", "integer", integerRange(0, Number.MAX_SAFE_INTEGER), false),
  field("cap_amount_minor", "integer", integerRange(0, Number.MAX_SAFE_INTEGER), false),
  field("tolerance_bps", "integer", integerRange(0, 10000)),
];
const INDEXED_OBSERVATION_SCHEMA: FieldRule[] = [
  digestField("observed_index_digest"), field("observation_instant", "string", (v) => parseTimestamp(v) !== null),
  field("computed_amount_minor", "integer", integerRange(0, Number.MAX_SAFE_INTEGER)),
];

function indexedBodyError(namespace: string, body: unknown): string | null {
  const shape = schemaError(body, namespace === "com.example/pricing-indexed" ? INDEXED_TERMS_SCHEMA : INDEXED_OBSERVATION_SCHEMA);
  if (shape) return shape;
  const values = body as AnyRecord;
  if (namespace === "com.example/pricing-indexed" && values.floor_amount_minor !== undefined && values.cap_amount_minor !== undefined && values.floor_amount_minor > values.cap_amount_minor) return "cross_field_invalid";
  return null;
}

function extensionError(envelope: unknown, surface: string): string | null {
  if (!isRecord(envelope)) return "invalid_type";
  if (!exactKeys(envelope, ["critical", "optional"]) || !isRecord(envelope.critical) || !isRecord(envelope.optional)) return "unknown_member";
  const names = [...Object.keys(envelope.critical), ...Object.keys(envelope.optional)];
  if (names.some((namespace) => !stringBytes(1, 512)(namespace) || !/^[a-z0-9][a-z0-9.-]*\/[a-z0-9][a-z0-9.-]*$/.test(namespace))) return "extension_namespace_invalid";
  if (new Set(names).size !== names.length) return "extension_duplicate";
  if (names.length > 32) return "cardinality_violation";
  for (const position of ["critical", "optional"]) {
    for (const namespace of Object.keys(envelope[position])) {
      const entry = EXTENSION_PROFILES.find((profile) => profile.namespace === namespace);
      if (!entry || entry.state === "reserved" || entry.state === "retired") {
        if (position === "optional") continue;
        return entry?.state === "retired" ? "extension_retired" : "extension_unknown_critical";
      }
      if (entry.criticality !== position) return "extension_criticality_conflict";
      if (entry.surface !== surface) return "extension_scope_invalid";
      if (entry.schema_digest === null) return "extension_schema_unavailable";
      const body = indexedBodyError(namespace, envelope[position][namespace]);
      if (body) return body;
    }
  }
  return null;
}

function validTaggedDigest(value: unknown): value is string {
  return typeof value === "string" && digestPattern(value) && strictBase64url(value.slice(8)).ok;
}

type QuorumRule = { roles: string[]; threshold: number };
type QuorumParty = { role: string; party_descriptor_digest: string; participation?: string };
type PartyReplacement = {
  role: string;
  assignor_party_id: string;
  assignor_descriptor_digest: string;
  assignee_descriptor_digest: string;
  assent_quorum: QuorumRule;
};

function sortedUniqueStrings(values: string[]): boolean {
  return values.every((value, index) => index === 0 || Buffer.compare(
    Buffer.from(values[index - 1]), Buffer.from(value),
  ) < 0);
}

function validQuorum(rule: QuorumRule, eligible: string[], minimum: number): boolean {
  return rule.roles.every((role) => typeof role === "string" && eligible.includes(role)) &&
    sortedUniqueStrings(rule.roles) && rule.threshold >= minimum && rule.threshold <= rule.roles.length;
}

function replacements(value: AnyRecord): PartyReplacement[] {
  return value.party_replacements ?? [];
}

function validQuorumRevision(value: AnyRecord, roles: string[]): boolean {
  const records = replacements(value);
  const changed = records.map((record) => record.role);
  const acceptance: QuorumRule = value.acceptance_quorum;
  const acceptors = (value.parties as QuorumParty[])
    .filter((party) => party.participation === "acceptor").map((party) => party.role);
  const remaining = acceptance.roles.filter((role) => !changed.includes(role));
  const minimum = changed.length === roles.length ? 0 : 1;
  return sortedUniqueStrings(roles) &&
    validQuorum(acceptance, acceptors, 1) &&
    validQuorum(value.termination_rules.quorum, roles, 1) &&
    sortedUniqueStrings(changed) &&
    records.every((record) => acceptance.roles.includes(record.role) &&
      validQuorum(record.assent_quorum, remaining, minimum) &&
      [record.assignor_party_id, record.assignor_descriptor_digest, record.assignee_descriptor_digest]
        .every(validTaggedDigest));
}

function acceptanceRule(revision: RevisionRecord): QuorumRule {
  const parties = revision.value.parties as QuorumParty[];
  return revision.value.acceptance_quorum ?? { roles: parties.map((party) => party.role), threshold: parties.length };
}

type ParticipationReason = "arbiter_not_counted" | "role_outside_quorum";

function participationReason(revision: RevisionRecord | undefined, role: string): ParticipationReason | null {
  if (revision?.value.protocol_revision !== 8) return null;
  const party = (revision.value.parties as QuorumParty[]).find((one) => one.role === role);
  if (party?.participation === "arbiter") return "arbiter_not_counted";
  return acceptanceRule(revision).roles.includes(role) ? null : "role_outside_quorum";
}

function acceptanceParticipationReason(claims: AnyRecord, revision: RevisionRecord, predecessor?: RevisionRecord): ParticipationReason | null {
  const role = claims.party_role;
  if (claims.replacement_role !== undefined) return participationReason(predecessor, role);
  const reason = participationReason(revision, role);
  if (reason === "role_outside_quorum" && predecessor && acceptanceRule(predecessor).roles.includes(role)) return null;
  return reason;
}

function terminationRule(revision: RevisionRecord): QuorumRule {
  const parties = revision.value.parties as QuorumParty[];
  return revision.value.termination_rules.quorum ?? { roles: parties.map((party) => party.role), threshold: 1 };
}

function quorumMet(rule: QuorumRule, roles: string[]): boolean {
  const votes = new Set(roles);
  return rule.roles.filter((role) => votes.has(role)).length >= rule.threshold;
}

function acceptanceBindingMatches(revision: RevisionRecord, claims: AnyRecord): boolean {
  if (claims.replacement_role === undefined) return refusalPartyMatches(revision, claims);
  return claims.replacement_role === claims.party_role &&
    replacements(revision.value).some((record) => record.role === claims.replacement_role &&
      record.assignor_descriptor_digest === claims.party_descriptor_digest);
}

function revisionFromText(text: unknown, limits: Limits = DEFAULT_LIMITS): Result<{ value: AnyRecord; bytes: Buffer; digest: string }> {
  if (typeof text !== "string") return fail("invalid_type");
  const decoded = decodeJsonText(text, limits);
  if (!decoded.ok) return decoded;
  const schema = isCanonicalObject(decoded.value) && decoded.value.protocol_revision === 8
    ? QUORUM_REVISION_SCHEMA : REVISION_SCHEMA;
  const integerError = integerTokenError(decoded.value, schema);
  if (integerError) return fail(integerError);
  const encoding = canonicalTextError(decoded.value, text);
  if (encoding) return fail(encoding);
  const value = decoded.value as AnyRecord;
  const shape = schemaError(value, schema);
  if (shape) return fail(shape);
  const digests = [value.charter_id, value.prev_revision_digest, value.legal_text.content_digest, value.attribution_declaration.detail_digest, ...value.parties.map((party: any) => party.party_descriptor_digest)].filter((v) => v !== undefined);
  if (digests.some((v) => !validTaggedDigest(v))) return fail("revision_invalid");
  const from = parseTimestamp(value.effective_from);
  const until = value.effective_until === undefined ? null : parseTimestamp(value.effective_until);
  if (!from || (value.effective_until !== undefined && !until)) return fail("timestamp_invalid");
  const reasons = value.termination_rules.reason_codes;
  if (reasons.some((v: any) => typeof v !== "string" || !stringBytes(1, 128)(v)) || new Set(reasons).size !== reasons.length) return fail("revision_invalid");
  if (value.abp_bindings.some((binding: AnyRecord) => !validTaggedDigest(binding.content_digest) || !validTaggedDigest(binding.deployment_digest))) return fail("revision_invalid");
  const supersedes = value.supersedes ?? [];
  if (supersedes.some((v: any) => typeof v !== "string" || !validTaggedDigest(v)) || new Set(supersedes).size !== supersedes.length) return fail("revision_invalid");
  const extensions = extensionError(value.extensions, "charter_revision");
  if (extensions) return fail(extensions);
  if (!EXTENSION_PROFILES.some((profile) => profile.namespace === value.receipt_profile && profile.surface === "receipt" && profile.state === "active" && profile.criticality === "optional")) return fail("revision_invalid");
  if (value.revision_number === 1 ? (value.charter_id !== undefined || value.prev_revision_digest !== undefined || supersedes.length !== 0) : (value.charter_id === undefined || value.prev_revision_digest === undefined)) return fail("revision_invalid");
  if (until && compareTimestamps(from, until) >= 0) return fail("revision_invalid");
  const roles = (value.parties as QuorumParty[]).map((party) => party.role);
  if (value.protocol_revision === 8 && !validQuorumRevision(value, roles)) return fail("revision_invalid");
  if (new Set(value.parties.map((party: any) => party.party_descriptor_digest)).size !== value.parties.length) return fail("revision_invalid");
  if (new Set(roles).size !== roles.length || value.abp_bindings.some((binding: any) => !roles.includes(binding.party_role))) return fail("revision_invalid");
  const bytes = Buffer.from(text);
  return ok(factsRecord({ value, bytes, digest: taggedHash("charter_revision_content", bytes), protocol_revision: value.protocol_revision }));
}

function prepareAcceptance(compact: string, revision: RevisionRecord, chain: { descriptors: { digest: string; payload: AnyRecord }[]; positions: Record<string, string> }, settings: Settings = DEFAULT_SETTINGS) {
  const decoded = decodeJws(compact, settings.limits, "cap+acceptance");
  if (!decoded.ok) return decoded;
  const claims = decoded.value.payload;
  const acceptanceShape = acceptanceClaimsError(claims);
  if (acceptanceShape) return fail(acceptanceShape);
  const descriptor = chain.descriptors.find((one) => one.digest === claims.party_descriptor_digest);
  const expectedCharter = revision.value.charter_id || revision.digest;
  const mismatch = (claims.protocol_revision === 8) !== (revision.value.protocol_revision === 8) || claims.charter_id !== expectedCharter || claims.revision_number !== revision.value.revision_number || claims.revision_digest !== revision.digest || !acceptanceBindingMatches(revision, claims) || (revision.value.prev_revision_digest || undefined) !== (claims.prev_revision_digest || undefined);
  if (mismatch) return fail("acceptance_claims_mismatch");
  if (!descriptor) return fail("acceptance_claims_mismatch");
  const acceptanceAdmission = profileError(decoded.value.header.alg, claims.protocol_revision, settings);
  if (acceptanceAdmission) return fail(acceptanceAdmission);
  const scope = scopeForKey(descriptor.payload, decoded.value.header.kid, claims.party_role, "acceptance");
  const facts = factsRecord({ claims, digest: taggedHash("acceptance_content", decoded.value.payloadBytes), envelope_digest: envelopeDigest(compact), descriptorPosition: chain.positions[claims.party_descriptor_digest], protocol_revision: claims.protocol_revision, alg: decoded.value.header.alg, ...scope });
  return preparedArtifact(decoded.value, descriptor.payload.verification_keys, facts, "acceptance_invalid");
}

function acceptanceFromCompact(compact: string, revision: RevisionRecord, chain: { descriptors: { digest: string; payload: AnyRecord }[]; positions: Record<string, string> }, settings: Settings = DEFAULT_SETTINGS) {
  return finishPreparedArtifact(prepareAcceptance(compact, revision, chain, settings), settings);
}

type ChainAcceptance = Extract<ReturnType<typeof acceptanceFromCompact>, { ok: true }>["value"] & {
  credit: "not_required" | "uncredited";
  credit_reason: ParticipationReason | "signer_outside_scope" | "descriptor_contested" | null;
};

function prepareTermination(compact: string, revision: { value: AnyRecord; digest: string }, chain: { descriptors: { digest: string; payload: AnyRecord }[]; positions: Record<string, string> }, settings: Settings = DEFAULT_SETTINGS) {
  const decoded = decodeJws(compact, settings.limits, "cap+termination");
  if (!decoded.ok) return decoded;
  const claims = decoded.value.payload;
  const terminationShape = terminationClaimsError(claims);
  if (terminationShape) return fail(terminationShape);
  const descriptor = chain.descriptors.find((one) => one.digest === claims.party_descriptor_digest);
  const expectedCharter = revision.value.charter_id || revision.digest;
  const party = revision.value.parties.find((one: any) => one.party_descriptor_digest === claims.party_descriptor_digest);
  if ((claims.protocol_revision === 8) !== (revision.value.protocol_revision === 8) ||
      claims.charter_id !== expectedCharter || claims.governing_revision_digest !== revision.digest || claims.party_role !== party?.role || !revision.value.termination_rules.reason_codes.includes(claims.reason_code)) return fail("termination_claims_mismatch");
  if (!descriptor) return fail("termination_claims_mismatch");
  const terminationAdmission = profileError(decoded.value.header.alg, claims.protocol_revision, settings);
  if (terminationAdmission) return fail(terminationAdmission);
  const scope = scopeForKey(descriptor.payload, decoded.value.header.kid, claims.party_role, "termination");
  const facts = factsRecord({ claims, digest: taggedHash("termination_content", decoded.value.payloadBytes), envelope_digest: envelopeDigest(compact), descriptorPosition: chain.positions[claims.party_descriptor_digest], protocol_revision: claims.protocol_revision, alg: decoded.value.header.alg, ...scope });
  return preparedArtifact(decoded.value, descriptor.payload.verification_keys, facts, "termination_invalid");
}

function terminationFromCompact(compact: string, revision: { value: AnyRecord; digest: string }, chain: { descriptors: { digest: string; payload: AnyRecord }[]; positions: Record<string, string> }, settings: Settings = DEFAULT_SETTINGS) {
  return finishPreparedArtifact(prepareTermination(compact, revision, chain, settings), settings);
}

// Chain-level structural checks mirroring Chain.verify: unique revision
// digests, exactly one genesis defining one charter identity, exact
// predecessor linkage, well-formed supersession targets, unique acceptance
// coordinates, dual acceptance against the revision's actual party pairs (any
// two roles — never hardcoded names), verified termination notices, and the
// reference topology/governing semantics with ancestry coverage.
// The capability probe mirror: one verifiable verdict per registry row,
// derived from the SAME pinned known-answer vectors as the reference
// implementation (identical bytes; a capable runtime must verify each
// triple). Linked-crypto identity is informational only — it never decides
// a verdict.
const KNOWN_ANSWER_MESSAGE = Buffer.from("charter-agreement-protocol capability known-answer");

const KNOWN_ANSWERS: Record<string, { publicKey: string; signature: string }> = {
  "Ed25519": {
    publicKey: "GzQZjEZ9YYJWL3R3uwR0owiJSd55-Dl33NgTbuWBewc",
    signature: "-H0dvAgkit6g5XUHSeemuI_1BQK2ZZaip-cskYhB6Jv2YNBAASg3B57dXW30ezxbH9YVPgWc3TA3qx74TN5UDA",
  },
  "ML-DSA-44": {
    publicKey: "eZXohjF26xlaoAtC8VRJ1q3BslIgF8E7VmFo-eakCL6nkVT5WNKGnswbF-MpIn-5dushxTjsPHGpJ--TRc3PIUTXc48LRWsrR5oaTIPNicT-dIFInl9geCmg_-2QFYvT7-gHjQWz2EhUbCxRt3lHIyRRyYRadtkRL6c8LV6eTnhYo9rJjhmwPl9eVvYfgF-LCY-Qe3ZUUYGiwoh5K0KAZmH5ttDV8Y78xyFwWwB24nNNqTGgo5nc-G35yWKwHY9CI_xSkZ5XtdGjLY0R2zmYYMEvubfdxVyFM38_oG7qglm-4W92j4kmXhX4_rR-UKQD4_GjBK57jtHMjE9ClmrPjn4ACjP1XeSVED71VAhbuRKvE_h1t746u_GkdoPTWZfLToJTiTRFOlQ1NDHxSo8MkbRwRuqTYolxl9M-Ndoc_RxFoXVjQTheib6Q3Xpt_JP0mt9i1keuVWOf5ufirUg6pox-M_uZ5gySLbARLeUx-HXAYtxbGAQuWhG8cALf2unHOVwBVHvvO3n9Fss5Zf39Ib4v_XoBtI7rMnVooTLfWqm2__PofD03vlOELeErYRdtxumwZOpHPCbO9fH9TOEJqTW42xL4e84cftGHBEORxi99cHynTnzf1IZbK3jRALPlMrpmXwO-UXUr_MMb2E3udaIa43Egn-A54RJfAu8kg27a2tjSGlpyX4JMu44lGHgZdFDtlqTsejhuK1JjqvCAYMcqKhaZxdiqrvR3doUcSOj0isrSEAoalwF1WJlU0ke3OnYVJC6MslpW_4O6iJHTPDLv_9rzVLp5BsQBuQT-9vbsRm7YaHkO043yACmWXmcC__DKGXAGkBlbMNM9kidMfOXjTjXcHeKWn1kc1BgCm2sBMtqajV8qs-0689RwNXCcIUWVUDc2VUx-P7lVcsxXKwiOBrT472nQo7E28Rl6rSQsy3MBE38U1puQpHAh9BVBddxV1d9Nt7zuRH1ha8yPBN-RckdvZEeMpcG_p89NW-jz31uDXqMfOB_wseNre9vwFW4H4BcUlUrhWmTgqbuOZI_-Bl62GvQPLxP4AvlfDcROaL2h-srGCJRdKPTtExqhwfrKsi2Aa8QY0QZps3F35xK2Cv4Y0eHtCZ6ZzbmM6BUJlEI7cby9Hn5A1-usebldtChzNnRcaoBN2oqYxgYlPAPrzvNx862pox9MayFoEsjQZrM7xZEyvxvisXyz87Ow2UPMdv_D_qPfu3sW9WDaT0Jck_JVV08nrbmdwhfTctROu3Jv5UhzgdyrkXIgTRKXcePaY5ppW6ILOWeug1QU8Ztdmbo-zCKBNr0B_bpNasATaPE1rBbektfIVDsxE_nWStrzSRm9YAgDs0tLKYxJCO6D0UggHRlo7Q8XzBmcGTxpEbws5Qg6FyhDQP-E364XIvcpHNhkLXdH4QTdla5OYBVqA46cE-gJwmhPGVVV0cTkgzXtkqwmt3g6UxNQuepeY9DfBosu4EAUnrb2PCX5ifmwaTFbd89omGZMrlS9BpJwCH0HCB8oQhcCVa4K9Kck1i2IEj0std5m53pNODVN2dBUg0X7OpUdyR5DDD2gjK1CCYT8qPCP6mHrRK0SA2ERZ5f391vg8rCrh9Q_t4UGPWW1RJB6t0ojwXuCdp_2-kvB4vciGiyTQIGVV77-WXUAZC6FOona-tpLbIfEURpwezhOC-ntE4bpxGlBnLoxNDe5xDs8PBlq6a3fspLWTEMcQSsnR-VtVKYHqwJFkB6n4w",
    signature: "4RmdiYiFwEgDeFnBEH8usSmDVeU8YAPB1q4d1rsOz0uYJPZfnAiHF5ZvUBe_ptbfsEAkamgZ_UwwsMV9ZF9ryITkQicTsTdmeT9a7r4EupC2RatHn7SUz5AGRbNoZSgDnfGkPyVFPIJcR73U-pW_RvVIyMfCPh7snUAZVuX-kGiUSQ0wr1RxNKpz4N0Ov2VeHfnojAo2VUD7e5z2NaP3EHhfkD50m2TnzNCrc8ov8i79uSac-YaqQQrtjcoe5Ka9UTgvB2FWjBCsTy7Zp-y21Jqh8LbUeO-kKmCxcmQ2cR167EJ2rLhz6NRYThxzD_YN6aBgGRhgZI_ndrYEtW2BOMewYxMeJzlHQQtKBzyWoWiFJPUVAId5b2ptO2Qx8RCEhbg2f9DcFSWL03JdKqJngeyCLmSKHMrU9hagRYJufrxQwRugYaIArJz69EIzf6yACI7iPQIIilfzBGeXzh2bErBL0wDsGNywkwgHQgzzbItg6KWUzwO8IbfTJfDqm40Xqcw4QGA4hBoFwRo2cxTZHbg3DKMxMhqNrqwzlajOYXcC2UZ7BmYeG27lJ6mJS2lgc8kTIFdSt-wIDAdNRZAPTXiAhZja99ZOB306nTnu-q4yclzVWqWEipH6L9_JlyGQiliBG1OJ9y-t7cGR-hTlvKtw4WWqwxEJz81Kx0AixAFd8590imXsxu705x4Wj6Uk5NyIEXgo4J4W7Jh20iA2u_wKV3tIFjHNciRC2SR0cAwyC486_pXCVV2tu-4rP16NVCfSM94k_iB3RJ24Kk9MwWaSRU0Uq7oGJpApyyM1t1qo1iedjlGMgboBSNZwxEpGjJ5SePq3n90QOmWVaNiECAz_P_wiNwn8yNrhaGgSuF-47baBX4-5oVSOea1MqdwBin6xnBY8bBeiFSolpwkys28zGJwIgs1XR_MTUcyiLl4TpHfYvtgZd58BboRSqi2oY4aCHycckJY-Z2RWV74Qma6lIBVw-iq2CUth0iX88p1BylzxV-3OFn20ZVBzT0eVgp-5Ivceo_VJeROUvCNmpShqA3XhAEBsQDP-kJm3C9rEyFA_4FtiDoxD2mO3kOp1Uwix5SLYiByN4Q8NwIRwhX3lMhks_scHVYdCQtIqRqDi3F1DWW_1BG0oH_T8VGEHiSveeKImR7rief4Hso1u7j8iWs_Qh06aIG1iyFkVLIg-XqMXBcwOU-aMtdNxaYlphLqeYRuUdWnaLUunZ12f4vPTVIhlOMZjBobs1_GEkCFSKJsw1Eb2dB93D2ivihT1PcLmnW6ZJfebp6a6uGQULYDBluoZCmjqcZhNQYvKxPP62sPfExse6bAI-3bZgCr7O-OW0N5Y0fgxIbNhWJ5S2bbPr-97nwI3PdZpn41F6jOsvfPkXeAUTPmOakiJZB42xnKJCzmeYUMDsuJfd4GkncyWJr1a0zGkFnzaurbYAa2t20BmpFqoXYM0v6DvdyAlreJUnVYcaUZdkt3MomcR3Vn9nck7Bi41umZRCfQ5Bsycf4zjsDB0gTboBS-s21_6lAyXuWHyvS0Mv_yy0x8zjnf6bhXdXyg9cMXqoiTIWoU6cmu1Z6tJNzHfw_zxQNE16xsVcIfm_iAJrHt2Qa_2V-98YojOYHgQ_XZ4Ef_lrqxA6Incd8qwRSzKGkZ8NO9d2tVoYf2vNbbuwMWtlDZYEkKFvfcMPu7dsLuiQ17j4BBjIoHEFRxdycJQscucHsnA0LAUFsXJ0Fa2EYZdRw-CoQ1RKXzSzKb1q7H2cM9mdZx2ULHzwrFXIPaBVACt_3UxA3ZjJnb7E6ZrI0DSYKLm2GpkGvg8EseRXix0a421KgqTFRXtDaFb8Y2N3_B2tp3kU8gobxfIYSX-KbEA9NcyoDkDphLwtHymCCuHbD01Nv5Hb2SoKcuiEUIbKDvDmOq-ODxHtpTyeH7yy4is05Nnru3vphyNd11GAWmF2Wp3aRBmZSdm5FDq6zgiTll3ytS7Bri3OyriUEJuGxaYLIfQn5QWonoY_4wVux2YMU7v8cbLAaPZnRYX2Gx5lvvxXPDnd9olnHLKEufFd5lXUrZJ5KD7zItEu_gTKyghrFDtnWqaryEfaQF5gXJTRQuIBGxcAw8mGWrzTru_lz3mvauXN3vTeIAy3r14zUl2oBR3LSFQm-0QY83EbQtdHY3DfuHojX5JD76sIac0FaNe_6yjL8PBw9VLQCDtEP9vp1MrDTWZt9WpurPOdBbE1ZLpflTuu3WD0Gpx9oIruHbSsUqXJcwTXnPavAmP9EBB1A_rOKplyoVUNuuqPtu-B0UX_DAKSVmphHJelL5dWrdm45w63_IkVttYX-drUeYPp32kIG-ij747SrIf-_fQEsRVnKDH9zhjxGX3lZ5N19ootgBrX2NMOQRwswHXM3_A4ahguBmfrS4ndVzLe5zA-IFlv74cjDJNaYJUwplYcdla1sdWjl38tvOTKfHMhI2yD-JhcE_0w3D7ZA7q1JOUcisippMeYxOBkFg8U65EUXQ4wHr5n_LuB6-oEOdx5Ry3MJgyflmUO1Aa6jEJ9RZ04t7zVqbaRhPQXb0MY3HyErSYDz-tzhO5kuVHhoTmALu1-tuXSHgk4l-XJTpT4DdKoVnGSA8j7jszVQd2W5AmeSjJ2BiC9TWlVo8orS6qMNQdgoOkE-lPIAWFl1Vgghv3PEgmiO0SvFX_Typ2XsKyMtVfD4GLkgrHNKQMO8NvzrtLMsH9TWhfg9qsgD8vqNDOM9wuCSZwlTHakl-3avFifsO4QmiBCfM9tFfHJdxyvPo5Xpo6xhSaT6yAVP6_x-8_8QU4Ymuw6YsK5L4VIwNabAX0xTo4-Fi9cGTUUrZoFNxKkaDM7pAij10EugkhOko0QuQqPPODRcuwoNTWshs3fqLYNMxO8cEKZma3oXAv06e_ktuPsW7PBZEynBVxK4yTVJmBKGG8EoCUXZ9MqPaLnLU58sQ3aDeinTE1JH8O3khJJePdTPENIkZ0a7NJmKmUwuOS1NL-9CJyuqHu8nsk2vWnWDS0joah21qqe_SJ-B_MBhepQkFL-fjp9oNg4kd46hEsTZgV80aaQXPwOUE-JzLvUA13nDW3aeziJWUEk9kbLoArlaw4PkJQcHmLo7bCxgQNESMlNUxOVmNzdYKQlqy4xOfzAg0PFzxFVoGRutPjLTE3QUJph4-0uLzb3AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAsfKzg",
  },
  "ML-DSA-65": {
    publicKey: "C4pFSZOaGQCePNdFL0X4fkl0J3TMtrkIxlz7cllPnPP85C94zKV91cQ-Us7OJO5acJHSCRO6_jcRqRfPqyyHXMDD2MOoS1vLPOGcLk1M-ECTVJtTa5K6eMrP_K2McyL_GbXS7qE6HK0VflbB6c9b2_HZGmCRseG784CkmhhuQ7hNs_RGlp1slfR431NtQ__ESCFc5GCemF_owXHOFHhGezOYJDqjLWCRcfSQ4zhMX4jaZbVRDEhxJesWQtL5NIRLX_sob5wPfiEtnowrfsSL2B6zBpuGkppLr6_Vs_ZFSwvr5ELMidcmStMOpA1uC91pXNj-qHE4uFO_DBIRZQmJa41q72elXg1phQ5yKgO_ORwuJBo2JvXBofyIeNc6pMqnbcXdsPMFfYPBBxNY7O7Ax6JuvHGmLCqMd5K6MhTtwy4xudZNwjMr5VEuIj6jMiCyuQ7XBePtgmJwqQU7FvWG1gxK0L3Zr2gf31QOL-ACWzIrC41oZZIJzteRsQaK5QFCos37leUnUSTFZx0UWRxihMINmpZyR2xDRRFtLbYTG2CyBRSORxr129gqackxexXeEwrRoKkzEJjnQIRQOSd0F1AHzbaATCte97scQ2ISlZsLg8P9Y-uGej_0QYibk0SJWRGldllZcTZm6gBDnipLjQFdHrnX0VNqD2o5sEWQWFILri-ropDD4ry_DSHqbFtVE20DL5KZuhA7Pkir9JQrNISbYtjjHLeyK0Q4wfiBbEuC-LXE_dwhzvkAabavhpRS9kbblKTj7Iew5h26MVNbSAIOFaLsSl-ivubTkreQmc2rP15J3dLAW7JMy6zpVRj4OaMGks8wMOnWnDQ4FU7tOfpDDIzRz8PVsbP1OMT3t1fUhPply90v4hd_d7W4kziSBah9M9YZZEouCt_yzJNSBZWOAgvoL059qbO8UHa6B4PqhtprIjgVrCWDXqpBFxe-0-9pdkDHsMBDaieF8cDe77w_ZbjvaQQNsqTdDNEaues8Q-zI0cJrsMwpfNjBZkNPvK3Jj1cFWUnJ7jzGDCpV7-0Ed3RPiXQt2lcjgMzw9O0TWNPnAlwIGih9OaC0LDXncxiPekbiunhzMUIjdDdnHnFzeVmlnXgud_6veQiux224SIBLGVGS6ve_UjxUgdctbMLnasip9ZXZjmkV5VkNeJYv2Z-5MNgwQYLSV_FWJFv4zwMLAR5CRFZnQVE2UK_tntVHl3p25bwAXf4JFQl3BLnAXpjRc5FWVV5BBJvhqHFfqbQEwxMDThoy2XgVwOuPZjzoFEqS0qbvWTSKJNNzoWC5TvqOHdC_psFPLHLSmfmn2dkhG1MmnfVw-EFdd8N-jvrhiQljwzBFiqtp4gOlKaCR6HN2exg65Bc3Zofeu-K_xviRRV3azBrhdQlWM5vj9SOTqEFYWHA5v0euWFrUgjQaL-w6Egt1A9Lk4FVVNvzb0idh7A21kDVIxk3Ufszq-CG0gr8qYQ4F-pHwNaKEgWaN3zLzhuECseRc0B5s7cias_TPi3rmpRJtTwu5t0oK2ujidnVJe5-fk5rkOhkhPxNoR8XXwejm8KvMZVe-vSkORZS7x-jsES_GYN-ywdToWfIE28D_PAv2WTnJgY2ZEv4GkPO3k6FFd7o7wEPS5yrtOsaAvIWj0mJw8_1Fsd1W9bj8fT0XHbJzGAPIpjrZTJYO-qkJbkimH3keuABkSS5zEyqgXYnuCtWy0UTXsVV8Pd9iOm4zjG2m0R-oPnCRJj0sDu9beko9dIjuWp8TqRQiJCwEVCaR_XV7ASvw82o992lPPfPoZ7k0nH0csnqeUUq3_olzu-zY94Z_ewKEatTNGdg-1kU6hIOdZ2nTjmwj36DDAo5ZhX9V8LKReF5GZKazg1yBuqabFg-5MErFtxHHdnoVPUFEgDI2FcvMd-m1MTJnayyxI6lsH7q27Xxh58s7JioiL4sEqLxKiErzPa3Fle-U7aXyg1KyN_z2Pik6ilETszadzT5UqQHueqFn1IKfNpib-7hXzIVqEU_y5yRvPp03ZrOfn8IyDSDb46xtxq5PPB1obcMuRSSkkEkmL2c-5guPkHuFzn2e1seYHWx2dKf6P2VJuM6OCb7qH3ALzYp9WoIPf5Usa3axhLSRcQWwXJu7VXDk5jQnDb1Tc7bcHtFcXQxxA1qiYUucn6vDtWbGp4sZPRMSZZE74Wd2U_BqJLNu9qE4AtGcw-GTha4Qs7lcxmDtzOl-B8EOtuAgDeqkyxRKXWWZr0zzH7zEUXnVo8cAvuSIDBKRt77CM9kd-_DiVTVXt4M3PmimijFNqlJj1HLRxa8Roih_umi7lsOSK9mpAiQOZNlIJfALHt50JLPeEnDpMp4URZtELex4hxTAOt70FwuSNg2-XXx3rIHjH40DWDrNhrMhscy4X534Gg4BszYcJx3JTGwA435UYfY7TUsNEso9xHwW8kKsnLgQS20IJk2TprItUwLj-7K4YjvKj3UajdZx9NjzOYZVYCZJdTn39q1PCRPG_2B-hAIIAx8s0bMTDcGd0h518FIGYoc4ysJY20qI0cX3AQNr5Bh2T65XPsmxD_Vmig_4m02Xp38d6J5SUEER6SAWOuY",
    signature: "KW6lNy_f9pipkduhncCIkDtDcAymQ7FXWAq53FfqGD-vHVlJGLB87lvUE7xPng7l2YZSrXcHfTHcnCIvxSRwTm40Prt9ul078UCcpceT1L2m5wR2Xfh3HoAEpwTHm4Poj16XtfecYjumxr6jL2MiTSxtQvodfZMsfRWHvrDLQUOSEhDnv3evJ2K_HPRpq5wR0wEA-drPtYcYHptBP0Jdp0VYxSuXNVoTTImIbIB6jLYzy0rI57XyS4m1Vg4aFyPBaBh3zLr5YLnERqqGERFP83AE8a_lx5VvBbbQJTCeVCdjP3Ajc3l3DJq8TcboQU5D5FqLdcMjiHb8cqAMw1UGINxIDr21DOZ5z27NN6cSHGN7AaIiaxV49GvINkIcLgI031BM4UY4BS_E7qvbLDTevBavCLypOakFbl7hoTAVNhOiPOKzDYUYLWhFdFU2cboYC8UOVCE0Ni1UZNPVAPHLLLcqAIGmLDw9K8XspCLprsSDriR3pLNdppCEzkDuUuEMX399Q3SEs7NgV8rA_1jZSR7oGA3JgEYs3-3Dt6cPmanbfkddqD2zpW8fyOaoUYKdhyCeVA8T7bqQEuKRpsqjpMZpri3jhcmLAywajeYiFPYJhb9PAWfVr82Uuk3aFo5XzDqAjbqt22TmZZiGCIZjtHLuRaQ4kAXNd7o4IfU58Vsg5euQP9Un7H3LBI-aVlkpi7YTzWsMkEXScRSkZFmmubnTQjtJFffp579cxji0XC57n4M04blxzOD_0W63ZqhIqflereoFmGgO3fFWlQ838RYwmiBNthKhR5psTYtPvIHThigfrxdPY3Z5ehUSHne1zNjevf-bgDXCD7qzk6gf7sNZ99nbp0ATtBD4QIswDTgSjsicw5IBDlaml-56uGm4tEX-5PN0GuPJ9cWd69BkMKbHpMEfpp8a4YSw1Aeotfc3XLZk1K0FqgxJqwFHf6uqqduMfUunrNhylKG05nsMQgnKma2DNrAR-eeKhMnB5R0bzbX1ZmHADCOstLtRfVY3CP2GTKJrDdOASWAkKjB9DCmnK-urxYb_v9NLa5hWhDilyktzd0NnbB1-V-V6BOwzze9MHS2TcgkMsnK7TLRV4LR3E_yV532mKzlIiWXR0oE7AAbYaWODuP8X2YxfGwciPn0txAN7ah8lbxeyhOey38OxklF8V0Kk6BDXpA-XtJKRAVCEx4x8-ytwF3Qrg7kQ467X5OoANegrxZ1IlZzmZhWzH9240q1J60fGCLAOZKOXpuL5T62jfUnYulRKBPCYu5PkujuN8q97udEcDUgSmOKFPa1q0PUmEdANhItYLcRqqdDtpXxPqKgVWPQFZycAHhpezJ9colM8hI3kyW7uMuZveVEmFk2gwGcaNBMympQpAWzwzdRF5cTSCKBhJzSimskj4R9D3L-TSepfyTdZd-q1TQq8ANhB70YP-pcMUKrfsTycegXUJ8FmVm4-mKlDYrQR3QIQK-7e_YV3tv5QRVCFrRICZzXBbpFY9cfh_FYTIB7ChxzJOPuOiSV1Ewi_v4vQi3L6cPit-pLJTVoJdntQZBCPZU71QvxcZ2-ZKjxMfu5W4c-TYCPLDdYncDbw_VJgMc8W-8_UA5mzfo7VCnyqH_HUOsY7P_vfmGzrrHNyq0m69_LdjvcL2dlvTRJd8cGjm5wsSwABGY8R9O0Ram7Dq_cuTrAR4d4LDKQ0D46cWKyoi5XqWMmF_seQdCeO1acHiecmOZAa8we7gnVrzCLqOH4MlB0rG99ksz_ky6paJhrkeLNjnjMRk8WUgqUD3UrBJk8kYy8Hu-pfYUolQMOMLtq8tyi0m-6-jllsdum4ecRe8Bj1iRb8Go5Neu6jtocCNggSukSpEJJBhrGUB2Ear-0DWJuOHypbFI8esWtdVqWnJoq73alRyeMVJWaUJ1-JvPl09M3qIq97DSuVJAUe0XBWPd4HAlp0d6AORq7P9B56jXVmR-vyq-PYSG4syBQAkuj1C07Zrn12rPKhcI4cQG64xfI0AWyJ-jbYmGFEQFlhNkV5K_90zeFsRZvT8jBhKp-18CgNJCGMjQzy4F03-PVZXY2i15EBh87SSmybdQI2FvyR7xh97tRmEvGlTrMlgHoi46t7GddR4_STVjvM3zlpPuYS6IrY2_u6utqi0v5qS5c3OJEAB-dVkl9iQm7EU4XkEx2b7FAYahMxTF1fEF8WQ_fg62-oHJ2XsDUQZTSB5b5A-sPxZsKIU5kdcHKSojmEcek9OAaiouF-SPqn9XcmqVvkhCk4UAvtvXkgbsTPHZRGgTrzGFc37m5a53QlpI34JvK_FkATQI5lTC7TCeWDMUXB32yciLW2I62PLP55_0D2Nisht6G0hH8qh6G765NAyqKhqPwvfHB4tyyif3g2iOeSGw7OjCWEgtF6ExS6L9FS5Rp2hEKiEvMvBqyxpDqBeWEb47X43w9gCLK2NRN3DUtMfpTe0981_qOrtuuTIBjvss53aSZ2qTxw-t5AbSvctIJzXI6VuR1gs7wiHgdec2lf3XlMgBa5ZMvk-cbIAdqzc4-T846EqerLQx_gpL-_JolARF44dt1zrEi2tKv3-xHaBBacruWsSwkMwfg6MwflE_OpkcBhunDLSJx9N4ij3NhmTsHIrmhcroSJTrvR2FEmmYge5qSPaAZVwk2BTSNfeuychHDu85OiiPFDqnbrZquuzJCCMe0a5CCgdH2YPT31KCrROW-d3FCpDnRfpl1oOO-styQoZvG51BOaMk09pio7anG3AhgeCtzGZVePEKptFihW-lKm1y49CeDeNTvOrO5ZvEJl7J1QAttoNRpbEmo4lFf-4TWvRaRmNTVXm1giHfFWmDJ42QEkfL9fkl3Ax8u1FDJmxqqVP8IKdSNSx5zLDFuGlWNvIKl7pqBEVNAjUSqneIje_2mxcqBoOQaQ0l6ljPebUR5veGSCOuvdL5dMax3ERMztcGBr__jA6mqZosY6o3nmRsFL18ma7FW1u4GD7aW4nuM9oyka839esMQjF3oDmMZLj_CIZzTQEQwiTHN_7vH8hV5kyko_VBbJENCMrqVF9NeO_MsLVB4YCXxpkhdxD7NRUxe_1XOst2YtLimCmmzNdia0IynFN28xfqu0A6KntJio9fewP-tUBGQxF-VWCl2nOFU7rGYbLfBs77cIqfL1fYL3nvUaolKwKy38P1ElqLvBdMpNLIFfEmu7rUhD95sJ92H4t9Hn8lwR2guS0R4ZNuVCAYwIv7oosVuGGDclLFPz_6Ah-HnXr7JyjWn9FOHcueoKAIws2vvZKvr_FmDhrTO6H3oATkS968lWXZDc27rn8RXlK1v0ctBNDBo9GgQmqs58z1mqNyp0wlk1EVBLrIRzg4yVopO1qIXhRkEgZOXcVtdlatc_-3hK7t6_OFc-M6cv1ev6-TVRCLoFeWqMtw3AlkaHMMv9VS1s351xzpGUTojaq4EzvbtLoYR8zLs9iBuwg0mhKlvJpEFK3tVsY3JYRM4qNIQxOYEPY8x1oRnn-lclMdClbIOtJb8b_-2zq_FvU2dc0khZvJk5oaMsd99jFkYxSw2exOwAyNMMKXBq5jypiJMpKymMVT4aSpoE5lg7nhIkJ4elVzw3cVfs7FIhslFybJj0o4f1XkXE2W5xKUKcGvOqYrRWC_zjOMRzqmovKS616CXqSMMhXSP_HLulTrItVP0V11fy73QqEFjXMZKyHoKnyTZ5w2VQ3crhhSDifbKd6EK3D90pYQbHs8jeJDEI5TkU7JxrQtwD7EYHBLeSg_6udaDztLRA02-YBv6CLLXcJzxUVliuSEGkr7cQSzFP8_sKJXkw1CLBmrhSoNyydptxZmdpWB-AUo5UCZTf-CqJ0xzA9LrsNDO3FrqIk9VvnF84YwZ5xFPw8uaRcBVOGHO81JzR9tzgkOtFV4xACrC2u1Lk3SPAWzdeRMyQsqUdoG7OeT18URaCII2EA5P366f2REiMBiPkYeOzxqgmWRogZIaTxymDK-69LShEdhtBv4oVaHYI7YQEDU37gTZv3l_-Ach1CSNQuMk0E8PBdRknn16mPPudqE_zNIka10w6hM2u2nHjwZoNKP9cd50keiCWzlCuz1cSmRoZmLHnwviilVT1vCDPaQDfDtgMVLedpYS5sR7xsHAZIAvHLvClYAPFyF7J-uZA_rXtcEuO5mLUE9c4ES2ATn89X6qn36MDsqoQff4jSF2L6Z6KFvIJQKzFvEzGt0XRW-YLRMSl5o4uqc7fDArxGEdYiHzVu0IDTyuG9Y67dPX-yHNCULIhxT6FOYMB4tlRYgmkdOlW1hwQuS6pPnK83YU4magYIVKL1tvoWY2WrLTuU3CfvkWzxd49ZYu0wQkzjrLNAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABw0RFRof",
  },
  "ML-DSA-87": {
    publicKey: "_DRTNRDPJMvz9rQfPB2gOnF52qnYuUpJU8ZvlwT6S7JrCUjoNkp7A0OXE5WhUyQ_KrA8iiWQybt9Hp0R2E_v90pvm3Cw7M-TB8XtP_Qmob6RdnJ6OjZESDn8ldVpgavNDRoc98cVZPCKrbbsmRPm_FalrCIHt0THZwgpqBjCoWsZSd-UWF7T9A_02s6-bq8-dHofzyZKsQZ9rveolOIJ7JW5QZwkpfUrGReH4aGi5AY_QLNCl0Mw8kPoZKRVZuKRX7MiA6_BtkFF9tUR6cUX4-OdEwrZ8B2qdfZydyXiv4pZ5VX46qjx5eQFfSbu7zMf4AeeHMGMdeeko8fL1cd69ocs3TR3gJFN43FFhQw1bQLjpDn9f3VRYr4N2HASssaIwFyRk9m11mXA6JVscW_uaPnH1vjdPjnahU1PQqcjdvQoTcFRvojE-Kdq5_yNdD3jTdhnLeBmJCKAzSLPjpJs6o65WjFRJxgyQudlmtx8B7w8uDN-kcQhFf4ATkmVOAQquOR9e-KIDj-GlANxL_1Xh5xI0ctlLe2FZbgqrIp_fbWp2wgAeWqXU1QAd-QPxaLTruILJKm7GhJVWlb1-JfJs3d3Ya5-JJ8dJDIDsaMyOdhTtCVBa6c2ZUtuq6uMj1JoKUQhdq1wooyYXZdwPBCE0Qm6CXbj1GlXuwzLgX1gbs6cgxuOeqYExv3PXM9s5HSZX8jZT6-Bn1QyCv3nEHBGDtlhTEyC0KzMaII239PQhjsiXdE7VwoT3He_ov-MDkJ8CGV84njVq45yceWGHha4Tr93xu_ZkbUzyVC37CzWo7oW2wMjCE_nJML8gKmAYnKFQGPu8k0k2MCULQ6ZmoRvsTDpHl4rwsToMQVTfW88b5UrvaoB57fA3DfHi0UwsQI8Sg4wq-QHkN05YiBjrR313IEfgSmkP6J8mLQTD7N-Td2E4DqX5R0_V9xM-m40vNF5nw88FLCR4TLKQS__2JWo0T_LvqHzvbuicUp1kB6rhpmEvqXBQ7GPrdM6r2ZbjqI732mqTB7uwqz68zpUNFSo5mTQc431EgbItapQfSzrPBQ2DD2eeILE37cBjvSN9o6uKI9KAfXPBHPpuFbheo7LS6qJzkCoRe51skT9qTZ7V2OmvLIXj2Ao3v3zjFk5XgL3ofsxJBwwVgTTJFyFXTifPDN1AWYuKfjsGl-YlNVMjweP2lS5W0uUyLTQn8do9MO2FaKY2EnbRZsh0L8xdUJgf02ZR0tc1e3EAqSBM6xCXL8byidj47z2KnGKxFEA5SNJkbYRtlAeIGkrdUffmpc6j7jnd2iUcCZ9EuZ2t3WAqOsanHijtHor8akhmqOmD2J9YdDFn0OoXQVNZB8jfwTuTcvoWua63cyy0Cf0Wq3qPWTNG-P_hTDXju2Js71Ef0NpCvGTHy7htNu5HqhnOX9GcsMsz0Slq0rzMuwT3Laco2i-fRIEVmptOQSOP6YYnoQo5rbU9v83e-r1rkAgPhBOVR0n-NUR7RtmePMYk9IOcxxsVqE7e7mGh2OKnPkLnbAJONe-CJ__5nusJ5VI_LjdXXudrC5VkdxVpaf3zMLGVmXAK2CETAzgw6ODieE7XT2p5RRjZxi4c7RTZpGesuXkbzlU8jH5xQG7gMaFDh-rkdAss-s4dGQ6yxfWPKwTcpiAiJOGSa6zkTa_Zu4ccY9WXaoQjttMrnZ6WfMVOq1GN9wZjiQ2bwAu7m-5luIggDi4_j5_hFAVwPrgPgFrjYlhZjs02HNN9J6U_Oi8wzRGknOfMdrITWN5051WNqc_klyyJXT24pj47Ya-VYLmjI4NONFWiPuyLQ-iPBPnmVFhv0pOsw7ZqfIcF1WImc7BFijdhsHusug3Sx_4ZiizTIc-vK1WS9AjP6nW-gSNAUYJSrymkypGOk_iP8CeyzjqBdbPEhN-xbZNAF6Ckk9EoWumTmL8i43pYQorjJGQ_7mHq-5rK0EtxsDxHHvxyyGgMehudGdrPSTz_TpHTukwtzQhqhzgHHIemhZvPlQZseit4OQ9p-pmhPyKI_TGLSfd--fNtGZybA8Bi_Tsv1ZaRFlwWZUzNRFVRHbeXqlNY7pQDCf3L-g20Zl7cuR-1QmCjpcr6z8QZvMrC9BgXfs9QLC-Ei1-vBJZBFB7VRC4Ptj3TBy0gU9iWC1eSMO23NcGx6dZLZcfj8JFES8IZ-YTT-RcDGlEC8z2cTmqKivU5V0v0fAov336viBFD2D8DBQhiy_pXW7r7wlVrK0ry6JkYNlox1DVGO_UzuYhSXBHuTFTQVt66oPrj6G_1PZ2GrjwmixtLRQutZnVFuaPiYawRMgCaoTURfUw947tlWIj7DVnOC2fG-RN93gWmheZbk5UWgtEpu7OtihTNJNxMzpmKHmTUp2GPkXWGPMYGIuUcwrV6c6inW5SvWxTgqTnJbM_prY1jRIabyjNI3A-QKcS0T88fGvMYCPZ097OteTUm5dDKSWDSRchtJ-qy4Yv7nU4VHyUKnLxoYGnc7fnpNZ4uzet5GKMnbCCeMtXZSH9_Wjh9CBMO_Uh7NeKRdkil72JTX-VuZKy9NPS_KGUjTZxj-GW1qd61aJmWJaxG4Xy1ff5Nn2IRCnH_zzVlF9XRMB29Pz13PoHzrknp0laahJvc_pogmeMCh0n2uzz_E7eM5diRMcYYgkfy9AyXdIIrYLgcyHgz9qzgP18wkGL4MjAKgc-6tmeaUdt0ObrfoGjBfp3nTJ3Hr7xEf1QiDZk9vL6KlEoeUM2HOLZZS0AX_9tsH3TGQA25x8_-hISYb27sx76_WKEp4puhvKyyXZSw_u0vUEv1ZFzQxaf-0fSUZTzGaBnWNNRf48dCqa7LwvwYXjeeeQqoOiNPAfE8YfsLk3wDO-S51VXnkMcFfgEqDW7P-mfNfwEu48nHelXeFI32yM-cJd_rMUyUZKSXDBMsl29LfVq8joXtCG1LtqpNNLr0RiG9SlJswFJNKMzFi_dxoPN8Jju2SdtMi7S2KZrl9ReYh3pKqLSHmf6WnuDr9BdCxU0vE_6uzKsIM1YUvgEA12yG15OL7bhRDZxKpdcq6qq5BK98exSAqmyiXKnuVB8Ah_T1y2akXlJv-7rr4ENmpO4QFh_IWtUhAXq3Psh_rfLomYWqVXmhpOeEcNASi4xpx492SJE56lOaD6bEhBIY198bPUeYXq9mRxiN07f4MV3qiYBisrJHE8644aVAJoXMszefzdNHod8kgK4ihnhn_SOh1kqK542HpbrgDYX7UpzTOQNsCe7Pi378U76VadETppYRAzddHY3jvzAnBUuE6_gIP-bWnoMp2YAPLLtA-9hhrP1QKIDqI0McMTup6x5jP1OUX6eIklHgrvqQb_14LhXpq0MUGAHXRwCAnJVqQRgiKri-eUsYikobCHBNdAxuZEgA3tBnSOBTYi2lNvJx6BbQ62abXGuGGsJeGT9yTRzX_Cx",
    signature: "j-2qiavUPiB8LInhWxrc6J9StRzbPMtqB3qR44jMgb4bWaL1DNGlFx9C8EVuJivnvwC1zTmTbVwiJOTyskFgO_pUdaOtx0CNtTn3-zrTnoKO9aLNFYebPtij4oXt1BlIZWH9pIlELIUYBk3jjWaZWF0L8nq99J2_Khz7N_lp7n5WXjLJY4f3YQlUp-DOolf3ZuCIvP9A43st0OCK3CRlR8FWK3ODu_RUq-TYRRCDJ-1NBVU7fzGwICnjzp5HrDWHHXXwML2fgbUtWUul4bn8DquFtuibqSy8pejuWyZ7XfOr8RXPbkLgBBVum-SUzD--I35CeI9Q9itRosyuYjyZLQxJici_U3YUW3KmRolIiq1egZQwZCiN9U6Rw5NxqCJZdq5rvxS_DpmHNZrGf2WPKRjTgoW4hOdSqsJjnAHS49b7zOBeJiN_tJQeyz5ENEW_tmjPcfGGnIkKSR5rMpz5qZ-IEQNVstiAmHZBKTw_Um2_nSL10n40JhU67OUyjbb3A4PbBQTXesQlagkLaQD5KapPLfsadKfL299wsGvHKFfBw4zHcoZ_L878ceWVBKaGO0dlzUr6f2xrGG7n2Ck3Duyimz2BVGzWbUUsDk8AZwHJpuw_vQ8yKzusQUabOkX7j5ml03wDe9UVaW6MoZSghs_P5xuSokmhkpUFGxvgEvhCy9lMt97atPZBkpk_czeMaRbXy6f0Divr4ZVNKGOZxh67nszIPhzFeaLCz03MHm-KK6wHL2BKCCatGf6qEI7pOUywCSsRY7eyTLGinChHvwKLwd__87sOjrWAbB9-o5Cqgr7sauFwxJTdgBjOdWwFkiu9mq-Ulm8HuGXZr5CIMr1Kmq5PXAoIw4SBdrYs1Sbzp6GFcMOrttC4v4QDEnGUiZ47QnJrSVlzVXzPaE28hy3mMHgc7_8t_L1bgPrPr8GfYKsGyUcA0455FuLMonGC_Avbxxt-RbdUxoJlT0dWYOHAXWYXMHxaTbM83FmQi0wqs8miwQ090TCrhbVp69D-XfEBjTk8ghW6zM76KRrSQdG3dNHxN841zzOYY2OI4hgcsIOfB17EE-WbgHX_FRZubkKIbmcHvr0i3Ac78fr2Aojj4Cgk8wPp_s5Xg09R3Ta-H0qxlTwEpjDctyhAZhIhXsTN2lGHi67LE6Zi_RxMJUZCXH1BBzDlEnRAQy1_vkiQFYMquE0spBRzrZHwVCAwVwPNDE8rY4X0eoo4wrCcpUb9S7D8AFiVbFdjgaCdprJTbIUccascWKmvrKy9A4UHhlnuT2tnyjOKMETj_LafMgrGhOuhb9wAn0EpurT3-XKSY89GdLOa4Y1ORGXKM0PymYyzff1W26HOXO19oh2SP0ANMzQcC8Oea58ksvtJ2hAOTCyfVP1Ao_Sz3VIbOAF65Vvi3NRDBtRyx8atM3dL-T22AfhVMcD-fRpPuGw36k3T_h1EZ52-3XRuw93ykhsjSzZcgSJs9GWHIjBmzY5M0iAmi-L6xO7HoPYDj-9TJNasniOPXLbcdRPrdcbqL0jcslch6PGRQOQvkBsWcXLC1rdY4FFPz-PVbJ7gDArpmdviRwjVUEiUXFMHHsDmlUjPtUYfodbXdJDeFCTgwTwLADsJzUVxSC_8FW-B1UlTHGeVUu9O72GwiMWnA4sj0ddD2Z4Rsg78WXKrC8Sjfl1Ozw3MpFj5pWadCnrQmm2LFYUC1Km1uwPgWqPel-MvXJBiMIVTJkgT_5ASNGPXWXSeQqyCq1f-KhcY1wD_0or77TDBQkdbp4G0DqszWKKilPAmUSX1ak0ZkNh-7Oa984na4YgvXhZFsOQXU35kvgPXeHs4FYDYN39V807zM_6FlwMF7RBMBq9900RvNpLUEZS64ecvG_q0Wp91U0LNcmdSvXBxS040K2inHBoWWNrVODhFN51houdCh6Z59LjGJNcCJPvYRTX9susKPaNuBWRymvMqMa3NVjXNd0jJKrov06DJsRS4J3Qapql6s6KvjUwq0Dff5cPgMuTk6oW-SPETdbnqPs_8BqrYP6pClgBSNfAqt2FeaLLdT4SCW6j_nLZS9RTWpTV9Qf45MUJdKeYsQSb1cQ9_V7AEyCRRuaNJKKDPfYoU1FBfROTCHt2UyiSA2BStpRa9iRM0YHgSZVYYBpDLV9EF6WDJI7ishp3VDT3lmJed4R5hUbwnsgKh4zmjcapkllUxWs3S7zpBPtvbeVqOvywBovC5Rc01_K12eU45C7DKRMA0JTQxuFer1ZKq-IX0W1VfTo3oSAIhTk41PbgdJiVdUa2eN5YgaIwRwoR83JU1J-9WcsnKZ0vnH-kveePVdpOnLoZtF6gP4gLLMAy88KHoBFbtLsq7VFkiV-6HYWQYpdpnoTJflJ-E6NLq-stDf-eWHYsYw_uzU2vwAHQv5VZ8Be0ASWBrEpqeeVwfwVcAVne8WB-qJro7YEScBRd7o3GKIZA5DmClYtyQ46HUgcSQe-SBWrxE2PHP5KaZrljLqb28y8oDYaKtFXjAukKIibESHtE_106Hk8F1vUbkio_N3v2vHrpLc1CFauuxPoJZq70odCljjW7vDsl1qvelYaiFWF1yElCI9UxYUl8o0s-7EuiJgRLJQRw2AmLed9dlYBeFXnPrZBQw48ceoCLi0UuRS1MT78SC7YQzsgLHCqfsAiYuuDYlb8uIH3XTKvYYCRQMSdDQdHoCbUrEQGbF1mMarDDpHCwHCIWzbqLp9K_Rkwm2_QU91KhZlEGXyR-hhOV828atC-mTUM10XcrrOPt8zcyyu86uErMDgSNKFVd5Qx1H7z6ZOMWeI5QMJHOqih7Go-fwTWZWkIbk7h97Y98Ii3i7-Z3Ov2UHNjk02Dh6pQmAr2fvKZN5gz-nX8-raVgKQt3Du63cE6pPbb4BrcbwoL20X5hw8haQVhh6A-k0eZdPpSzR7RacpVZOKeuhDbzD6JMXM6CBmtyObvqGO7fcTeQNNm7OGyiAVY7HcZufSkXDA0Q8tZr8VftOFeYjGNaRBvDs6yTepx4JRSwtKbCfU-n5CHUHXSQzf1EKdnvfQOSUkvLA_cYr4hTIp9yRSexo49PYSZy6-HbTwI5vOO03M2jNmm1BqKI3WxzO6BmNtCFOsjC3bfjF2Ccgjt4uAoX2Vtp3amwR8h6EHe0wDgcQnC5nQWYEBXgVTPwVivOXLZaoyF1PtLBhOygsTyFUUNvsL1fJ05PyfLgbrCJgeZKZCB6wtLiZEAHC_umNh-go91Ig4sW7mM5F1xfiSHWfpnI12EFyUL8muqgjtjiPEvXjTtQzJDZ8zKuYZJ_q8C4oWGTFlU_dVJmzR3xBeLKwqIMqKgfUko73WjEYIalD6hFkUExhdkRQ2c7VPF2iz_3b11O4aK_wlrfOk9hpfmg7AOo-fJ8yOaHTn1rymp33osZ_bRWYmRnfSIMPFaTO7miRrInp2tXWkWrYXFOlIVFtuz-lR52cx-ukm9rPrAhKxohAZ1y9RowhmjPgI55t7L2Y-9i0K1ujjx-T2LRCOPZMpRBwIPDtFP65yCe0xS824g1vxnrzwBI82RsoutcMx7hYNnLoShqwp-rV-SAMOtQtb2euo2e5HPnP7esD5JnBjal2d_p5Mhnk0AOcZrYaF2MsAgGnPFSPLYsN00dlncP75kJ8m7x4f6bI13QvRRzeYDcftLuMcOtJxvQz6gTkQd0kSGGbPrAMJYnr1kPi_pOxLULV3bwyCs_zS-KMwkAAx9EsaGFvBKU3I9twipP52sJlw8cEN9NYLy5zREbpCRZMYluXlpUi3ArT4ql-sTh8unsNA6stT_tdJhS1SL-7gyT5g0KIWV_We2gEs5LFxaQpmNqKiUeIH-qXw8nMJqjqmvCi16nMh4DdzFHvtFHzeIS5PrzHw8k5XutgyfMkqiEvaBZfWNj0ayklwWoin-5ng9WpvjITN5A4TZzkERUTFh74qTofUMbk8xrNOdOv_d4rqETZHVhsHHcflnDTk7ARMiw8oJBVMD6qY5m1Oelt5fVgoVdGlJGiDK2Szv8jErmmCgGzrt771KLIkYJ3o0Og84rOdBVL4gj6XjoM7T3UvAI99LC69QVN7tU6oHK7QTzH1JYqdZdsZKwCAqzOY6unEBiiQUF8hM84SSLb7WJWDWqfKA5J7qXVooWGiwelFAnPyabcXxuEVK9STQCx7BGxlBjN6CVCyfJf5tjdXtgGrjBdYd44BsAq6pesLGNNh3p6rnfFy93vBhBaEWIlfQLI5c1DsFqeSrvFzNf8vTEBvlY3rdGn7sf41QAj-YNqIePeyQB5rLSRo7Y7Kxw7h4bC8paIg4EC8KGT7L-PjXcLDFfIQ3HJXBtngXgtSGhSK8yrTDyPxHrIvUs3mJKs0M_5hKFsbo0oSpGLBBAEYnAreh-elu4o0YCdRgSXo3ZFlu2HR2kGvaxs-0UOdH8F0IqxEIvy5GAAvjYVSMQI-6jR48QZAOk6CqJ7earG30_IVWq9OhhtFHN3zmddnfYGIlF-t253LDxqQ1VsncwtvaogKe-09_1V93s1UBM9dax8xBzmth8KKMpUQAqUbVn7mUr1bEFwGtcqLZZQ_L7l0rLYDE0gwFQKi951wQxkG9ERYp3YHksyOy1yNpuMtvdMtWgiS5mur-i2GGPHgjrN2vRCbrC3AkB_6sJmE9hvx3aSqsBNnlbKAtE2pmokWqr1aL8jCcfg7-5mr0fe2bJfKSWJXYdynwSBc08h2RfS43UkPlrn6dFBZdJk2auRuP3kxwFe-UaXAaQW-n3cA3hUqIGROnEmkpWj19Rb-u_T-eY5Ra0tZ_dg3Fq5aQsXthvOdktH8MxZ3MNWIG0fsL_VbHje_KW2fOLz0vSZnzGNa4V2xL3NjwRqBolto85T3AH5Ak88idXytIbnwD-IqMWoL2Fywr22M-Wp481HPHlCsVUj6IutIuSaDcX2_Hkytg4jjVU8eTnemMneB1NzL2eOlWphv-T062KwBnqLZabzpGjBURD-NcysF_9Taw52f_ue49hdvIZ3bXVSwQFotcTQmZ7mXtBGI3RRe3cZzt-8hJV99T-7PQ4q1UxViYpANPPHzBgxWGHMkPnoIObb6qz1GEaFDGGwywwyoYlnUB0rkmFCCv1ySWd1jVZrqltojW4aTjJmk_GeSGcEDza0-80nZROjCALgJBOCzZkOJOxnxK0sTduenwg5hvUBxVkx0k6VlaysboxmwTTg-cLDRPFdxoWDC1LN0foC55TP6JHROrBu7R5HsxtrshorWfMrEcZshvvrGBVNngVVYAFsVdzM6oC62i7HO7l4RhC-fXOipxPikMHflFVv6l5FDeaqxij7Cs-dH5xI1RULaKRMLNRb15Y2haRZpd8GmzgjvmOVYNcEKP8GDgh4Z7Z5TZpo_iUsM3s60zgBVyP7f5mR4xjTVo6egji5UjDcCusEVG8xEaezpuschogoRt6XRUuwFI8az6wqmFzoIz8GLbkvRYwp5vSyFLpg71xWB4JZSfqc-8OxWelhSt4dqJGZHSNh-VpiDDjnuLRZds2nVASDOk0f_8p2JO-UCHvtT5I_rP2ZFEVvzr0MIPt7x1SBVsiqRX17_h8XsvrGI0PDY0geoLtfP_3ZPF2PQ4MhsujUUKb7wc180S5TuKTLJeKa-WRu5s1oV4HviSDcd3-EWIYX0rJSdS0pSMQHTTm1BubGGXCjvoulSRNlKHnA4JjjiWTXrvkszmBC5ekHwr_AFwdy4UWXQ-XHhX99bDWOO5xSEnggqGIIriMYS2uhGpyOfDhaI4D7RM6PCheKpt7XwsTQDDJNc-OSwH_NoSxeaPMLtnew-KgT0_VGRtlvQPWn1o5NkaeKs3CUjW260yCsCHoVArVTeAsOSCtpTTtxyKRgHCPJ3VA1fNIpXGBPPeQgv30DHTMpHpsr-zsPNZ5PU7TlQb3AUI-UnP_0XLSY5-UyMKRPeGgf2fo8agKKbhIbRlcRRzfWPd3bSaNpdZ2AI-bbprJEnwkgbM4A0p7wBXuLHzhS4rC24QMQj92dxBrqzUmZfL-Ihj--5dgcvQqVZIq-9mMCYuhZZt4NHSidqLLoCRchOTuFqsno8iw3Ro-W7jVyAxMgMnmCzdHS8_gOGhwmlekEMEbE3AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADChQaHCctMg",
  },
};

function katVerifies(keyAlgorithm: string, message: Buffer = KNOWN_ANSWER_MESSAGE): boolean {
  const vector = KNOWN_ANSWERS[keyAlgorithm];
  if (!vector) return false;
  const signature = Buffer.from(vector.signature, "base64url");
  if (keyAlgorithm === "Ed25519") {
    try {
      // Raw Ed25519 public key wrapped in its SPKI DER prefix.
      const spki = Buffer.concat([
        Buffer.from("302a300506032b6570032100", "hex"),
        Buffer.from(vector.publicKey, "base64url"),
      ]);
      const key = createPublicKey({ key: spki, format: "der", type: "spki" });
      return nodeVerifySignature(null, message, key, signature);
    } catch (_error) {
      return false;
    }
  }
  return mldsa(keyAlgorithm, vector.publicKey, message, signature);
}

// The known-answer signature over any other message must fail: a runtime
// whose verify accepts everything is never counted as supporting a key type.
const KNOWN_ANSWER_TAMPERED = Buffer.from("charter-agreement-protocol capability known-answer, tampered");

// Keep the declared type and known-answer result once per key algorithm.
const RUNTIME_SUPPORT = new Map<string, boolean>();

function runtimeSupportsAlgorithm(keyAlgorithm: string): boolean {
  const known = RUNTIME_SUPPORT.get(keyAlgorithm);
  if (known !== undefined) return known;
  const vector = KNOWN_ANSWERS[keyAlgorithm];
  if (!vector) return false;
  const prefix = keyAlgorithm === "Ed25519" ? Buffer.from("302a300506032b6570032100", "hex") : ML_DSA_SPKI_PREFIXES[keyAlgorithm as keyof typeof ML_DSA_SPKI_PREFIXES];
  let declared = false;
  try {
    const key = createPublicKey({ key: Buffer.concat([prefix, Buffer.from(vector.publicKey, "base64url")]), format: "der", type: "spki" });
    declared = key.asymmetricKeyType === undefined || key.asymmetricKeyType === keyAlgorithm.toLowerCase();
  } catch (_error) {
    declared = false;
  }
  const supported = declared && katVerifies(keyAlgorithm) && !katVerifies(keyAlgorithm, KNOWN_ANSWER_TAMPERED);
  RUNTIME_SUPPORT.set(keyAlgorithm, supported);
  return supported;
}

export function capabilities(): { linkedCrypto: string; algorithms: Array<{ name: string; keyAlgorithm: string; verifiable: boolean }> } {
  const algorithms = ALG_ROWS.map((row) => ({
    name: row.name,
    keyAlgorithm: row.keyAlgorithm,
    verifiable: runtimeSupportsAlgorithm(row.keyAlgorithm),
  }));
  // A browser page has no `process`; it then reports no linked library.
  const versions = typeof process === "undefined" ? undefined : process.versions;
  return { linkedCrypto: versions?.openssl ?? "", algorithms };
}

// The signature registry's published identity, mirroring the reference
// Algorithm.registry_digest/0 byte for byte: the canonical object of every
// row under the signature-registry digest domain.
export function algorithmRegistryDigest(): string {
  const value: CanonicalValue = Object.fromEntries(
    ALG_ROWS.map((row) => [
      row.name,
      Object.fromEntries([
        ["name", row.name],
        ["issuance", row.issuance],
        ["min_protocol_revision", row.minProtocolRevision],
        ["key_algorithm", row.keyAlgorithm],
        ["public_key_bytes", row.publicKeyBytes],
        ["signature_bytes", row.signatureBytes],
      ]),
    ]),
  ) as CanonicalValue;

  return taggedHash("signature_registry", Buffer.from(canonical(value), "utf8"));
}

// Strict like the reference Profile.new/1: shape errors report invalid_type;
// unknown names or out-of-accepted-range bounds report invalid_profile.
// Omitted members mean the full axis.
function parseProfile(spec: AnyRecord | undefined):
  { ok: true; algorithms: string[]; minRevision: number; maxRevision: number } |
  { ok: false; code: "invalid_type" | "invalid_profile" } {
  const registryNames = ALG_ROWS.map((row) => row.name);
  let algorithms = registryNames;
  if (spec !== undefined && spec.algorithms !== undefined) {
    if (!Array.isArray(spec.algorithms)) return { ok: false, code: "invalid_type" };
    const names = spec.algorithms as unknown[];
    const length = names.length;
    if (!Number.isInteger(length) || length < 1 || length > registryNames.length) return { ok: false, code: "invalid_profile" };
    const selected = new Set<string>();
    for (let i = 0; i < length; i++) {
      const name = names[i];
      if (typeof name !== "string" || !registryNames.includes(name) || selected.has(name)) return { ok: false, code: "invalid_profile" };
      selected.add(name);
    }
    algorithms = [...selected];
  }

  let minRevision = Math.min(...ACCEPTED_PROTOCOL_REVISIONS);
  let maxRevision = Math.max(...ACCEPTED_PROTOCOL_REVISIONS);
  if (spec !== undefined && spec.revisions !== undefined) {
    const bounds = spec.revisions as AnyRecord;
    if (typeof bounds !== "object" || bounds === null ||
        typeof bounds.min !== "number" || typeof bounds.max !== "number") {
      return { ok: false, code: "invalid_type" };
    }
    if (!ACCEPTED_PROTOCOL_REVISIONS.includes(bounds.min) ||
        !ACCEPTED_PROTOCOL_REVISIONS.includes(bounds.max) || bounds.min > bounds.max) {
      return { ok: false, code: "invalid_profile" };
    }
    minRevision = bounds.min;
    maxRevision = bounds.max;
  }

  return { ok: true, algorithms, minRevision, maxRevision };
}

type ParsedProfile = { algorithms: string[]; minRevision: number; maxRevision: number };
type Settings = { limits: Limits; profile: ParsedProfile };
const DEFAULT_SETTINGS: Settings = { limits: DEFAULT_LIMITS, profile: { algorithms: ALG_ROWS.map((row) => row.name), minRevision: 1, maxRevision: Math.max(...ACCEPTED_PROTOCOL_REVISIONS) } };

function resolveOptions(options: VerificationOptions = {}): Result<Settings> {
  if (!isRecord(options) || (options.limits !== undefined && !validLimits(options.limits))) return fail("invalid_limits");
  if (options.profile !== undefined && (!isRecord(options.profile) || Object.keys(options.profile).some((key) => key !== "algorithms" && key !== "revisions"))) return fail("invalid_profile");
  const profile = parseProfile(options.profile);
  if (!profile.ok) return fail("invalid_profile");
  return ok({ limits: { ...DEFAULT_LIMITS, ...options.limits }, profile });
}

function profileError(alg: string | null, revision: number, settings: Settings): string | null {
  if (alg !== null && !settings.profile.algorithms.includes(alg)) return "algorithm_outside_profile";
  if (revision < settings.profile.minRevision || revision > settings.profile.maxRevision) return "revision_outside_profile";
  return null;
}

function revisionWithProfile(text: unknown, settings: Settings): ReturnType<typeof revisionFromText> {
  const revision = revisionFromText(text, settings.limits);
  if (!revision.ok) return revision;
  const admission = profileError(null, revision.value.value.protocol_revision, settings);
  return admission ? fail(admission) : revision;
}

function chainWithOptions(input: AnyRecord, options: VerificationOptions = {}): ReturnType<typeof chainFromInput> {
  const settings = resolveOptions(options);
  return settings.ok ? chainFromInput(input, settings.value) : settings;
}

function validPartyTransition(
  revision: RevisionRecord, previous: RevisionRecord | undefined, owners: Map<string, string>,
): boolean {
  if (revision.value.protocol_revision !== 8) return previous?.value.protocol_revision !== 8;
  const parties = revision.value.parties as QuorumParty[];
  const records = replacements(revision.value);
  if (!parties.every((party) => owners.has(party.party_descriptor_digest))) return false;
  if (!previous) return records.length === 0;

  const old = previous.value.parties as QuorumParty[];
  const oldOwners = new Set(old.map((party) => owners.get(party.party_descriptor_digest)));
  return old.length === parties.length && parties.every((party) => {
    const predecessor = old.find((binding) => binding.role === party.role);
    if (!predecessor || (predecessor.participation ?? "acceptor") !== party.participation) return false;
    const record = records.find((one) => one.role === party.role);
    const from = owners.get(predecessor.party_descriptor_digest);
    const to = owners.get(party.party_descriptor_digest);
    if (from === undefined || to === undefined) return false;
    if (from === to) return record === undefined;
    return record !== undefined && !oldOwners.has(to) &&
      record.assignor_party_id === from &&
      record.assignor_descriptor_digest === predecessor.party_descriptor_digest &&
      record.assignee_descriptor_digest === party.party_descriptor_digest;
  });
}

function revisionAssent(revision: RevisionRecord, matches: AnyRecord[], inherited?: RevisionRecord) {
  const records = replacements(revision.value);
  const changed = new Set(records.map((record) => record.role));
  const incoming = matches.filter((one) => one.claims.replacement_role === undefined)
    .map((one) => one.claims.party_role as string);
  const outgoing = matches.filter((one) => one.claims.replacement_role !== undefined)
    .map((one) => one.claims.party_role as string);
  const prior = outgoing.concat(incoming.filter((role) => !changed.has(role)));
  const quorum = quorumMet(acceptanceRule(revision), incoming) &&
    (revision.value.protocol_revision !== 8 || inherited === undefined || quorumMet(acceptanceRule(inherited), prior));
  const missing = records.length === 0 ? [] : (revision.value.parties as QuorumParty[])
    .map((party) => party.role)
    .filter((role) => !incoming.includes(role) || (changed.has(role) && !outgoing.includes(role)));
  return { quorum, missing };
}

function chainFromInput(input: AnyRecord, settings: Settings = DEFAULT_SETTINGS): Result<{ descriptors: any; revisions: any[]; acceptances: any[]; terminations: any[]; accepted: any[]; acceptedDigests: string[]; signedDigests: string[]; supersededDigests: string[]; topology: string; descriptor_topology: "linear" | "forked"; charterId: string; assignmentStatuses: Record<string, { status: string; missingAssentRoles: string[] }> }> {
  if (!isRecord(input)) return fail("invalid_type");
  const snapshot = copyChainArtifacts(input, settings.limits);
  if (!snapshot.ok) return snapshot;
  const view = snapshot.value;
  const descriptors = descriptorViews(view.descriptors, settings);
  if (!descriptors.ok) return descriptors;
  const revisions = [];
  for (const text of view.revisions) {
    const revision = revisionFromText(text, settings.limits);
    if (!revision.ok) return revision;
    revisions.push(revision.value);
  }
  for (const revision of revisions) {
    const admission = profileError(null, revision.value.protocol_revision, settings);
    if (admission) return fail(admission);
  }
  const byDigest = new Map(revisions.map((one) => [one.digest, one]));
  if (byDigest.size !== revisions.length) return fail("chain_invalid");
  const genesisList = revisions.filter((one) => one.value.revision_number === 1);
  if (genesisList.length !== 1) return fail("chain_invalid");
  const charterId = genesisList[0].value.charter_id || genesisList[0].digest;
  for (const { digest, value } of revisions) {
    if ((value.charter_id || digest) !== charterId) return fail("chain_invalid");
    if (value.revision_number === 1) continue;
    const predecessor = byDigest.get(value.prev_revision_digest);
    if (!predecessor || predecessor.value.revision_number !== value.revision_number - 1 ||
        (predecessor.value.charter_id || value.prev_revision_digest) !== charterId) {
      return fail("chain_invalid");
    }
    for (const target of value.supersedes || []) {
      const supersededTarget = byDigest.get(target);
      if (!supersededTarget || supersededTarget.value.revision_number >= value.revision_number ||
          (supersededTarget.value.charter_id || target) !== charterId) {
        return fail("chain_invalid");
      }
    }
  }
  if (descriptors.value.histories.length !== 2 &&
      revisions.every((revision) => revision.value.protocol_revision !== 8)) return fail("chain_invalid");
  const owners = new Map<string, string>(descriptors.value.descriptors.map((one) => [one.digest, one.payload.party_id ?? one.digest]));
  const named = new Set<string>();
  for (const revision of revisions) {
    const parties = revision.value.parties.map((party: AnyRecord) => owners.get(party.party_descriptor_digest)).filter((id: string | undefined) => id !== undefined);
    if (new Set(parties).size !== parties.length ||
        !validPartyTransition(revision, byDigest.get(revision.value.prev_revision_digest), owners)) return fail("chain_invalid");
    for (const id of parties) named.add(id);
  }
  if (descriptors.value.histories.some((history) => !named.has(history.descriptors[0].payload.party_id ?? history.descriptors[0].digest))) return fail("chain_invalid");
  const acceptances: ChainAcceptance[] = [];
  for (const compact of view.acceptances) {
    const decoded = decodeJws(compact, settings.limits, "cap+acceptance");
    if (!decoded.ok) return decoded;
    const routed = signingContextFromSet(byDigest, descriptors.value, decoded.value.payload.revision_digest, decoded.value.payload.party_descriptor_digest);
    if (!routed.ok) return routed;
    const { revision, chain } = routed.value;
    const verified = acceptanceFromCompact(compact, revision, chain, settings);
    if (!verified.ok) return verified;
    acceptances.push({ ...verified.value, credit: "not_required", credit_reason: verified.value.descriptorPosition === "contested" ? "descriptor_contested" : null });
  }
  const coordinates = new Set(acceptances.map(({ claims }) =>
    `${claims.revision_digest}\0${claims.party_descriptor_digest}\0${claims.party_role}`));
  if (coordinates.size !== acceptances.length) return fail("chain_invalid");
  const votesByRevision = new Map<string, ChainAcceptance[]>();
  for (const vote of acceptances) {
    const digest = vote.claims.revision_digest;
    const votes = votesByRevision.get(digest) ?? [];
    votes.push(vote);
    votesByRevision.set(digest, votes);
  }
  const acceptedSet = new Set<string>();
  const signed = new Set<string>();
  const inherited = new Map<string, RevisionRecord | undefined>();
  const assignmentStatuses: Record<string, { status: string; missingAssentRoles: string[] }> = {};
  const byRevisionNumber = [...revisions].sort((left, right) =>
    left.value.revision_number - right.value.revision_number);
  for (const revision of byRevisionNumber) {
    const value = revision.value;
    const previous = inherited.get(value.prev_revision_digest);
    const rawPrevious = byDigest.get(value.prev_revision_digest);
    const predecessorRule = previous ?? rawPrevious;
    const matches = votesByRevision.get(revision.digest) ?? [];
    for (const vote of matches) {
      const reason = vote.credit_reason ?? acceptanceParticipationReason(vote.claims, revision, predecessorRule) ??
        (vote.scope_status === "outside" ? "signer_outside_scope" : null);
      if (reason !== null) {
        vote.credit = "uncredited";
        vote.credit_reason = reason;
      }
    }
    const assigning = replacements(value).length > 0;
    // Ordinary assignment assent is required from every party. The rules
    // select the quorum roles, and an outside key supplies neither vote.
    const credited = matches.filter((vote) => vote.credit_reason !== "descriptor_contested" && vote.scope_status !== "outside" &&
      (vote.credit !== "uncredited" || (assigning && vote.claims.replacement_role === undefined)));
    const signature = revisionAssent(revision, matches, predecessorRule);
    if (signature.quorum && signature.missing.length === 0) signed.add(revision.digest);
    const { quorum, missing } = credited.length === matches.length
      ? signature : revisionAssent(revision, credited, predecessorRule);
    const eligible = quorum && missing.length === 0 && previous === rawPrevious;
    if (eligible) acceptedSet.add(revision.digest);
    inherited.set(revision.digest, eligible ? revision : previous);
    if (assigning) {
      assignmentStatuses[revision.digest] = { status: missing.length === 0 ? "accepted" : "pending", missingAssentRoles: missing };
    }
  }
  const accepted = revisions.filter((one) => acceptedSet.has(one.digest));
  for (const revision of revisions) {
    if (signed.has(revision.digest) &&
        (revision.value.supersedes ?? []).some((digest: string) => !signed.has(digest))) return fail("chain_invalid");
  }
  const terminations: any[] = [];
  for (const compact of view.terminations) {
    const decoded = decodeJws(compact, settings.limits, "cap+termination");
    if (!decoded.ok) return decoded;
    const routed = signingContextFromSet(byDigest, descriptors.value, decoded.value.payload.governing_revision_digest, decoded.value.payload.party_descriptor_digest);
    if (!routed.ok) return routed;
    const { revision, chain } = routed.value;
    const verified = terminationFromCompact(compact, revision, chain, settings);
    if (!verified.ok) return verified;
    terminations.push(verified.value);
  }
  const superseded = new Set(accepted.flatMap((one) => one.value.supersedes || []));
  const active = accepted.filter((one) => !superseded.has(one.digest));
  const maximum = Math.max(...active.map((one) => one.value.revision_number));
  const heads = active.filter((one) => one.value.revision_number === maximum);
  const acceptedByDigest = new Map(accepted.map((one) => [one.digest, one]));
  // Walk DOWN from the head along unbroken accepted prev links: the head and
  // everything on that chain is covered. A candidate outside the chain makes
  // the active view forked.
  const headAncestry = (head: any) => {
    const chain = new Set([head]);
    let current = acceptedByDigest.get(head);
    while (current && current.value.prev_revision_digest && acceptedByDigest.has(current.value.prev_revision_digest)) {
      chain.add(current.value.prev_revision_digest);
      current = acceptedByDigest.get(current.value.prev_revision_digest);
    }
    return chain;
  };
  const ancestryCovers = (head: any) => {
    const chain = headAncestry(head);
    return active.every((one) => chain.has(one.digest));
  };
  const linear = heads.length === 1 && ancestryCovers(heads[0].digest);
  const topology = active.length > 0 && !linear ? "forked" : "linear";
  return ok(factsRecord({ descriptors: descriptors.value, revisions, acceptances, terminations, accepted, acceptedDigests: [...acceptedSet].sort(), signedDigests: [...signed].sort(), supersededDigests: [...superseded].sort(), topology, descriptor_topology: descriptors.value.topology === "forked" ? "forked" : "linear", charterId, assignmentStatuses }));
}

// Both set verification and pre-sign checks route through this lookup.
function signingContextFromSet(revisions: Map<string, RevisionRecord>, descriptors: Extract<ReturnType<typeof descriptorViews>, { ok: true }>["value"], revisionDigest: unknown, descriptorDigest: unknown, code = "chain_invalid") {
  if (typeof revisionDigest !== "string" || typeof descriptorDigest !== "string") return fail(code);
  const revision = revisions.get(revisionDigest);
  const chain = descriptors.histories.find((history) => history.descriptors.some((one) => one.digest === descriptorDigest));
  return revision && chain ? ok({ revision, chain }) : fail(code);
}

// Governing mirrors the reference semantics exactly: candidates are accepted,
// non-superseded, and effective at the instant (start-inclusive, end-exclusive
// via exact fraction comparison); a unique highest-numbered head governs only
// when every candidate is the head or an ancestor along an unbroken accepted
// chain — otherwise the view is contested, never silently resolved.
function effectiveAt(revision: { value: AnyRecord }, at: { ticks: number; fraction: string }): boolean {
  const from = parseTimestamp(revision.value.effective_from);
  if (!from || compareTimestamps(from, at) > 0) return false;
  if (revision.value.effective_until === undefined || revision.value.effective_until === null) return true;
  const until = parseTimestamp(revision.value.effective_until);
  return until !== null && compareTimestamps(at, until) < 0;
}

type TerminationGroup = {
  digest: string;
  effective: NonNullable<ReturnType<typeof parseTimestamp>>;
  roles: string[];
};

function governing(chain: ChainView, at: { ticks: number; fraction: string }): string {
  const groups = new Map<string, TerminationGroup>();
  for (const notice of chain.terminations) {
    if (notice.scope_status === "outside") continue;
    const claims = notice.claims;
    const effective = parseTimestamp(claims.effective_at)!;
    const digest = claims.governing_revision_digest;
    const key = JSON.stringify([digest, claims.reason_code, effective.ticks, effective.fraction]);
    const group: TerminationGroup = groups.get(key) ?? { digest, effective, roles: [] };
    group.roles.push(claims.party_role);
    groups.set(key, group);
  }
  const revisions = new Map<string, RevisionRecord>(chain.revisions.map((one: RevisionRecord) => [one.digest, one]));
  const closed = [...groups.values()].some(({ digest, effective, roles }) => {
    const revision = revisions.get(digest);
    return revision !== undefined && compareTimestamps(effective, at) <= 0 &&
      quorumMet(terminationRule(revision), roles) && selectGoverning(chain, effective) === digest;
  });
  return closed ? "none" : selectGoverning(chain, at);
}

function selectGoverning(chain: any, at: { ticks: number; fraction: string }): string {
  const applicable = chain.accepted.filter((one: any) => !chain.supersededDigests.includes(one.digest) && effectiveAt(one, at));
  if (applicable.length === 0) return "none";
  const maximum = Math.max(...applicable.map((one: any) => one.value.revision_number));
  const finalists = applicable.filter((one: any) => one.value.revision_number === maximum);
  if (finalists.length !== 1) return "contested";
  const acceptedByDigest = new Map<string, any>(chain.accepted.map((one: any) => [one.digest, one]));
  const head = finalists[0].digest;
  const chainFromHead = new Set([head]);
  let walk: any = acceptedByDigest.get(head);
  while (walk && walk.value.prev_revision_digest && acceptedByDigest.has(walk.value.prev_revision_digest)) {
    chainFromHead.add(walk.value.prev_revision_digest);
    walk = acceptedByDigest.get(walk.value.prev_revision_digest);
  }
  const covers = applicable.every((one: any) => chainFromHead.has(one.digest));
  return covers ? head : "contested";
}

export type NamedRevision = "accepted" | "proposed" | "absent_at_or_below_head" | "absent_above_head";

function projectReceipt(claims: AnyRecord, chain: ChainView, governingDigest: string) {
  const claimedRevision = chain.revisions.find((one) => one.digest === claims.revision_digest);
  const viewFork: "forked" | "none" = chain.topology === "forked" ? "forked" : "none";
  const governingMatch: ReceiptFacts["governing_match"] = governingDigest === "contested" ? "undetermined" :
    (governingDigest === claims.revision_digest ? "match" : "mismatch");

  if (claimedRevision) {
    const revision = claimedRevision.value;
    const charterId = revision.charter_id || claimedRevision.digest;
    const roles = new Set(revision.parties.map((one: any) => one.role));
    const deploymentMatched = revision.abp_bindings.some((binding: any) =>
      binding.party_role === claims.agent_party_role &&
      binding.deployment_digest === claims.deployment_digest
    );
    const recognized = claims.charter_id === charterId &&
      claims.revision_number === revision.revision_number &&
      roles.has(claims.issuing_party_role) && roles.has(claims.agent_party_role) &&
      deploymentMatched;

    const namedRevision: NamedRevision = chain.acceptedDigests.includes(claimedRevision.digest) ? "accepted" : "proposed";
    return recognized ? ok({ governingMatch, viewFork, namedRevision, deploymentMatched: namedRevision === "accepted" }) :
      fail("receipt_claims_mismatch");
  }

  const roles = new Set(chain.accepted.flatMap((one: any) => one.value.parties.map((party: any) => party.role)));
  const recognized = claims.charter_id === chain.charterId &&
    roles.has(claims.issuing_party_role) && roles.has(claims.agent_party_role);
  if (!recognized) return fail("receipt_claims_mismatch");

  const acceptedHead = Math.max(0, ...chain.accepted.map((one: any) => one.value.revision_number));
  const namedRevision: NamedRevision = claims.revision_number <= acceptedHead ? "absent_at_or_below_head" : "absent_above_head";
  return ok({ governingMatch, viewFork, namedRevision, deploymentMatched: false });
}

function roleDescriptor(revision: RevisionRecord, role: string): string | undefined {
  return (revision.value.parties as QuorumParty[]).find((party) => party.role === role)?.party_descriptor_digest;
}

function latestAssignmentRevision(chain: ChainView, role: string, at: NonNullable<ReturnType<typeof parseTimestamp>>): string | undefined {
  const transfers = new Set(chain.accepted
    .filter((revision) => replacements(revision.value).some((record) => record.role === role))
    .map((revision) => revision.digest));
  const boundaries = chain.accepted.flatMap((revision) =>
    [revision.value.effective_from, revision.value.effective_until].map(parseTimestamp),
  ).filter((time): time is NonNullable<typeof time> => time !== null && compareTimestamps(time, at) <= 0);
  boundaries.sort((left, right) => compareTimestamps(right, left));
  for (const boundary of boundaries) {
    const digest = governing(chain, boundary);
    if (transfers.has(digest)) return digest;
  }
  return undefined;
}

function receiptSigningKeys(
  chain: ChainView, claimedRevision: RevisionRecord | undefined, claims: AnyRecord, governingDigest: string, kid: string,
): { keys: AnyRecord[]; holderKeys: AnyRecord[]; holderMatch: ReceiptFacts["holder_match"]; scopeDescriptor: AnyRecord | undefined } {
  const role = claims.issuing_party_role;
  const revisions = claimedRevision ? [claimedRevision] : chain.accepted;
  const findDescriptor = (digest: string | undefined) =>
    chain.descriptors.descriptors.find((entry: AnyRecord) => entry.digest === digest);
  const descriptors = revisions.flatMap((revision) => {
    const descriptor = findDescriptor(roleDescriptor(revision, role));
    return descriptor ? [descriptor] : [];
  });
  const keysFrom = (sources: typeof descriptors) => {
    const keys: AnyRecord[] = sources.flatMap((descriptor) => descriptor.payload.verification_keys);
    const candidates = keys.filter((key) => key.key_id === kid && key.status === "active");
    return [...new Map(candidates.map((key) => [keyThumbprint(key), key])).values()];
  };
  const keys = keysFrom(descriptors);
  const scopeDescriptor: AnyRecord | undefined = claimedRevision ? descriptors[0]?.payload : undefined;
  if (!chain.accepted.some((revision) => replacements(revision.value).length > 0)) {
    return { keys, holderKeys: keys, holderMatch: "not_evaluated", scopeDescriptor };
  }

  const holderDigest = governingDigest === "none" ?
    latestAssignmentRevision(chain, role, parseTimestamp(claims.occurred_at)!) : governingDigest;
  const holderRevision = chain.accepted.find((revision) => revision.digest === holderDigest);
  const holder = holderRevision && findDescriptor(roleDescriptor(holderRevision, role));
  if (!holder) return { keys, holderKeys: keys, holderMatch: "undetermined", scopeDescriptor };

  const owner = holder.payload.party_id ?? holder.digest;
  const holderKeys = keysFrom(descriptors.filter((descriptor) =>
    (descriptor.payload.party_id ?? descriptor.digest) === owner));
  return { keys, holderKeys, holderMatch: governingDigest === "none" ? "undetermined" : "match", scopeDescriptor };
}

type RevisionRecord = { value: AnyRecord; bytes: Buffer; digest: string };
type ChainView = Extract<ReturnType<typeof chainFromInput>, { ok: true }>["value"];

function decodeReceiptEnvelope(compact: unknown, limits: Limits): Result<DecodedJws> {
  if (typeof compact !== "string") return fail("invalid_type");
  const decoded = decodeJws(compact, limits, "cap+receipt");
  if (!decoded.ok) return decoded;
  const error = receiptGrantError(decoded.value.payload) ?? receiptTimingError(decoded.value.payload);
  return error ? fail(error) : decoded;
}

function prepareReceipt(compact: string, chain: ChainView, settings: Settings) {
  const decoded = decodeReceiptEnvelope(compact, settings.limits);
  if (!decoded.ok) return decoded;
  const claims = decoded.value.payload;
  const claimedRevision = chain.accepted.find((one) => one.digest === claims.revision_digest);
  const governingDigest = governing(chain, parseTimestamp(claims.occurred_at)!);
  const projection = projectReceipt(claims, chain, governingDigest);
  if (!projection.ok) return projection;
  const admission = profileError(decoded.value.header.alg, claims.protocol_revision, settings);
  if (admission) return fail(admission);
  const { keys, holderKeys, holderMatch, scopeDescriptor } = receiptSigningKeys(
    chain, claimedRevision, claims, governingDigest, decoded.value.header.kid);
  const scope = scopeForKey(scopeDescriptor, decoded.value.header.kid, claims.issuing_party_role, "receipt");
  const facts = factsRecord({
    claims, digest: taggedHash("receipt_content", decoded.value.payloadBytes), envelope_digest: envelopeDigest(compact),
    ...projection.value, holderMatch, optionalExtensions: Object.keys(claims.extensions?.optional || {}).sort(),
    protocol_revision: claims.protocol_revision, alg: decoded.value.header.alg, ...scope,
  });
  const prepared = preparedArtifact(decoded.value, keys, facts, "signature_invalid");
  return prepared.ok ? ok({ ...prepared.value, holderKeys }) : prepared;
}

type SigningCaseContext = { value: DescriptorPredecessor | null | ChainInput | string; kind: "set" | "chain" | "revision" | "descriptor" | "raw" };

const CASE_OPTION_MEMBERS: Record<"limits" | "profile" | "revisions", Record<string, string>> = {
  limits: Object.fromEntries(Object.keys(DEFAULT_LIMITS).map((name) => [name, name])),
  profile: { algorithms: "algorithms", revisions: "revisions" },
  revisions: { min: "min", max: "max" },
};

function mappedCaseOptions(selected: unknown, kind: keyof typeof CASE_OPTION_MEMBERS): Result<AnyRecord> {
  if (!isRecord(selected)) return fail("invalid_type");
  const members = CASE_OPTION_MEMBERS[kind];
  const mapped: AnyRecord = {};
  for (const [name, value] of Object.entries(selected)) {
    if (!Object.hasOwn(members, name)) return fail("invalid_type");
    mapped[members[name]] = value;
  }
  return ok(mapped);
}

function closedCaseOptions(input: AnyRecord): Result<null> {
  const limits = mappedCaseOptions(Object.hasOwn(input, "limits") ? input.limits : {}, "limits");
  if (!limits.ok || !validLimits(limits.value)) return fail("invalid_limits");
  const profile = mappedCaseOptions(Object.hasOwn(input, "profile") ? input.profile : {}, "profile");
  if (!profile.ok) return fail("invalid_profile");
  const range = mappedCaseOptions(Object.hasOwn(profile.value, "revisions") ? profile.value.revisions : {}, "revisions");
  if (!range.ok || !parseProfile(profile.value).ok) return fail("invalid_profile");
  return ok(null);
}

function signingCaseContext(context: any, options: VerificationOptions): Result<SigningCaseContext> {
  if (!isRecord(context)) return ok({ value: context, kind: context === null ? "descriptor" : "raw" });
  if ("set" in context) {
    const set = context.set;
    const members = ["revisions", "acceptances", "descriptors", "terminations"];
    if (!isRecord(set)) return fail("invalid_type");
    return ok({ value: Object.fromEntries(members.map((name) => [name, set?.[name] ?? null])) as ChainInput, kind: "set" });
  }
  if ("chain" in context) {
    if (!exactKeys(context.chain, [...CHAIN_MEMBERS])) return fail("invalid_type");
    const verified = chainWithOptions(context.chain, { limits: options.limits });
    return verified.ok ? ok({ value: context.chain, kind: "chain" }) : fail(verified.code);
  }
  if ("revision_text" in context) {
    const decoded = decodeCharterRevision(context.revision_text);
    return decoded.ok ? ok({ value: context.revision_text, kind: "revision" }) : fail(decoded.code);
  }
  if ("predecessor_compacts" in context) {
    if (!Array.isArray(context.predecessor_compacts)) return fail("invalid_type");
    let previous: DescriptorPredecessor | null = null;
    for (const compact of context.predecessor_compacts) {
      if (typeof compact !== "string") return fail("invalid_type");
      const verified = verifyDescriptor(compact, previous);
      if (!verified.ok) return fail(verified.code);
      previous = verified.facts as DescriptorPredecessor;
    }
    return ok({ value: previous, kind: "descriptor" });
  }
  return ok({ value: context, kind: "raw" });
}

function signingCaseOptions(input: AnyRecord): SigningOptions {
  const limits = input.limits ?? {};
  const selectedProfile = input.profile ?? {};
  const range = selectedProfile.revisions;
  const profile = {
    algorithms: Object.hasOwn(selectedProfile, "algorithms") ? selectedProfile.algorithms : DEFAULT_SETTINGS.profile.algorithms,
    revisions: range ? { min: range.min, max: range.max } : { min: 1, max: DEFAULT_SETTINGS.profile.maxRevision },
  };
  return { algorithm: input.algorithm, limits, profile };
}

function executeArtifactCase(one: Pick<ConformanceCase, "surface" | "input">): CaseResult | null {
  const input = one.input;
  switch (one.surface) {
    case "signing.prepare": {
      const options = signingCaseOptions(input);
      const context = signingCaseContext(input.context, options);
      if (!context.ok) return invalid(context.code);
      const key = strictBase64url(input.public_key);
      if (!key.ok) return invalid(key.code);
      const kind: SigningKind = input.kind === "party_descriptor" ? "descriptor" :
        ["acceptance", "party_replacement", "termination", "receipt"].includes(input.kind) ? input.kind : "unknown";
      const matches = kind === "descriptor" ? context.value.kind === "descriptor" :
        kind === "receipt" ? context.value.kind === "chain" :
        (kind === "acceptance" || kind === "party_replacement" || kind === "termination") && context.value.kind === "set";
      if (kind === "receipt" && context.value.kind === "revision") return invalid("signing_refused");
      const prepared = prepareSigning(kind, input.kid, input.claims, encodeBase64url(key.value), matches ? context.value.value as PreparationContext : {}, options);
      if (!prepared.ok) return invalid(prepared.code);
      return valid({ protected_segment: prepared.plan.input.protectedSegment, payload_segment: prepared.plan.input.payloadSegment, key: prepared.plan.key });
    }
    case "party_descriptor.verify": {
      // A case may name its predecessor history, genesis first; each entry
      // verifies under the full profile against the one before it.
      let predecessor: DescriptorPredecessor | null = null;
      if (input.predecessor_compacts !== undefined && !Array.isArray(input.predecessor_compacts)) return invalid("invalid_type");
      for (const compact of (input.predecessor_compacts ?? []) as string[]) {
        if (typeof compact !== "string") return invalid("invalid_type");
        const verified = verifyDescriptor(compact, predecessor);
        if (!verified.ok) return invalid(verified.code);
        predecessor = verified.facts as DescriptorPredecessor;
      }
      const verified = verifyDescriptor(input.compact, predecessor, { profile: input.profile });
      if (!verified.ok) return invalid(verified.code);
      return valid({ descriptor_digest: verified.facts.descriptor_digest, party_id: verified.facts.party_id, descriptor_number: verified.facts.descriptor_number });
    }
    case "acceptance.verify": {
      // The runner calls the public function, so the corpus checks the code
      // consumers run.
      const verified = verifyAcceptance(input.compact, input.revision_text, input.descriptor_compacts, { profile: input.profile });
      if (!verified.ok) return invalid(verified.code);
      return valid({ acceptance_digest: verified.facts.acceptance_digest, revision_digest: verified.facts.claims.revision_digest, party_descriptor_digest: verified.facts.claims.party_descriptor_digest, descriptor_position: verified.facts.descriptor_position, ...scopeProjection(verified.facts) });
    }
    case "termination.verify": {
      const verified = verifyTermination(input.compact, input.revision_text, input.descriptor_compacts, { profile: input.profile });
      if (!verified.ok) return invalid(verified.code);
      return valid({ termination_digest: verified.facts.termination_digest, governing_revision_digest: verified.facts.claims.governing_revision_digest, party_descriptor_digest: verified.facts.claims.party_descriptor_digest, reason_code: verified.facts.claims.reason_code, descriptor_position: verified.facts.descriptor_position, ...scopeProjection(verified.facts) });
    }
    case "receipt.verify": {
      const bareRevision = Object.hasOwn(input, "revision_text");
      if (!bareRevision) {
        if (!exactKeys(input.chain, [...CHAIN_MEMBERS])) return invalid("invalid_type");
        const context = verifyChain(input.chain, { limits: input.limits });
        if (!context.ok) return invalid(context.code);
      }
      if (bareRevision) {
        const revision = decodeCharterRevision(input.revision_text, { limits: input.limits });
        if (!revision.ok) return invalid(revision.code);
      }
      const verified = verifyReceipt(input.compact, bareRevision ? input.revision_text : input.chain, {
        limits: input.limits, profile: input.profile,
        ...(Object.hasOwn(input, "observed_at") ? { observed_at: input.observed_at } : {}),
      });
      if (!verified.ok) return invalid(verified.code);
      const facts = verified.facts;
      return valid({
        receipt_digest: facts.receipt_digest,
        revision_number: facts.claims.revision_number,
        revision_digest: facts.claims.revision_digest,
        decision: facts.claims.decision,
        outcome: facts.claims.outcome,
        view_fork: facts.view_fork,
        named_revision: facts.named_revision,
        ...(Object.hasOwn(input, "observed_at") ? { issuer_time_ordering: facts.issuer_time_ordering } : {}),
        governing_match: facts.governing_match,
        deployment_digest_matched: facts.deployment_digest_matched,
        optional_extensions_retained: facts.optional_extensions_retained,
        ...scopeProjection(facts),
      });
    }
    case "receipt.decode": {
      const decoded = decodeReceipt(input.compact, { limits: input.limits });
      if (!decoded.ok) return invalid(decoded.code);
      const { claims, digest, envelope_digest } = decoded;
      return valid({ receipt_digest: digest, envelope_digest, revision_digest: claims.revision_digest, outcome: claims.outcome });
    }
    case "receipt.inspect": {
      if (!exactKeys(input.chain, [...CHAIN_MEMBERS])) return invalid("invalid_type");
      const result = inspectReceipt(input.compact, input.chain, input.grant_reference, {
        limits: input.limits, profile: input.profile,
      });
      return result.ok ? valid(result.inspection) : invalid(result.code);
    }
    default:
      return null;
  }
}

function chainCaseOptions(input: AnyRecord): ChainVerificationOptions {
  const expect = isRecord(input.expect) ? Object.fromEntries(
    ["head_digest", "min_revision_number"].filter((name) => Object.hasOwn(input.expect, name))
      .map((name) => [name, input.expect[name]]),
  ) : undefined;
  return expect ? { limits: input.limits, expect } : { limits: input.limits };
}

/** Execute one decoded corpus row. Use loadCorpus to authenticate the corpus. */
export function runConformanceCase(one: Pick<ConformanceCase, "surface" | "input">): CaseResult {
  try {
    if (!isRecord(one) || !isRecord(one.input)) return invalid("invalid_type");
    return executeInputCase(one);
  } catch (_error) {
    return invalid("invalid_type");
  }
}

function isIntegerToken(value: unknown): value is number | bigint {
  return typeof value === "bigint" || (typeof value === "number" && Number.isInteger(value));
}

function caseKindMatches(input: AnyRecord): boolean {
  const value = input.value;
  switch (input.kind) {
    case "integer": return isIntegerToken(value);
    case "float": return value instanceof Number || (typeof value === "number" && !Number.isInteger(value));
    case "string": return typeof value === "string";
    case "boolean": return typeof value === "boolean";
    case "null": return value === null;
    case "array": return Array.isArray(value);
    case "object": return isRecord(value);
    default: return false;
  }
}

function canonicalInteger(value: number | bigint): CaseResult {
  const integer = BigInt(value);
  return integer > MAXIMUM_SAFE_INTEGER || integer < -MAXIMUM_SAFE_INTEGER ? invalid("integer_magnitude") :
    valid({ text: integer.toString() });
}

function executeCanonicalCase(input: AnyRecord): CaseResult {
  if (Object.hasOwn(input, "text")) {
    const decoded = decodeJsonText(input.text);
    if (!decoded.ok) return invalid(decoded.code);
    return canonical(decoded.value) === input.text ? valid({ text: input.text }) : invalid("non_canonical_bytes");
  }
  if (input.tag === "integer") {
    if (typeof input.text_value !== "string" || !/^[+-]?[0-9]+$/.test(input.text_value)) return invalid("invalid_type");
    return canonicalInteger(BigInt(input.text_value));
  }
  if (input.tag === "string_codepoint") {
    if (typeof input.value !== "string" || !/^[+-]?[0-9a-fA-F]+$/.test(input.value)) return invalid("invalid_type");
    const point = Number.parseInt(input.value, 16);
    if (point < 0 || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) return invalid("invalid_type");
    const text = JSON.stringify(String.fromCodePoint(point));
    const decoded = decodeJsonText(text);
    return decoded.ok ? valid({ text }) : invalid(decoded.code);
  }
  if (input.tag === "object" && Array.isArray(input.members)) {
    const pairs = input.members;
    if (!pairs.every((pair: any) => Array.isArray(pair) && pair.length === 2 && typeof pair[0] === "string" &&
      isRecord(pair[1]) && pair[1].tag === "integer" && isIntegerToken(pair[1].value))) return invalid("invalid_type");
    const names = pairs.map(([name]: [string, unknown]) => name);
    if (new Set(names).size !== names.length) return invalid("duplicate_member");
    for (const [name, item] of pairs) {
      const encodedName = decodeJsonText(JSON.stringify(name));
      if (!encodedName.ok) return invalid(encodedName.code);
      const encoded = canonicalInteger(item.value);
      if (encoded.status === "invalid") return encoded;
    }
    return valid({ text: canonical(Object.fromEntries(pairs.map(([name, item]: any) => [name, Number(item.value)]))) });
  }
  return invalid("invalid_type");
}

function executeDigestCase(input: AnyRecord): CaseResult {
  const domain = input.domain ?? "charter_revision_content";
  if (typeof domain !== "string" || !Object.hasOwn(SEPARATORS, domain) || domain === "signature_registry" || domain === "compact_envelope") return invalid("invalid_type");
  if (!Object.hasOwn(input, "bytes_base64url")) return invalid("invalid_type");
  const bytes = strictBase64url(input.bytes_base64url);
  if (!bytes.ok) return invalid(bytes.code);
  if (!Object.hasOwn(input, "tagged")) return valid({ algorithm: "sha-256" });
  if (typeof input.tagged !== "string") return invalid("invalid_type");
  const separator = input.tagged.indexOf(":");
  if (separator < 0) return invalid("digest_encoding_invalid");
  if (input.tagged.slice(0, separator) !== "sha-256") return invalid("digest_algorithm_unsupported");
  const declared = strictBase64url(input.tagged.slice(separator + 1));
  if (!declared.ok || declared.value.length !== 32) return invalid("digest_encoding_invalid");
  return input.tagged === taggedHash(domain as Domain, bytes.value) ? valid({}) : invalid("digest_mismatch");
}

function executeInputCase(one: Pick<ConformanceCase, "surface" | "input">): CaseResult {
  const options = closedCaseOptions(one.input);
  if (!options.ok) return invalid(options.code);
  if (Object.hasOwn(one.input, "kind") && Object.hasOwn(one.input, "value") && !caseKindMatches(one.input)) return invalid("invalid_type");
  const artifact = executeArtifactCase(one);
  if (artifact) return artifact;
  const input = one.input;
  switch (one.surface) {
    case "base64url.decode":
      return project(strictBase64url(input.text), (bytes) => ({ bytes_base64url: bytes.toString("base64url") }));
    case "json.decode": {
      if ("text" in input) return project(decodeJsonText(input.text, input.limits), jsonProjection);
      if (!("bytes_base64url" in input)) return invalid("invalid_type");
      const bytes = strictBase64url(input.bytes_base64url);
      if (!bytes.ok) return invalid(bytes.code);
      return project(decodeJsonBytes(bytes.value, { ...DEFAULT_LIMITS, ...input.limits }), jsonProjection);
    }
    case "canonicalization.encode":
      return executeCanonicalCase(input);
    case "digest.hash":
      return executeDigestCase(input);
    case "schema.validate": {
      const members = input.members;
      if (!isRecord(members)) return invalid("invalid_type");
      if (Object.keys(members).some((key) => key !== "name")) return invalid("unknown_member");
      if (!("name" in members)) return invalid("missing_required");
      if (typeof members.name !== "string") return invalid("invalid_type");
      if (!/^[a-z]+$/.test(members.name)) return invalid("constraint_violation");
      if (Buffer.byteLength(members.name) < 2 || Buffer.byteLength(members.name) > 4) return invalid("cardinality_violation");
      return valid({ members });
    }

    case "descriptor_publication.verify": {
      const result = verifyDescriptorPublication(input.text, {
        limits: input.limits, profile: input.profile,
        ...(Object.hasOwn(input, "party_id") ? { party_id: input.party_id } : {}),
        ...(Object.hasOwn(input, "descriptor_checkpoint") ? { descriptor_checkpoint: input.descriptor_checkpoint } : {}),
      });
      if (!result.ok) return invalid(result.code);
      const { publication_digest, party_id, current_descriptor_digest, next_descriptor_digest, commitment_status } = result.facts;
      return valid({ publication_digest, party_id, current_descriptor_digest, next_descriptor_digest, commitment_status });
    }
    case "descriptor_chain.verify": {
      const options = Object.hasOwn(input, "descriptor_checkpoint") ? { descriptor_checkpoint: input.descriptor_checkpoint } : {};
      const chain = verifyDescriptorChain(input.compacts, options);
      if (!chain.ok) return invalid(chain.code);
      const { topology, positions, siblingDescriptors, fork_point, branches } = chain.facts;
      return valid({ topology, positions, sibling_descriptors: siblingDescriptors, ...(fork_point ? { fork_point, branches } : {}) });
    }
    case "charter_revision.decode": {
      const decoded = decodeCharterRevision(input.text);
      if (!decoded.ok) return invalid(decoded.code);
      const { abp_bindings: bindings, revision_number, precedence_declaration } = decoded.revision;
      const binding = bindings[0];
      return valid({ revision_digest: decoded.digest, revision_number, precedence_declaration,
        abp_binding: binding ? { blueprint_id: binding.blueprint_id, release_number: binding.release_number, content_digest: binding.content_digest, deployment_digest: binding.deployment_digest } : null });
    }

    case "acceptance.equivocation": {
      const chain = verifyDescriptorChain(input.descriptor_compacts);
      if (!chain.ok || !Array.isArray(input.signed_revisions) || input.signed_revisions.length !== 2) {
        return invalid("acceptance_equivocation_invalid");
      }
      const facts = input.signed_revisions.map((signed) => {
        return verifyAcceptance(signed.compact, signed.revision_text, input.descriptor_compacts);
      });
      if (facts.length !== 2 || facts.some((oneFact) => !oneFact.ok)) return invalid("acceptance_equivocation_invalid");
      const [left, right] = facts.map((oneFact: any) => oneFact.facts.claims);
      const pairable = left.charter_id === right.charter_id && left.revision_number === right.revision_number &&
        left.party_descriptor_digest === right.party_descriptor_digest && left.party_role === right.party_role &&
        left.revision_digest !== right.revision_digest;
      if (!pairable) return invalid("acceptance_equivocation_invalid");
      return valid({ kind: "acceptance_equivocation", revision_number: (facts[0] as any).facts.claims.revision_number, revision_digests: facts.map((oneFact: any) => oneFact.facts.claims.revision_digest).sort(), winner: null });
    }

    case "chain.verify": {
      const chain = verifyChain(input, chainCaseOptions(input));
      if (!chain.ok) return invalid(chain.code);
      const { charterId, topology, acceptedDigests, supersededDigests } = chain.facts;
      return valid({ charter_id: charterId, topology, accepted_revision_digests: acceptedDigests, superseded_revision_digests: supersededDigests });
    }
    case "chain.verify_profile": {
      const profile = parseProfile(input.profile);
      if (!profile.ok) return invalid(profile.code);
      const chain = verifyChain(input, { profile: input.profile });
      if (!chain.ok) return invalid(chain.code);
      return valid({ charter_id: chain.facts.charterId, topology: chain.facts.topology });
    }
    case "governing_revision": {
      const options = chainCaseOptions(input);
      const chain = verifyChain(input, options);
      if (!chain.ok) return invalid(chain.code);
      if (!Array.isArray(input.queries)) return invalid("invalid_type");
      const revisions = [];
      for (const query of input.queries) {
        if (!isRecord(query) || typeof query.at !== "string") return invalid("invalid_type");
        const selected = governingRevision(input, query.at, options);
        // The view is valid and the query is text; invalid_type here identifies
        // the timestamp grammar failure in the corpus vocabulary.
        if (!selected.ok) return invalid(selected.code === "invalid_type" ? "timestamp_invalid" : selected.code);
        revisions.push(selected.governing);
      }
      return valid({ governing_revisions: revisions });
    }

    default:
      return invalid("invalid_type");
  }
}

function corpusDigest(index: Record<string, unknown>): string {
  const without = { ...index };
  delete without.corpus_digest;
  return taggedHash("corpus_index", Buffer.from(canonical(without as unknown as CanonicalValue)));
}

function readCaseJson(text: string): any {
  return JSON.parse(text, (_key, value, context?: { source?: string }) =>
    typeof value !== "number" || !context?.source ? value : /[.eE]/.test(context.source) ? new Number(value) :
      Number.isSafeInteger(value) ? value : BigInt(context.source));
}

function encodeCaseJson(value: CanonicalValue | bigint): string {
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Number) {
    const text = canonical(value);
    return /^-?[0-9]+$/.test(text) ? `${text}.0` : text;
  }
  if (Array.isArray(value)) return `[${value.map(encodeCaseJson).join(",")}]`;
  if (isRecord(value)) {
    return `{${Object.keys(value).sort().map((key) => `${canonical(key)}:${encodeCaseJson(value[key])}`).join(",")}}`;
  }
  return canonical(value);
}

export function readCaseFile(bytes: Buffer): any {
  const text = bytes.toString("utf8");
  const file = readCaseJson(text);
  if (!exactKeys(file, ["cases", "format"]) || file.format !== CASE_FORMAT || !Array.isArray(file.cases)) {
    throw new Error("case file");
  }
  const compact = encodeCaseJson(file);
  if (Buffer.from(compact).equals(bytes)) return file;

  const cases = file.cases.length === 0 ? "[]" : `[\n${file.cases.map(encodeCaseJson).join(",\n")}\n]`;
  const lined = `{"cases":${cases},"format":${canonical(CASE_FORMAT)}}\n`;
  if (text.replaceAll("\n", "") !== compact || !Buffer.from(lined).equals(bytes)) throw new Error("case file");
  return file;
}

export function loadCorpus(root: string): LoadedCorpus {
  const observedEntries = walk(root);
  if (observedEntries.length === 0 || observedEntries.length > MAXIMUM_CORPUS_FILES ||
      observedEntries.reduce((total, entry) => total + entry.size, 0) > MAXIMUM_CORPUS_BYTES) {
    throw new Error("corpus filesystem bounds");
  }
  const observedSizes = new Map(observedEntries.map((entry) => [entry.path, entry.size]));
  const indexBytes = readFileSync(join(root, "index.json"));
  if (indexBytes.length !== observedSizes.get("index.json")) throw new Error("index changed during read");
  const index = JSON.parse(indexBytes.toString("utf8"));
  if (canonical(index as CanonicalValue) !== indexBytes.toString("utf8")) throw new Error("non-canonical index");
  if (!exactKeys(index, ["applicability", "corpus_digest", "files", "format", "registry_digest", "total_cases"])) throw new Error("index shape");
  if (index.format !== INDEX_FORMAT || index.corpus_digest !== corpusDigest(index)) throw new Error("index identity");
  if (index.registry_digest !== CERTIFIED_REGISTRY_DIGEST) throw new Error("registry identity");
  if (rawHash(indexBytes) !== CERTIFIED_INDEX_SHA256_BASE64URL) throw new Error("uncertified index");
  const expectedFiles = ["index.json", ...index.files.map((entry: any) => entry.path)].sort();
  if (canonical(observedEntries.map((entry: CorpusEntry) => entry.path).sort() as unknown as CanonicalValue) !== canonical(expectedFiles as unknown as CanonicalValue)) throw new Error("file set");
  const cases = [];
  for (const entry of index.files) {
    const bytes = readFileSync(join(root, entry.path));
    if (bytes.length !== observedSizes.get(entry.path)) throw new Error("case file changed during read");
    if (rawHash(bytes) !== String(entry.sha256_base64url)) throw new Error("file hash");
    const file = readCaseFile(bytes);
    if (file.cases.length !== entry.cases) throw new Error("case file");
    cases.push(...file.cases);
  }
  if (cases.length !== index.total_cases || cases.length === 0) throw new Error("case count");
  const ids = new Set();
  const observed = new Map();
  for (const one of cases) {
    if (ids.has(one.id) || !SURFACES.includes(one.surface) || !CLASSES.includes(one.class)) throw new Error("case shape");
    ids.add(one.id);
    const key = `${one.surface}\0${one.class}`;
    observed.set(key, (observed.get(key) || 0) + 1);
  }
  if (!exactKeys(index.applicability, SURFACES)) throw new Error("applicability surface set");
  for (const surface of SURFACES) {
    if (!exactKeys(index.applicability[surface], CLASSES)) throw new Error("applicability classes");
    for (const oneClass of CLASSES) {
      const count = observed.get(`${surface}\0${oneClass}`) || 0;
      const applicability: Record<string, any> = index.applicability;
      const cell = applicability[surface][oneClass];
      if ((REQUIRED as Record<string, string[]>)[surface].includes(oneClass)) {
        if (cell !== count || count < 1) throw new Error("required cell");
      } else if (!exactKeys(cell, ["n_a"]) || cell.n_a === "" || count !== 0) throw new Error("not-applicable cell");
    }
  }
  return { index, indexBytes, cases };
}

export function reportFor(root: string): ReportOutput {
  const corpus = loadCorpus(root);
  const results = corpus.cases.map((one) => {
    const actual = runConformanceCase(one);
    if (actual.status === "invalid" && actual.error_code === "algorithm_unsupported_on_substrate") throw new Error("algorithm_unsupported_on_substrate: corpus verification unavailable");
    return { id: one.id, surface: one.surface, agree: canonical(actual as unknown as CanonicalValue) === canonical(one.expect as unknown as CanonicalValue), expected: one.expect, actual };
  });
  const agreed = results.filter((one) => one.agree).length;
  const total = results.length;
  const agreement = agreed === total && total > 0;
  const report = {
    format: REPORT_FORMAT,
    agreement,
    exit_status: agreement ? 0 : 1,
    total,
    agreed,
    disagreed: total - agreed,
    corpus_digest: corpus.index.corpus_digest,
    registry_digest: corpus.index.registry_digest,
    index_sha256_base64url: rawHash(corpus.indexBytes),
    results,
  };
  return { bytes: `${canonical(report as unknown as CanonicalValue)}\n`, exitStatus: report.exit_status };
}

export function selfChecks(): void {
  const vectors = [
    [Buffer.from(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    [Buffer.from("d3", "hex"), "28969cdfa74a12c82f3bad960b0b000aca2ac329deea5c2328ebc6f2ba9802c1"],
    [Buffer.from("b4190e", "hex"), "dff2e73091f6c05e528896c4c831b9448653dc2ff043528f6769437bc7b975c2"],
  ];
  for (const [message, expected] of vectors) {
    if (createHash("sha256").update(message).digest("hex") !== expected) throw new Error("SHA-256 KAT failed");
  }
  if (canonical({ b: 1, a: 2 }) !== "{\"a\":2,\"b\":1}") throw new Error("canonical ordering failed");
  const strictPadded = strictBase64url("AQ==");
  if (strictPadded.ok || strictPadded.code !== "base64url_padded") throw new Error("base64url strictness failed");

  const acceptedRevision: RevisionRecord = {
    bytes: Buffer.alloc(0),
    digest: "known-revision",
    value: {
      abp_bindings: [{ party_role: "agent", deployment_digest: "known-deployment" }],
      charter_id: "known-charter",
      effective_from: "2026-01-01T00:00:00Z",
      parties: [
        { role: "issuer", party_descriptor_digest: "issuer-descriptor" },
        { role: "agent", party_descriptor_digest: "agent-descriptor" },
      ],
      revision_number: 2,
    },
  };
  const projectionChain: ChainView = {
    revisions: [acceptedRevision],
    acceptances: [],
    terminations: [],
    accepted: [acceptedRevision],
    acceptedDigests: [acceptedRevision.digest],
    signedDigests: [acceptedRevision.digest],
    topology: "linear",
    descriptor_topology: "linear",
    assignmentStatuses: {},
    descriptors: {
      descriptors: [
        { digest: "issuer-descriptor", payload: { verification_keys: [{ key_id: "issuer", public_key: "issuer-key", algorithm: "Ed25519", status: "active" }] } },
        { digest: "agent-descriptor", payload: { verification_keys: [{ key_id: "agent", public_key: "agent-key" }] } },
      ],
    },
    supersededDigests: [],
    charterId: "known-charter",
  };
  const knownClaims = {
    charter_id: "known-charter",
    revision_digest: "known-revision",
    revision_number: 2,
    issuing_party_role: "issuer",
    agent_party_role: "agent",
    deployment_digest: "known-deployment",
  };
  const knownProjection = projectReceipt(knownClaims, projectionChain, "contested");
  if (!knownProjection.ok || knownProjection.value.viewFork !== "none" || knownProjection.value.namedRevision !== "accepted" ||
      knownProjection.value.governingMatch !== "undetermined" || !knownProjection.value.deploymentMatched) {
    throw new Error("known receipt projection drifted");
  }
  const unknownProjection = projectReceipt(
    { ...knownClaims, revision_digest: "unknown-revision", revision_number: 2 },
    projectionChain,
    "known-revision",
  );
  if (!unknownProjection.ok || unknownProjection.value.viewFork !== "none" || unknownProjection.value.namedRevision !== "absent_at_or_below_head" || unknownProjection.value.deploymentMatched) {
    throw new Error("unknown receipt projection drifted");
  }
  const futureProjection = projectReceipt(
    { ...knownClaims, revision_digest: "future-revision", revision_number: 3 },
    projectionChain,
    "known-revision",
  );
  if (!futureProjection.ok || futureProjection.value.namedRevision !== "absent_above_head") {
    throw new Error("future receipt projection drifted");
  }
  if (projectReceipt({ ...knownClaims, deployment_digest: "wrong" }, projectionChain, "known-revision").ok) {
    throw new Error("recognized receipt claim validation drifted");
  }
  const { keys: issuerKeys } = receiptSigningKeys(projectionChain, acceptedRevision, knownClaims, "known-revision", "issuer");
  if (issuerKeys.length !== 1 || issuerKeys[0].public_key !== "issuer-key") {
    throw new Error("receipt issuer-key selection drifted");
  }
  if (jsonWithinLimits({ nested: [["xx"]] }, Buffer.from('{"nested":[["xx"]]}'), { max_depth: 2 }).ok) {
    throw new Error("JSON depth limit drifted");
  }
  if (jsonWithinLimits({ a: 1, b: 2 }, Buffer.from('{"a":1,"b":2}'), { max_object_members: 1 }).ok ||
      jsonWithinLimits([1, 2], Buffer.from("[1,2]"), { max_array_items: 1 }).ok ||
      jsonWithinLimits("é", Buffer.from('"é"'), { max_string_bytes: 1 }).ok) {
    throw new Error("JSON structural limit drifted");
  }
  if (criticalRevisionProfile("com.example/pricing-indexed") === null ||
      criticalRevisionProfile("com.example/retired-profile") !== null) {
    throw new Error("critical extension registry drifted");
  }
  if (extensionRegistryDigest() !== CERTIFIED_REGISTRY_DIGEST) {
    throw new Error("compiled extension registry identity drifted");
  }

  // Parity invariants against the reference implementation.
  const floatDecoded = decodeJsonText('{"a":0.0,"b":2e0,"c":5}');
  if (!floatDecoded.ok) throw new Error("float decode drifted");
  const projected = jsonProjection(floatDecoded.value) as Extract<Projection, { tag: "object" }>;
  const member = (name: any) => projected.members.find(([key]: any) => key === name)?.[1].tag;
  if (!floatDecoded.ok || member("a") !== "float" || member("b") !== "float" || member("c") !== "integer") {
    throw new Error("number tagging drifted");
  }
  if (decodeJsonBytes(Buffer.from('"\\ufdd0"')).ok || decodeJsonBytes(Buffer.from('"\\uffff"')).ok) {
    throw new Error("I-JSON noncharacter rejection drifted");
  }
  if (parseTimestamp("2026-06-30T23:59:60Z") === null || parseTimestamp("2024-03-31T23:59:60Z") !== null) {
    throw new Error("leap-second window drifted");
  }
  if (parseTimestamp("2026-02-30T00:00:00Z") !== null || parseTimestamp("0000-01-01T00:00:00Z") === null || parseTimestamp("0000-02-29T00:00:00Z") === null) {
    throw new Error("calendar validation drifted");
  }
  const halfMs = parseTimestamp("2026-01-01T00:00:00.0005Z");
  const whole = parseTimestamp("2026-01-01T00:00:00Z");
  if (!halfMs || !whole || compareTimestamps(halfMs, whole) <= 0) {
    throw new Error("sub-millisecond fraction comparison drifted");
  }
  const halfSecond = parseTimestamp("2026-01-01T00:00:00.5Z");
  const halfSecondPadded = parseTimestamp("2026-01-01T00:00:00.500Z");
  if (halfSecond === null || halfSecondPadded === null || compareTimestamps(halfSecond, halfSecondPadded) !== 0) {
    throw new Error("fraction padding drifted");
  }
  if (LIMIT_MAXIMUMS.max_bytes !== 16_777_216 || LIMIT_MAXIMUMS.max_artifact_set_items !== 4_096) {
    throw new Error("compiled limit maximums drifted");
  }
}

// ---------------------------------------------------------------------------
// Artifact-level verification API (added 0.2.0)
//
// The corpus surface above proves this implementation against certified
// expectations; the functions below expose the same verification over ONE
// caller-supplied artifact (or a small caller-supplied view), so layered
// tools — holder-side signers above all — reuse exactly one verification
// implementation instead of forking one. CAP never authorizes: every result
// is structural evidence, never permission.
// ---------------------------------------------------------------------------

export type AlgRow = { name: string; issuance: "emit" | "verify_only"; minProtocolRevision: number; keyAlgorithm: string; publicKeyBytes: number; signatureBytes: number };
export type VerifyResult = { ok: true; facts: AnyRecord } | { ok: false; code: string };

export function algorithmRegistry(): AlgRow[] {
  return ALG_ROWS.map((row) => ({ ...row }));
}

export function emissions(): Record<string, number> {
  return Object.fromEntries(ALG_ROWS.filter((row) => row.issuance === "emit").map((row) => [row.name, row.minProtocolRevision]));
}

export function encodeBase64url(bytes: Buffer): string {
  return copyBytes(bytes).toString("base64url");
}

export function taggedDigest(domain: string, bytes: Buffer): string {
  return taggedHash(domain as Domain, copyBytes(bytes));
}

export function defaultEmissionName(): string {
  return "Ed25519";
}

// Framing-level decode: canonical protected header and payload, registry
// binding, per-row signature length — everything about an artifact except
// its cryptographic verification. Holder-side producers use this as the
// provisional check on a zero-signature framing before any key is touched.
export function decodeArtifact(compact: string): VerifyResult {
  const decoded = decodeJws(compact);
  if (!decoded.ok) return { ok: false, code: decoded.code };
  const { header, payload } = decoded.value;
  if (payload.protocol_revision === 9) {
    const error = descriptorClaimsError(payload);
    if (error) return fail(error);
    const possession = verifyPossession(payload, descriptorContentDigest(decoded.value), DEFAULT_SETTINGS.profile);
    if (!possession.ok) return possession;
  }
  return { ok: true, facts: factsRecord({ alg: header.alg, kid: header.kid, typ: header.typ, payload, envelope_digest: envelopeDigest(compact), protocol_revision: payload.protocol_revision }, ["signature"]) };
}

// Strict signature verification over exact bytes with a base64url public
// key under the registry row for `alg` — the wrong-key guard primitive.
const uint8ArrayTag = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), Symbol.toStringTag)!.get!;

function isUint8Array(value: unknown): value is Uint8Array {
  return ArrayBuffer.isView(value) && uint8ArrayTag.call(value) === "Uint8Array";
}

type CopyMode = "input" | "json" | "verification_json";
const CHAIN_MEMBERS = ["revisions", "acceptances", "descriptors", "terminations"] as const;
const PREDECESSOR_MEMBERS = ["lineage", "descriptor_digest", "digest"] as const;
const FRAMING_MEMBERS = ["alg", "protectedSegment", "payloadSegment", "message"] as const;
const ARTIFACT_LIST_MEMBERS = new Set<string>([...CHAIN_MEMBERS, "lineage"]);
const COPY_LIMIT = Symbol();
const COPY_CYCLE = Symbol();
const typedArrayByteLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "byteLength")!.get!;

function copyBytes(bytes: Uint8Array): Buffer {
  const plain = Buffer.alloc(typedArrayByteLength.call(bytes));
  plain.set(bytes);
  return plain;
}

function boundedMemberNames(value: object, maximum: number): string[] {
  const names: string[] = [];
  for (const name in value) {
    if (!Object.hasOwn(value, name)) continue;
    if (names.length >= maximum) throw COPY_LIMIT;
    names.push(name);
  }
  return names;
}

function copyInput(input: unknown, limits: Limits, mode: CopyMode, members?: readonly string[]): Result<any> {
  type Frame = { source: any; target: any; keys: string[] | null; length: number; index: number; depth: number; artifacts: boolean };
  const frames: Frame[] = [];
  const active = new Set<object>();
  const json = mode !== "input";
  let bytes = 0;
  const maxBytes = json ? limits.max_bytes : limits.max_artifact_set_bytes + limits.max_bytes;
  let artifactBytes = 0;
  function count(size: number) {
    bytes += size;
    if (bytes > maxBytes) throw COPY_LIMIT;
  }
  function copy(value: any, depth: number, artifacts = false, selectedMembers?: readonly string[]): any {
    if (typeof value === "string") {
      const size = Buffer.byteLength(value);
      if (json && size > limits.max_string_bytes) throw COPY_LIMIT;
      count(json ? Buffer.byteLength(JSON.stringify(value)) : size);
      return value;
    }
    if (value === null || typeof value !== "object") {
      if (json) count(["number", "boolean"].includes(typeof value) || value === null ? JSON.stringify(value).length : 5);
      return value;
    }
    if (ArrayBuffer.isView(value) && !isUint8Array(value)) throw new TypeError();
    if (isUint8Array(value)) {
      const length = typedArrayByteLength.call(value);
      if (length > limits.max_bytes) throw COPY_LIMIT;
      count(length);
      return copyBytes(value);
    }
    if (value instanceof Number) {
      const number = Number.prototype.valueOf.call(value);
      count(JSON.stringify(number).length);
      return new Number(number);
    }
    if (mode === "input" && !Array.isArray(value) && !selectedMembers) throw new TypeError();
    if (active.has(value)) throw COPY_CYCLE;
    if (depth + 1 > (json ? limits.max_depth : LIMIT_MAXIMUMS.max_depth)) throw COPY_LIMIT;
    const array = Array.isArray(value);
    const length = array ? value.length : 0;
    if (array && (!Number.isInteger(length) || length < 0 || length > 0xffff_ffff)) throw new TypeError();
    if (array && length > (json ? limits.max_array_items : limits.max_artifact_set_items)) throw COPY_LIMIT;
    if (json) count(2);
    const keys = array ? null : selectedMembers ? selectedMembers.filter((name) =>
      Object.prototype.propertyIsEnumerable.call(value, name)) : boundedMemberNames(value, limits.max_object_members);
    const target = array ? [] : Object.create(null);
    active.add(value);
    frames.push({ source: value, target, keys, length: array ? length : keys!.length, index: 0, depth: depth + 1, artifacts });
    const order = JSON_MEMBER_ORDER.get(value);
    if (order) JSON_MEMBER_ORDER.set(target, [...order]);
    return target;
  }
  try {
    if (mode === "input" && (input === null || typeof input !== "object")) return ok(input);
    if (mode === "input" && members === CHAIN_MEMBERS && isRecord(input)) {
      return copyChainArtifacts(input, limits);
    }
    const result = copy(input, 0, mode === "input" && Array.isArray(input), members);
    while (frames.length) {
      const frame = frames[frames.length - 1];
      if (frame.index === frame.length) {
        active.delete(frame.source);
        frames.pop();
        continue;
      }
      const index = frame.index++;
      const key = frame.keys ? frame.keys[index] : String(index);
      if (json && index) count(1);
      if (json && frame.keys) {
        const size = Buffer.byteLength(key);
        if (json && size > limits.max_string_bytes) throw COPY_LIMIT;
        count(Buffer.byteLength(JSON.stringify(key)) + 1);
      }
      const value = frame.source[key];
      if (frame.artifacts && typeof value === "string") {
        artifactBytes += Buffer.byteLength(value);
        if (artifactBytes > limits.max_artifact_set_bytes) throw COPY_LIMIT;
      }
      const nestedMembers = mode === "input" ? key === "limits" ? Object.keys(DEFAULT_LIMITS) :
        key === "expect" ? ["head_digest", "min_revision_number"] : key === "profile" ? ["algorithms", "revisions"] : key === "revisions" && !Array.isArray(value) ? ["min", "max"] : undefined : undefined;
      frame.target[key] = copy(value, frame.depth, mode === "input" && ARTIFACT_LIST_MEMBERS.has(key), nestedMembers);
    }
    return ok(result);
  } catch (error) {
    if (error === COPY_LIMIT) return fail(mode === "json" ? "signing_input_invalid" : "limit_exceeded");
    if (error === COPY_CYCLE && mode === "json") return fail("signing_input_invalid");
    return fail("invalid_type");
  }
}

function plainInputs<T extends unknown[]>(...inputs: T): Result<T> {
  const copies: unknown[] = [];
  for (const input of inputs) {
    const copied = copyInput(input, DEFAULT_LIMITS, "input");
    if (!copied.ok) return copied;
    copies.push(copied.value);
  }
  return ok(copies as T);
}

function readOptionMembers(value: any, names: string[], nested: Record<string, (value: any) => any> = {}): any {
  if (!isRecord(value)) return value;
  const record = Object.create(null);
  for (const name of boundedMemberNames(value, LIMIT_MAXIMUMS.max_object_members)) {
    if (!names.includes(name)) record[name] = null;
  }
  for (const name of names) {
    const member = value[name];
    if (member !== undefined || name in value) record[name] = nested[name] ? nested[name](member) : member;
  }
  return record;
}

function predecessorCopyLimits(limits: Limits): Limits {
  return { ...limits, max_artifact_set_items: LIMIT_MAXIMUMS.max_artifact_set_items, max_artifact_set_bytes: LIMIT_MAXIMUMS.max_artifact_set_bytes };
}

function retainedInput(value: unknown, members: readonly string[]): Result<unknown> {
  if (!isRecord(value)) return ok(value);
  const retained = Object.create(null);
  for (const name of members) {
    if (Object.prototype.propertyIsEnumerable.call(value, name)) retained[name] = value[name];
  }
  return ok(retained);
}

function copyChainArtifacts(input: AnyRecord, limits: Limits): Result<ChainInput> {
  const lists: unknown[] = CHAIN_MEMBERS.map((name) => input[name]);
  if (!lists.every(Array.isArray)) return fail("invalid_type");
  const copied: ChainInput = { revisions: [], acceptances: [], descriptors: [], terminations: [] };
  let remainingBytes = limits.max_artifact_set_bytes;
  for (const [index, name] of CHAIN_MEMBERS.entries()) {
    const bounded = boundArtifactList(lists[index], limits, remainingBytes, copied[name]);
    if (!bounded.ok) return bounded;
    remainingBytes = bounded.value;
  }
  return ok(copied);
}

function boundArtifactList(list: unknown[], limits: Limits, remainingBytes: number, copy?: string[]): Result<number> {
  const length = list.length;
  if (!Number.isInteger(length) || length < 0 || length > 0xffff_ffff) return fail("invalid_type");
  // Reject an oversized proxy-reported length before reading any elements.
  // For actual arrays, the first invalid element can precede the item bound.
  if (length > LIMIT_MAXIMUMS.max_artifact_set_items &&
      length !== Object.getOwnPropertyDescriptor(list, "length")?.value) return fail("limit_exceeded");
  for (let item = 0; item < length; item++) {
    if (item >= limits.max_artifact_set_items) return fail("limit_exceeded");
    const text = list[item];
    if (typeof text !== "string") return fail("invalid_type");
    if (remainingBytes >= 0) {
      remainingBytes -= text.length > remainingBytes ? text.length : Buffer.byteLength(text);
      if (remainingBytes >= 0) copy?.push(text);
    }
  }
  return remainingBytes < 0 ? fail("limit_exceeded") : ok(remainingBytes);
}

function plainVerificationInputs<const T extends unknown[]>(options: VerifierOptions | SigningOptions, inputs: T, jsonIndex = -1, predecessorIndex = -1, inputMembers: Record<number, readonly string[]> = {}): Result<[...T, SigningOptions & VerifierOptions]> {
  try {
    const selected = readOptionMembers(options, ["limits", "profile", "algorithm", "expect", "descriptor_checkpoint", "party_id", "observed_at"], {
      expect: (value) => readOptionMembers(value, ["head_digest", "min_revision_number"]),
      limits: (value) => readOptionMembers(value, Object.keys(DEFAULT_LIMITS)),
      profile: (value) => readOptionMembers(value, ["algorithms", "revisions"], {
        revisions: (range) => readOptionMembers(range, ["min", "max"]),
      }),
    });
    const settings = resolveOptions(selected);
    if (!settings.ok) return settings;
    if (isRecord(selected.expect) && Object.keys(selected.expect).some((key) => !["head_digest", "min_revision_number"].includes(key))) return fail("invalid_type");
    if (selected?.profile?.algorithms !== undefined) {
      selected.profile.algorithms = settings.value.profile.algorithms;
    }
    const copiedOptions = copyInput(selected, { ...MAXIMUM_LIMITS, max_artifact_set_bytes: MAXIMUM_LIMITS.max_bytes }, "input", ["limits", "profile", "algorithm", "expect", "descriptor_checkpoint", "party_id", "observed_at"]);
    if (!copiedOptions.ok) return copiedOptions;
    for (const [index, members] of Object.entries(inputMembers)) {
      const retained = retainedInput(inputs[Number(index)], members);
      if (!retained.ok) return retained;
      inputs[Number(index)] = retained.value;
    }
    const copies: unknown[] = [];
    for (let i = 0; i < inputs.length; i++) {
      const copied = copyInput(inputs[i], i === predecessorIndex ? predecessorCopyLimits(settings.value.limits) : settings.value.limits, i === jsonIndex ? "json" : "input", i === predecessorIndex ? PREDECESSOR_MEMBERS : inputMembers[i]);
      if (!copied.ok) return copied;
      copies.push(copied.value);
    }
    return ok([...copies, copiedOptions.value] as [...T, SigningOptions & VerifierOptions]);
  } catch (_error) {
    return fail("invalid_type");
  }
}

export function verifySignature(message: Uint8Array, signature: Uint8Array, publicKeyBase64url: string, alg: string, options: VerificationOptions = {}): boolean {
  const plain = plainVerificationInputs(options, [message, signature, publicKeyBase64url, alg]);
  if (!plain.ok) return false;
  [message, signature, publicKeyBase64url, alg, options] = plain.value;
  if (!isUint8Array(message) || !isUint8Array(signature) || typeof publicKeyBase64url !== "string" || typeof alg !== "string") return false;
  const settings = resolveOptions(options);
  if (!settings.ok || !settings.value.profile.algorithms.includes(alg) || message.length > settings.value.limits.max_bytes) return false;
  const row = ALG_ROWS.find((one) => one.name === alg);
  if (!row) return false;
  return validPublicKey(publicKeyBase64url, row) && verifyRawSignature(Buffer.from(message), Buffer.from(signature), publicKeyBase64url, row).ok;
}

export type DescriptorPredecessor = { digest?: string; descriptor_digest?: string; claims?: AnyRecord | null; lineage?: string[] };

const PREDECESSOR_PASS_THROUGH = new Set(["algorithm_outside_profile", "revision_outside_profile", "algorithm_unsupported_on_substrate"]);

function reverifyPredecessor(supplied: DescriptorPredecessor | null, settings: Settings): Result<{ digest: string; payload: AnyRecord; lineage?: string[] } | null> {
  if (supplied === null) return ok(null);
  if (!isRecord(supplied) || !Array.isArray(supplied.lineage) || supplied.lineage.length === 0) return fail("invalid_type");
  let previous: { digest: string; payload: AnyRecord; lineage?: string[] } | null = null;
  for (const compact of [...supplied.lineage].reverse()) {
    if (typeof compact !== "string") return fail("invalid_type");
    const verified = descriptorFromCompact(compact, previous, settings);
    // A profile rejection, or a runtime that cannot check the signature, is
    // reported as itself, as a chain view reports it; any other failure is a
    // broken chain.
    if (!verified.ok) return PREDECESSOR_PASS_THROUGH.has(verified.code) ? verified : fail("descriptor_chain_invalid");
    previous = verified.value;
  }
  if (!previous || (supplied.descriptor_digest ?? supplied.digest) !== previous.digest ||
      (supplied.digest !== undefined && supplied.digest !== previous.digest)) return fail("descriptor_chain_invalid");
  return ok(previous);
}

export function verifyDescriptor(
  compact: string,
  predecessor: DescriptorPredecessor | null = null,
  options: DescriptorVerificationOptions = {},
): VerifyResult {
  const plain = plainVerificationInputs(options, [compact, predecessor], -1, 1);
  if (!plain.ok) return plain;
  [compact, predecessor, options] = plain.value;
  const settings = resolveOptions(options);
  if (!settings.ok) return settings;
  const checkpoint = checkpointOption(options);
  if (!checkpoint.ok) return checkpoint;
  const previous = reverifyPredecessor(predecessor, settings.value);
  if (!previous.ok) return previous;
  const verified = descriptorFromCompact(compact, previous.value, settings.value);
  if (!verified.ok) return { ok: false, code: verified.code };
  if (checkpoint.value !== undefined) {
    const digests = verified.value.lineage.map((entry) => {
      const decoded = decodeJws(entry, settings.value.limits, "cap+party");
      return decoded.ok ? descriptorContentDigest(decoded.value) : "";
    });
    const pinned = checkCheckpoint(checkpoint.value, digests);
    if (!pinned.ok) return pinned;
  }
  return { ok: true, facts: descriptorFacts(verified.value) };
}

function descriptorFacts(
  descriptor: Extract<ReturnType<typeof descriptorFromCompact>, { ok: true }>["value"],
  lineage = descriptor.lineage,
) {
  return factsRecord({
    descriptor_digest: descriptor.digest,
    envelope_digest: descriptor.envelope_digest,
    party_id: descriptor.payload.party_id ?? descriptor.digest,
    descriptor_number: descriptor.payload.descriptor_number,
    descriptor_position: "head",
    branch_id: null,
    lineage: [...lineage],
    protocol_revision: descriptor.payload.protocol_revision,
    alg: descriptor.header.alg,
  });
}

function descriptorJsonInput(input: unknown, options: VerificationOptions) {
  const plain = plainVerificationInputs(options, []);
  if (!plain.ok) return plain;
  const settings = resolveOptions(plain.value[0]);
  if (!settings.ok) return settings;
  const copied = copyInput(input, settings.value.limits, "verification_json");
  if (!copied.ok) return copied;
  return ok({ value: copied.value, limits: settings.value.limits });
}

/** Identify a closed verification-key declaration by its algorithm and public bytes. */
export function signerThumbprint(key: unknown): Result<string> {
  const plain = copyInput(key, MAXIMUM_LIMITS, "json");
  if (!plain.ok) return plain;
  const shape = schemaError(plain.value, VERIFICATION_KEY_FIELDS);
  if (shape) return fail(shape);
  const grammar = keyGrammarError({ protocol_revision: 8, verification_keys: [plain.value] });
  return grammar ? fail(grammar) : ok(keyThumbprint(plain.value));
}

const KEY_SET_FIELDS = [nestedField("verification_keys", "array", VERIFICATION_KEY_FIELDS, [1, 32])];

/** Commit to the complete active successor key set. */
export function descriptorNextKeyCommitment(keys: unknown, options: VerificationOptions = {}): Result<string> {
  const plain = descriptorJsonInput(keys, options);
  if (!plain.ok) return plain;
  const { value: declarations, limits } = plain.value;
  if (!Array.isArray(declarations)) return fail("invalid_type");
  if (declarations.length > 32) return fail("descriptor_invalid");
  const value = { verification_keys: declarations };
  const shape = schemaError(value, KEY_SET_FIELDS);
  if (shape) return fail(shape);
  const decoded = decodeJsonText(canonical(value), limits);
  if (!decoded.ok) return decoded;
  const grammar = keyGrammarError({ ...value, protocol_revision: 8 });
  if (grammar) return fail(grammar);
  const ids = new Set(declarations.map((key) => key.key_id));
  const active = activeThumbprints(declarations);
  if (ids.size !== declarations.length || active.length === 0 || new Set(active).size !== active.length) {
    return fail("descriptor_invalid");
  }
  return ok(commitmentDigest(declarations));
}

const PUBLICATION_MEMBERS = [
  "protocol_revision", "party_id", "current_descriptor_digest", "next_descriptor_digest", "descriptors",
];

type DescriptorPublication = {
  protocol_revision: 8 | 9;
  party_id: string;
  current_descriptor_digest: string;
  next_descriptor_digest: string;
  descriptors: string[];
};

function validPublicationShape(value: unknown): value is DescriptorPublication {
  if (!isRecord(value) || !exactKeys(value, PUBLICATION_MEMBERS)) return false;
  const fields: Record<string, unknown> = value;
  const { protocol_revision, party_id, current_descriptor_digest, next_descriptor_digest, descriptors } = fields;
  return (protocol_revision === 8 || protocol_revision === 9) && validTaggedDigest(party_id) &&
    validTaggedDigest(current_descriptor_digest) && validTaggedDigest(next_descriptor_digest) &&
    Array.isArray(descriptors) && descriptors.length >= 2 && descriptors.length <= 4096 &&
    descriptors.every((compact: unknown) => typeof compact === "string" && compact.length > 0);
}

function decodeDescriptorPublication(text: string, limits: Limits): Result<DescriptorPublication> {
  let parsed = decodeJsonText(text, limits);
  if (!parsed.ok && parsed.code === "limit_exceeded") {
    const relaxed = decodeBoundedJsonText(text, { ...limits, max_string_bytes: Math.max(limits.max_string_bytes, limits.max_bytes) });
    const relaxedValue: unknown = relaxed.ok ? relaxed.value : undefined;
    if (isRecord(relaxedValue) && relaxedValue.protocol_revision === 9 &&
        Array.isArray(relaxedValue.descriptors) &&
        relaxedValue.descriptors.every((entry: unknown) => typeof entry === "string" && Buffer.byteLength(entry) <= limits.max_bytes)) {
      const { descriptors: _descriptors, ...members } = relaxedValue;
      if (jsonWithinLimits(members, Buffer.from(text), limits).ok && limits.max_string_bytes >= "descriptors".length) parsed = relaxed;
    }
  }
  if (!parsed.ok) return fail(parsed.code === "limit_exceeded" ? parsed.code : "descriptor_publication_invalid");
  const value = parsed.value;
  if (!validPublicationShape(value) || canonicalTextError(value, text)) return fail("descriptor_publication_invalid");
  const bounded = boundArtifactList(value.descriptors, limits, limits.max_artifact_set_bytes);
  return bounded.ok ? ok(value) : bounded;
}

/** Encode the closed, unsigned publication under caller limits. */
export function encodeDescriptorPublication(claims: unknown, options: VerificationOptions = {}): Result<string> {
  const plain = plainVerificationInputs(options, []);
  if (!plain.ok) return plain;
  const settings = resolveOptions(plain.value[0]);
  if (!settings.ok) return settings;
  const { limits } = settings.value;
  const copy = copyInput(claims, { ...limits, max_string_bytes: Math.max(limits.max_bytes, limits.max_string_bytes) }, "verification_json");
  if (!copy.ok) return copy;
  const value = copy.value;
  if (!isRecord(value)) return fail("invalid_type");
  const revision = value.protocol_revision;
  if (revision instanceof Number || (typeof revision === "number" && Number.isFinite(revision) && !Number.isInteger(revision))) {
    return fail("invalid_type");
  }
  if (!validPublicationShape(value)) return fail("descriptor_publication_invalid");
  const text = canonical(value);
  const document = decodeDescriptorPublication(text, limits);
  return document.ok ? ok(text) : document;
}

/** Hash the exact publication bytes. */
export function descriptorPublicationDigest(text: string): string {
  return taggedHash("descriptor_publication_content", Buffer.from(text));
}

/** Verify every signature and select the final direct current and next pair. */
export function verifyDescriptorPublication(text: unknown, options: PublicationVerificationOptions = {}): VerifyResult {
  const plain = plainVerificationInputs(options, [text]);
  if (!plain.ok) return plain;
  const [value, checkedOptions] = plain.value;
  const settings = resolveOptions(checkedOptions);
  if (!settings.ok) return settings;
  if (typeof value !== "string") return fail("invalid_type");
  if (Object.hasOwn(checkedOptions, "party_id") && !validTaggedDigest(checkedOptions.party_id)) return fail("invalid_type");
  const checkpoint = checkpointOption(checkedOptions);
  if (!checkpoint.ok) return checkpoint;
  const decoded = decodeDescriptorPublication(value, settings.value.limits);
  if (!decoded.ok) return decoded;
  const document = decoded.value;
  const admission = profileError(null, document.protocol_revision, settings.value);
  if (admission) return fail(admission);

  const entries: (DecodedDescriptorEnvelope & { compact: string; digest: string })[] = [];
  for (const compact of document.descriptors) {
    const member = decodeJws(compact, settings.value.limits, "cap+party");
    if (!member.ok || descriptorClaimsError(member.value.payload)) return fail("descriptor_chain_invalid");
    entries.push({ ...member.value, compact, digest: descriptorContentDigest(member.value) });
  }

  const invalid = () => fail("descriptor_publication_invalid");
  const root = entries[0];
  const byDigest = new Map(entries.map((entry) => [entry.digest, entry]));
  if (root.payload.descriptor_number !== 1 || byDigest.size !== entries.length) return invalid();
  for (let i = 1; i < entries.length; i++) {
    const entry = entries[i];
    const previousInOrder = entries[i - 1];
    const number = entry.payload.descriptor_number;
    const parent = byDigest.get(entry.payload.prev_descriptor_digest);
    if (!parent || number !== parent.payload.descriptor_number + 1 || entry.payload.party_id !== root.digest ||
        number < previousInOrder.payload.descriptor_number ||
        (number === previousInOrder.payload.descriptor_number && entry.digest < previousInOrder.digest)) return invalid();
  }

  const verified = new Map<string, Extract<ReturnType<typeof descriptorFromCompact>, { ok: true }>["value"]>();
  const parents = new Set<string>();
  for (const entry of entries) {
    const parent = entry.payload.prev_descriptor_digest;
    const previous = verified.get(parent);
    const predecessor = previous ? { digest: previous.digest, payload: previous.payload } : null;
    const prepared = prepareDecodedDescriptor(entry.compact, entry, predecessor, settings.value, entry.digest);
    const result = finishPreparedArtifact(prepared, settings.value);
    if (!result.ok) return result;
    verified.set(entry.digest, result.value);
    if (parent !== undefined) parents.add(parent);
  }

  const next = entries[entries.length - 1];
  const current = byDigest.get(document.current_descriptor_digest);
  if (!current) return invalid();
  const currentTime = parseTimestamp(current.payload.effective_from)!;
  const nextTime = parseTimestamp(next.payload.effective_from)!;
  if (parents.size !== entries.length - 1 || document.party_id !== root.digest ||
      document.current_descriptor_digest !== current.digest || document.next_descriptor_digest !== next.digest ||
      next.payload.prev_descriptor_digest !== current.digest ||
      (document.protocol_revision === 9) !== (next.payload.protocol_revision === 9)) return invalid();
  if (checkedOptions.party_id !== undefined && checkedOptions.party_id !== root.digest) return fail("descriptor_party_mismatch");
  const pinned = checkCheckpoint(checkpoint.value, byDigest.keys());
  if (!pinned.ok) return pinned;
  if (compareTimestamps(currentTime, nextTime) >= 0) return invalid();

  const lineage = entries.map((entry) => entry.compact).reverse();
  const currentDescriptor = descriptorFacts(verified.get(current.digest)!, lineage.slice(1));
  const nextDescriptor = descriptorFacts(verified.get(next.digest)!, lineage);
  return { ok: true, facts: factsRecord({
    protocol_revision: document.protocol_revision,
    canonical_bytes: value,
    publication_digest: descriptorPublicationDigest(value),
    party_id: root.digest,
    current_descriptor: currentDescriptor,
    next_descriptor: nextDescriptor,
    current_descriptor_digest: current.digest,
    next_descriptor_digest: next.digest,
    current_effective_from: current.payload.effective_from,
    next_effective_from: next.payload.effective_from,
    commitment_status: current.payload.next_key_commitment === undefined ? "not_present" : "opened",
  }) };
}

export function verifyDescriptorChain(compacts: string[], options: DescriptorVerificationOptions = {}): VerifyResult {
  const plain = plainVerificationInputs(options, [compacts]);
  if (!plain.ok) return plain;
  [compacts, options] = plain.value;
  const settings = resolveOptions(options);
  if (!settings.ok) return settings;
  const checkpoint = checkpointOption(options);
  if (!checkpoint.ok) return checkpoint;
  const verified = descriptorChain(compacts, settings.value, checkpoint.value);
  if (!verified.ok) return { ok: false, code: verified.code };
  return { ok: true, facts: verified.value };
}

export function verifyAcceptance(compact: string, revisionText: string, descriptorCompacts: string[], options: VerificationOptions = {}): VerifyResult {
  const plain = plainVerificationInputs(options, [compact, revisionText, descriptorCompacts]);
  if (!plain.ok) return plain;
  [compact, revisionText, descriptorCompacts, options] = plain.value;
  const settings = resolveOptions(options);
  if (!settings.ok) return settings;
  const revision = revisionWithProfile(revisionText, settings.value);
  if (!revision.ok) return revision;
  const chain = descriptorChain(descriptorCompacts, settings.value);
  if (!chain.ok) return chain;
  const verified = acceptanceFromCompact(compact, revision.value, chain.value, settings.value);
  if (!verified.ok) return { ok: false, code: verified.code };
  return { ok: true, facts: factsRecord({
    acceptance_digest: verified.value.digest,
    envelope_digest: verified.value.envelope_digest,
    claims: verified.value.claims,
    descriptor_position: verified.value.descriptorPosition,
    protocol_revision: verified.value.protocol_revision,
    alg: verified.value.alg,
    scope_status: verified.value.scope_status,
    signer_thumbprint: verified.value.signer_thumbprint,
    credit: verified.value.descriptorPosition === "contested" ? "uncredited" : "not_evaluated",
    credit_reason: verified.value.descriptorPosition === "contested" ? "descriptor_contested" : null,
  }) };
}

export function verifyTermination(compact: string, revisionText: string, descriptorCompacts: string[], options: ObservationOptions = {}): VerifyResult {
  const plain = plainVerificationInputs(options, [compact, revisionText, descriptorCompacts]);
  if (!plain.ok) return plain;
  [compact, revisionText, descriptorCompacts, options] = plain.value;
  const settings = resolveOptions(options);
  if (!settings.ok) return settings;
  const observed = observation(options);
  if (!observed.ok) return observed;
  const revision = revisionWithProfile(revisionText, settings.value);
  if (!revision.ok) return revision;
  const chain = descriptorChain(descriptorCompacts, settings.value);
  if (!chain.ok) return chain;
  const verified = terminationFromCompact(compact, revision.value, chain.value, settings.value);
  if (!verified.ok) return { ok: false, code: verified.code };
  return { ok: true, facts: factsRecord({ termination_digest: verified.value.digest, envelope_digest: verified.value.envelope_digest, issuer_time_ordering: issuerTimeOrdering(verified.value.claims.effective_at, observed.value), claims: verified.value.claims, descriptor_position: verified.value.descriptorPosition, protocol_revision: verified.value.protocol_revision, alg: verified.value.alg, scope_status: verified.value.scope_status, signer_thumbprint: verified.value.signer_thumbprint }) };
}

export function verifyChain(chainInput: AnyRecord, options: ChainVerificationOptions = {}): VerifyResult {
  const plain = plainVerificationInputs(options, [chainInput], -1, -1, { 0: CHAIN_MEMBERS });
  if (!plain.ok) return plain;
  [chainInput, options] = plain.value;
  const pins = options.expect;
  if (Object.hasOwn(options, "expect") && (!isRecord(pins) ||
      (Object.hasOwn(pins, "head_digest") && !validTaggedDigest(pins.head_digest)) ||
      (Object.hasOwn(pins, "min_revision_number") &&
        (!Number.isSafeInteger(pins.min_revision_number) || pins.min_revision_number! < 1)))) return fail("invalid_type");
  const verified = chainWithOptions(chainInput, options);
  if (!verified.ok) return verified;
  const facts = verified.value;
  if (pins?.head_digest !== undefined) {
    const active = facts.accepted.filter((entry) => !facts.supersededDigests.includes(entry.digest));
    const head = active.reduce<RevisionRecord | undefined>((latest, entry) =>
      !latest || entry.value.revision_number > latest.value.revision_number ? entry : latest, undefined);
    if (facts.topology !== "linear" || head?.digest !== pins.head_digest) return fail("chain_head_mismatch");
  }
  if (pins?.min_revision_number !== undefined && !facts.accepted.some((entry) => entry.value.revision_number >= pins.min_revision_number!)) {
    return fail("chain_revision_below_minimum");
  }
  return { ok: true, facts };
}

export type ReceiptKeyDescriptor = {
  descriptor_digest: string;
  descriptor_position: DescriptorPosition;
  key_status: "active" | "retired";
};

function receiptKeyDescriptors(chain: ChainView, key: AnyRecord): ReceiptKeyDescriptor[] {
  const points = new Map<string, ReceiptKeyDescriptor>();
  for (const descriptor of chain.descriptors.descriptors) {
    for (const declaration of descriptor.payload.verification_keys as AnyRecord[]) {
      if (declaration.algorithm !== key.algorithm || declaration.public_key !== key.public_key) continue;
      const point = {
        descriptor_digest: descriptor.digest,
        descriptor_position: descriptor.descriptor_position,
        key_status: declaration.status,
      };
      points.set([point.descriptor_digest, point.descriptor_position, point.key_status].join("\0"), point);
    }
  }
  return [...points.keys()].sort().map((id) => points.get(id)!);
}

export type ReceiptDecodeResult =
  { ok: true; claims: ReceiptInspectionClaims; digest: string; envelope_digest: string } |
  { ok: false; code: string };

/** Decode canonical receipt claims without resolving a signer. */
export function decodeReceipt(compact: unknown, options: Pick<VerificationOptions, "limits"> = {}): ReceiptDecodeResult {
  const plain = plainVerificationInputs(options, [compact]);
  if (!plain.ok) return plain;
  const [value, checkedOptions] = plain.value;
  const settings = resolveOptions(checkedOptions);
  if (!settings.ok) return settings;
  const decoded = decodeReceiptEnvelope(value, settings.value.limits);
  if (!decoded.ok) return decoded;
  return {
    ok: true,
    claims: decoded.value.payload as ReceiptInspectionClaims,
    digest: taggedHash("receipt_content", decoded.value.payloadBytes),
    envelope_digest: envelopeDigest(value as string),
  };
}

export type ReceiptFacts = {
  claims: ReceiptInspectionClaims;
  receipt_digest: string;
  envelope_digest: string;
  view_fork: "none" | "forked";
  named_revision: NamedRevision;
  governing_match: "match" | "mismatch" | "undetermined";
  holder_match: "not_evaluated" | "undetermined" | "match";
  deployment_digest_matched: boolean;
  optional_extensions_retained: string[];
  scope_status: ScopeStatus;
  signer_thumbprint: string | null;
  signing_key_id: string;
  signing_key_thumbprint: string;
  signing_key_descriptors: ReceiptKeyDescriptor[];
  issuer_time_ordering: "before" | "equal" | "after" | null;
  protocol_revision: number;
  alg: string;
  not_verified: string[];
};

export function verifyReceipt(compact: string, context: ChainInput, options: ObservationOptions = {}):
  { ok: true; facts: ReceiptFacts } | { ok: false; code: string } {
  const plain = plainVerificationInputs(options, [compact, context], -1, -1, { 1: CHAIN_MEMBERS });
  if (!plain.ok) return plain;
  [compact, context, options] = plain.value;
  const settings = resolveOptions(options);
  if (!settings.ok) return settings;
  const observed = observation(options);
  if (!observed.ok) return observed;
  if (typeof context === "string") return fail("signature_unverifiable");
  if (!isRecord(context)) return fail("invalid_type");
  const chain = chainFromInput(context, settings.value);
  if (!chain.ok) return chain;
  const prepared = prepareReceipt(compact, chain.value, settings.value);
  if (!prepared.ok) return prepared;
  const key = verifiedReceiptKey(prepared.value, settings.value);
  if (!key.ok) return key;
  const { decoded, facts } = prepared.value;
  const claims = facts.claims as ReceiptInspectionClaims;
  return { ok: true, facts: factsRecord({
    protocol_revision: claims.protocol_revision,
    alg: decoded.header.alg,
    receipt_digest: facts.digest,
    envelope_digest: facts.envelope_digest,
    claims,
    governing_match: facts.governingMatch,
    holder_match: facts.holderMatch,
    view_fork: facts.viewFork,
    named_revision: facts.namedRevision,
    deployment_digest_matched: facts.deploymentMatched,
    optional_extensions_retained: facts.optionalExtensions,
    scope_status: facts.scope_status,
    signer_thumbprint: facts.signer_thumbprint,
    signing_key_id: decoded.header.kid,
    signing_key_thumbprint: keyThumbprint(key.value),
    signing_key_descriptors: receiptKeyDescriptors(chain.value, key.value),
    issuer_time_ordering: issuerTimeOrdering(facts.claims.occurred_at, observed.value),
  }) };
}

export type ReceiptInspectionClaims = {
  protocol_revision: 1 | 2 | 3;
  charter_id: string;
  revision_digest: string;
  revision_number: number;
  issuing_party_role: string;
  agent_party_role: string;
  deployment_digest: string;
  grant: { scheme: "bap" | "host"; id: string; grant_digest?: string };
  invocation_id: string;
  decision: "accepted" | "rejected";
  outcome: "effect_committed" | "no_effect" | "indeterminate";
  occurred_at: string;
  recorded_at: string;
  extensions: { critical: Record<string, CanonicalValue>; optional: Record<string, CanonicalValue> };
};

type ReceiptAgreementField =
  "agent_party_role" | "deployment_digest" | "issuing_party_role" | "revision_digest" | "revision_number";

type ReceiptAgreement =
  | { status: "matches" | "differs"; reason: null; fields: ReceiptAgreementField[];
      governing_revision_digest: string; governing_revision_number: number }
  | { status: "not_verified"; reason: "no_governing_revision" | "contested_governing_revision";
      fields: []; governing_revision_digest: null; governing_revision_number: null };

type ReceiptGrantComparison = {
  claimed_digest: string | null;
  reference_digest: string | null;
} & (
  { status: "matches" | "differs"; reason: null } |
  { status: "not_verified"; reason: "receipt_grant_digest_missing" | "grant_reference_missing" }
);

export type ReceiptInspection = {
  signed: {
    protected_segment: string;
    payload_segment: string;
    signature_segment: string;
    protected_segment_digest: string;
    payload_segment_digest: string;
    receipt_digest: string;
    envelope_digest: string;
  };
  claims: ReceiptInspectionClaims;
  provenance: {
    charter_id: string;
    revision_digest: string;
    revision_number: number;
    issuing_party_role: string;
    signing_key_id: string;
    signer_thumbprint: string;
    alg: string;
    revision_status: "verified" | "not_verified";
    scope_status: ScopeStatus;
  };
  grant: ReceiptGrantComparison;
  agreement: ReceiptAgreement;
  not_verified: string[];
};

export type ReceiptInspectionResult =
  { ok: true; inspection: ReceiptInspection } | { ok: false; code: string };

function receiptAgreement(chain: ChainView, claims: ReceiptInspectionClaims): ReceiptAgreement {
  const digest = governing(chain, parseTimestamp(claims.occurred_at)!);
  if (digest === "contested" || digest === "none") {
    return {
      status: "not_verified",
      reason: digest === "contested" ? "contested_governing_revision" : "no_governing_revision",
      fields: [],
      governing_revision_digest: null,
      governing_revision_number: null,
    };
  }
  const revision = chain.accepted.find((one) => one.digest === digest)!.value;
  const roles = new Set(revision.parties.map((party: QuorumParty) => party.role));
  const fields: ReceiptAgreementField[] = [];
  if (!roles.has(claims.agent_party_role)) fields.push("agent_party_role");
  if (!revision.abp_bindings.some((binding: AnyRecord) =>
    binding.party_role === claims.agent_party_role && binding.deployment_digest === claims.deployment_digest)) {
    fields.push("deployment_digest");
  }
  if (!roles.has(claims.issuing_party_role)) fields.push("issuing_party_role");
  if (digest !== claims.revision_digest) fields.push("revision_digest");
  if (revision.revision_number !== claims.revision_number) fields.push("revision_number");
  return {
    status: fields.length === 0 ? "matches" : "differs",
    reason: null,
    fields,
    governing_revision_digest: digest,
    governing_revision_number: revision.revision_number,
  };
}

function receiptGrantComparison(claimed: string | null, reference: string | null): ReceiptGrantComparison {
  const coordinates = { claimed_digest: claimed, reference_digest: reference };
  if (claimed === null) return { ...coordinates, status: "not_verified", reason: "receipt_grant_digest_missing" };
  if (reference === null) return { ...coordinates, status: "not_verified", reason: "grant_reference_missing" };
  return { ...coordinates, status: equalDigest(claimed, reference) ? "matches" : "differs", reason: null };
}

/** Inspect a signed receipt and its retained charter artifacts. CAP never authorizes. */
export function inspectReceipt(
  compact: string,
  chainInput: ChainInput,
  grantReference: string | null = null,
  options: VerificationOptions = {},
): ReceiptInspectionResult {
  const plain = plainVerificationInputs(options, [compact, chainInput], -1, -1, { 1: CHAIN_MEMBERS });
  if (!plain.ok) return plain;
  [compact, chainInput, options] = plain.value;
  const settings = resolveOptions(options);
  if (!settings.ok) return settings;
  if (grantReference !== null && typeof grantReference !== "string") return fail("invalid_type");
  if (grantReference !== null && !validTaggedDigest(grantReference)) return fail("digest_encoding_invalid");
  const chain = chainFromInput(chainInput, settings.value);
  if (!chain.ok) return chain;
  if (typeof compact !== "string") return fail("invalid_type");
  const prepared = prepareReceipt(compact, chain.value, settings.value);
  if (!prepared.ok) return prepared;
  const key = verifiedReceiptKey(prepared.value, settings.value);
  if (!key.ok) return key;
  const { decoded, facts } = prepared.value;
  const claims = decoded.payload as ReceiptInspectionClaims;
  const [protected_segment, payload_segment, signature_segment] = compact.split(".");
  return { ok: true, inspection: {
    signed: {
      protected_segment,
      payload_segment,
      signature_segment,
      protected_segment_digest: `sha-256:${rawHash(Buffer.from(protected_segment))}`,
      payload_segment_digest: `sha-256:${rawHash(Buffer.from(payload_segment))}`,
      receipt_digest: facts.digest,
      envelope_digest: facts.envelope_digest,
    },
    claims,
    provenance: {
      charter_id: claims.charter_id,
      revision_digest: claims.revision_digest,
      revision_number: claims.revision_number,
      issuing_party_role: claims.issuing_party_role,
      signing_key_id: decoded.header.kid,
      signer_thumbprint: keyThumbprint(key.value),
      alg: decoded.header.alg,
      revision_status: facts.deploymentMatched ? "verified" : "not_verified",
      scope_status: facts.scope_status,
    },
    grant: receiptGrantComparison(claims.grant.grant_digest ?? null, grantReference),
    agreement: receiptAgreement(chain.value, claims),
    not_verified: facts.not_verified,
  } };
}

// ---------------------------------------------------------------------------
// The producer build gate's claims half (the reference decode_for_signing):
// the schema checks that depend only on the claims, shared with the verify
// paths below so the pre-sign gate and the post-sign discipline are ONE
// implementation. Holder-side signers run checkSigningClaims before any key
// is used; malformed claims are a typed producer rejection, never a burned
// key operation.
// ---------------------------------------------------------------------------

export function checkSigningClaims(
  kind: "descriptor" | "acceptance" | "termination" | "receipt",
  claims: AnyRecord,
): { ok: true } | { ok: false; code: string } {
  const plain = copyInput(claims, MAXIMUM_LIMITS, "json");
  return plain.ok ? signingClaims(kind, plain.value) : plain;
}

function signingClaims(kind: SigningKind, claims: AnyRecord): RefusalResult {
  if (!claims || typeof claims !== "object" || Array.isArray(claims)) return { ok: false, code: "invalid_type" };
  const error =
    kind === "descriptor" ? signingDescriptorError(claims) :
    kind === "acceptance" ? acceptanceClaimsError(claims) :
    kind === "termination" ? terminationClaimsError(claims) :
    kind === "receipt" ? (receiptGrantError(claims) ?? receiptTimingError(claims)) :
    "invalid_type";
  return error ? { ok: false, code: error } : { ok: true };
}

// Preserve the preflight helper's existing local-code precedence.
function signingDescriptorError(claims: AnyRecord): string | null {
  if (claims.descriptor_number === 1 && claims.prev_descriptor_digest !== undefined) return "descriptor_invalid";
  const grammar = keyGrammarError(claims);
  return grammar ?? descriptorClaimsError(claims);
}

function acceptanceClaimsError(claims: AnyRecord): string | null {
  const shape = schemaError(claims, claims.protocol_revision === 8 ? QUORUM_ACCEPTANCE_SCHEMA : ACCEPTANCE_SCHEMA);
  if (shape) return shape;
  if ([claims.charter_id, claims.revision_digest, claims.prev_revision_digest, claims.party_descriptor_digest].filter((value) => value !== undefined).some((value) => !validTaggedDigest(value))) return "acceptance_invalid";
  if (!parseTimestamp(claims.accepted_at)) return "timestamp_invalid";
  if ((claims.revision_number === 1) !== (claims.prev_revision_digest === undefined)) return "acceptance_invalid";
  return null;
}

function terminationClaimsError(claims: AnyRecord): string | null {
  const shape = schemaError(claims, claims.protocol_revision === 8 ? QUORUM_TERMINATION_SCHEMA : TERMINATION_SCHEMA);
  if (shape) return shape;
  if ([claims.charter_id, claims.governing_revision_digest, claims.party_descriptor_digest, claims.detail_digest].filter((value) => value !== undefined).some((value) => !validTaggedDigest(value))) return "termination_invalid";
  const issuedAt = parseTimestamp(claims.issued_at);
  const effectiveAt = parseTimestamp(claims.effective_at);
  if (!issuedAt || !effectiveAt) return "timestamp_invalid";
  if (compareTimestamps(issuedAt, effectiveAt) > 0) return "termination_invalid";
  return null;
}

function receiptGrantError(claims: AnyRecord): string | null {
  const shape = schemaError(claims, RECEIPT_SCHEMA);
  if (shape) return shape;
  if ([claims.charter_id, claims.revision_digest, claims.deployment_digest, claims.grant.grant_digest].filter((value) => value !== undefined).some((value) => !validTaggedDigest(value))) return "receipt_invalid";
  const allowed = receiptTimingMatrixError(claims);
  if (allowed) return allowed;
  if (claims.grant.scheme === "bap" && claims.grant.grant_digest === undefined) return "receipt_invalid";
  return extensionError(claims.extensions, "receipt");
}

function receiptTimingError(claims: AnyRecord): string | null {
  const occurredAt = parseTimestamp(claims.occurred_at);
  const recordedAt = parseTimestamp(claims.recorded_at);
  if (!occurredAt || !recordedAt) return "timestamp_invalid";
  if (compareTimestamps(recordedAt, occurredAt) < 0) return "receipt_invalid";
  return receiptTimingMatrixError(claims);
}

function receiptTimingMatrixError(claims: AnyRecord): string | null {
  // The closed matrix mirrors the reference decoder: rejected requires
  // no_effect; accepted admits effect_committed, no_effect, or indeterminate.
  const outcomeAllowed = claims.decision === "rejected" ? claims.outcome === "no_effect" :
    (claims.outcome === "effect_committed" || claims.outcome === "no_effect" || claims.outcome === "indeterminate");
  if (!outcomeAllowed) return "cross_field_invalid";
  return null;
}

function descriptorClaimsError(payload: AnyRecord, unsignedPossession = false): string | null {
  const schema = payload.protocol_revision === 9
    ? (unsignedPossession ? POSSESSION_CLAIMS_SCHEMA : POSSESSION_DESCRIPTOR_SCHEMA)
    : payload.protocol_revision === 8 ? COMMITTED_DESCRIPTOR_SCHEMA : DESCRIPTOR_SCHEMA;
  const shape = schemaError(payload, schema);
  if (shape) return shape;
  if ([payload.party_id, payload.prev_descriptor_digest, payload.next_key_commitment].filter((value) => value !== undefined).some((value) => !validTaggedDigest(value))) return "descriptor_invalid";
  const grammar = keyGrammarError(payload);
  if (grammar) return grammar;
  if (new Set(payload.verification_keys.map((key: any) => key.key_id)).size !== payload.verification_keys.length || !payload.verification_keys.some((key: any) => key.status === "active")) return "descriptor_invalid";
  if ([8, 9].includes(payload.protocol_revision)) {
    const thumbprints = activeThumbprints(payload.verification_keys);
    if (new Set(thumbprints).size !== thumbprints.length) return "descriptor_invalid";
    const scopes: SigningScope[] | undefined = payload.signing_scopes;
    if (scopes !== undefined && !validSigningScopes(scopes, new Set(thumbprints))) return "descriptor_invalid";
  }
  if (payload.possession_proofs?.some((proof: AnyRecord) => !strictBase64url(proof.signature).ok)) return "descriptor_possession_invalid";
  const extensions = extensionError(payload.extensions, "party_descriptor");
  if (extensions) return extensions;
  if (!parseTimestamp(payload.effective_from)) return "timestamp_invalid";
  if (payload.descriptor_number === 1 ? (payload.prev_descriptor_digest !== undefined || payload.party_id !== undefined) : (payload.prev_descriptor_digest === undefined || payload.party_id === undefined)) return "descriptor_invalid";
  return null;
}

function validSigningScopes(scopes: SigningScope[], active: Set<string>): boolean {
  return sortedUniqueStrings(scopes.map((scope) => scope.role)) && scopes.every(({ signers }) =>
    sortedUniqueStrings(signers.map((signer) => signer.key_thumbprint)) &&
    signers.every(({ key_thumbprint, artifact_kinds }) =>
      active.has(key_thumbprint) && artifact_kinds.every((kind) => SCOPE_KINDS.includes(kind)) &&
      sortedUniqueStrings(artifact_kinds)));
}

// ---------------------------------------------------------------------------
// The query/decode surface: the reference's governing-revision computation
// and the revision/descriptor decode+digest pairs, over the same certified
// internals the verify paths use. Every export fails closed with typed
// codes; none of them verifies signatures.
// ---------------------------------------------------------------------------

// The unique governing revision in a verified view at one UTC instant -
// a digest, or "contested"/"none" (never silently resolved).
export function governingRevision(chainInput: AnyRecord, at: string, options: VerificationOptions = {}): { ok: true; governing: string } | { ok: false; code: string } {
  const plain = plainVerificationInputs(options, [chainInput, at], -1, -1, { 0: CHAIN_MEMBERS });
  if (!plain.ok) return plain;
  [chainInput, at, options] = plain.value;
  const instant = typeof at === "string" ? parseTimestamp(at) : null;
  if (!instant) return { ok: false, code: "invalid_type" };
  if (!chainInput || typeof chainInput !== "object" || Array.isArray(chainInput)) {
    return { ok: false, code: "signing_input_invalid" };
  }
  const chain = chainWithOptions(chainInput, options);
  if (!chain.ok) return chain;
  return { ok: true, governing: governing(chain.value, instant) };
}

// Decode one canonical unsigned Charter Revision: the parsed claims plus
// its content digest, computed over the exact text bytes.
export function decodeCharterRevision(text: unknown, options: VerificationOptions = {}): { ok: true; revision: AnyRecord; digest: string } | { ok: false; code: string } {
  const plain = plainVerificationInputs(options, [text]);
  if (!plain.ok) return plain;
  [text, options] = plain.value;
  const settings = resolveOptions(options);
  if (!settings.ok) return settings;
  const revision = revisionFromText(text, settings.value.limits);
  if (!revision.ok) return { ok: false, code: revision.code };
  return { ok: true, revision: revision.value.value, digest: revision.value.digest };
}

export function revisionDigest(text: unknown, options: VerificationOptions = {}): { ok: true; digest: string } | { ok: false; code: string } {
  const revision = decodeCharterRevision(text, options);
  if (!revision.ok) return revision;
  return { ok: true, digest: revision.digest };
}

// Decode one Party Descriptor's claims without verifying its signature -
// the framing, the descriptor schema, and the content digest.
export function decodePartyDescriptor(compact: unknown): { ok: true; claims: AnyRecord; digest: string } | { ok: false; code: string } {
  const decoded = decodeJws(compact as string);
  if (!decoded.ok) return { ok: false, code: decoded.code };
  if (decoded.value.header.typ !== "cap+party") return { ok: false, code: "descriptor_invalid" };
  const claimsError = descriptorClaimsError(decoded.value.payload);
  if (claimsError) return { ok: false, code: claimsError };
  const digest = descriptorContentDigest(decoded.value);
  const possession = verifyPossession(decoded.value.payload, digest, DEFAULT_SETTINGS.profile);
  if (!possession.ok) return possession;
  return { ok: true, claims: decoded.value.payload, digest };
}

export function descriptorDigest(compact: unknown): { ok: true; digest: string } | { ok: false; code: string } {
  const decoded = decodePartyDescriptor(compact);
  if (!decoded.ok) return decoded;
  return { ok: true, digest: decoded.digest };
}

// ---------------------------------------------------------------------------
// The producer surface (the reference SigningInput): build the exact RFC
// 7515 signing input per kind WITHOUT signing, compose the claims gate and
// the set-aware refusal checks at the reference ordering, and assemble a
// validated signature. Holder-side signers consume these instead of
// hand-rolling framing. The emission map comes from the registry.
// Private keys stay with the caller's custodian.
// ---------------------------------------------------------------------------

export type SigningKind = "descriptor" | "acceptance" | "party_replacement" | "termination" | "receipt";
export type ChainInput = { revisions: string[]; acceptances: string[]; descriptors: string[]; terminations: string[] };
export type SigningOptions = VerificationOptions & { algorithm?: string };
type SigningContext =
  | { kind: "descriptor"; predecessor: DescriptorPredecessor | null }
  | { kind: "acceptance"; revisionText: string; descriptorCompacts: string[] }
  | { kind: "termination"; revisionText: string; descriptorCompacts: string[] }
  | { kind: "receipt"; context: ChainInput };
type FinishResult = { ok: true; compact: string } | { ok: false; code: string };
type PrepareResult = { ok: true; plan: SigningPlan } | { ok: false; code: string };
type PreparationContext = DescriptorPredecessor | null | ChainInput;
type RetainedPreparation = (kid: string, claims: AnyRecord, publicKey: string) => PrepareResult;

let createSigningPlan: (kind: SigningKind, input: SigningInput, request: Omit<SigningRequest, "transcript">, context: SigningContext, settings: Settings) => SigningPlan;
let finishSigningPlan: (plan: SigningPlan, signature: Uint8Array) => FinishResult;
const SIGNING_PLAN_TOKEN = Symbol();

/** A prepared input with retained verification context and settings. */
export class SigningPlan {
  readonly kind: SigningKind;
  readonly key = "matched";
  #input: SigningInput;
  #request: Omit<SigningRequest, "transcript">;
  #context: SigningContext;
  #limits: Limits;
  #profile: ParsedProfile;

  private constructor(token: symbol, kind: SigningKind, input: SigningInput, request: Omit<SigningRequest, "transcript">, context: SigningContext, settings: Settings) {
    if (token !== SIGNING_PLAN_TOKEN) throw new TypeError("SigningPlan requires prepareSigning");
    this.kind = kind;
    this.#input = { ...input, message: Buffer.from(input.message) };
    this.#request = { ...request };
    this.#context = context;
    this.#limits = { ...settings.limits };
    this.#profile = { ...settings.profile, algorithms: [...settings.profile.algorithms] };
    Object.freeze(this);
  }

  get input(): SigningInput {
    return { ...this.#input, message: Buffer.from(this.#input.message) };
  }

  get request(): SigningRequest {
    return { ...this.#request, transcript: Buffer.from(this.#input.message) };
  }

  static {
    createSigningPlan = (kind, input, request, context, settings) => new SigningPlan(SIGNING_PLAN_TOKEN, kind, input, request, context, settings);
    finishSigningPlan = (plan, signature) => {
      if (!(#input in plan) || !isUint8Array(signature)) return fail("invalid_type");
      const assembled = assembleUnderLimits(plan.#input, Buffer.from(signature), plan.#limits);
      if (!assembled.ok) return assembled;
      const options: VerificationOptions = { limits: plan.#limits, profile: { algorithms: plan.#profile.algorithms, revisions: { min: plan.#profile.minRevision, max: plan.#profile.maxRevision } } };
      const context = plan.#context;
      const verified = context.kind === "descriptor" ? verifyDescriptor(assembled.compact, context.predecessor, options) :
        context.kind === "acceptance" ? verifyAcceptance(assembled.compact, context.revisionText, context.descriptorCompacts, options) :
        context.kind === "termination" ? verifyTermination(assembled.compact, context.revisionText, context.descriptorCompacts, options) :
        verifyReceipt(assembled.compact, context.context, options);
      return verified.ok ? assembled : fail(verified.code);
    };
  }
}

/** Check everything that can be checked before producing a signature. */
export function prepareSigning(
  kind: SigningKind, kid: string, claims: AnyRecord, publicKey: string,
  context: PreparationContext,
  options: SigningOptions = {},
): PrepareResult {
  const parameters = signingParameters(kind, context, options);
  if (!parameters.ok) return parameters;
  return prepareWithContext(kind, kid, claims, publicKey, parameters.value.options,
    () => copySigningContext(kind, context, parameters.value.limits));
}

/** Snapshot a caller's context before awaiting custody, preserving preparation error order. */
export function retainSigningContext(
  kind: SigningKind, context: PreparationContext, options: SigningOptions = {},
): Result<RetainedPreparation> {
  const parameters = signingParameters(kind, context, options);
  if (!parameters.ok) return parameters;
  const retained = copySigningContext(kind, context, parameters.value.limits);
  return ok(retainedPreparation(kind, parameters.value.options, retained));
}

function retainedPreparation(kind: SigningKind, options: SigningOptions, retained: Result<PreparationContext>): RetainedPreparation {
  return (kid, claims, publicKey) => prepareWithContext(kind, kid, claims, publicKey, options, () => retained);
}

function signingParameters(kind: SigningKind, context: PreparationContext, options: SigningOptions):
  Result<{ options: SigningOptions; limits: Limits }> {
  const optionInputs = plainVerificationInputs(options, []);
  if (!optionInputs.ok) return optionInputs;
  options = optionInputs.value[0];
  try {
    const member = (name: string) => Object.prototype.propertyIsEnumerable.call(context, name);
    const descriptorContext = context === null || (isRecord(context) && member("lineage") &&
      (member("descriptor_digest") || member("digest")));
    const setContext = isRecord(context) && ["revisions", "acceptances", "descriptors", "terminations"].every(member);
    if (kind === "receipt" && typeof context === "string") return fail("signing_refused");
    const validContext = kind === "descriptor" ? descriptorContext :
      ["acceptance", "party_replacement", "termination", "receipt"].includes(kind) && setContext;
    if (!validContext) return fail("invalid_type");
  } catch (_error) {
    return fail("invalid_type");
  }
  const settings = resolveOptions(options);
  return settings.ok ? ok({ options, limits: settings.value.limits }) : settings;
}

function copySigningContext(kind: SigningKind, context: PreparationContext, limits: Limits): Result<PreparationContext> {
  const members = kind === "descriptor" ? PREDECESSOR_MEMBERS : CHAIN_MEMBERS;
  try {
    const retained = retainedInput(context, members);
    if (!retained.ok) return retained;
    const copied = copyInput(retained.value, kind === "descriptor" ? predecessorCopyLimits(limits) : limits, "input", members);
    if (kind !== "descriptor" || !copied.ok || copied.value === null) return copied;
    const previous = copied.value;
    if (!Array.isArray(previous.lineage)) return fail("invalid_type");
    // Keep the position of a bad entry for the verifier's lineage walk.
    previous.lineage = previous.lineage.map((entry: unknown) => typeof entry === "string" ? entry : null);
    for (const field of ["digest", "descriptor_digest"]) {
      const digest = previous[field];
      if (digest !== null && digest !== undefined && typeof digest !== "string") previous[field] = "";
    }
    return copied;
  } catch (_error) {
    return fail("invalid_type");
  }
}

function prepareWithContext(
  kind: SigningKind, kid: string, claims: AnyRecord, publicKey: string, options: SigningOptions,
  readContext: () => Result<PreparationContext>,
): PrepareResult {
  const plain = plainVerificationInputs(options, [kind, kid, claims, publicKey], 2);
  if (!plain.ok) return plain;
  [kind, kid, claims, publicKey, options] = plain.value;
  const settings = resolveOptions(options);
  if (!settings.ok) return settings;
  const artifactKind = kind === "party_replacement" ? "acceptance" : kind;
  const built = buildSigningInput(kind, kid, claims, options.algorithm, settings.value.limits);
  if (!built.ok) return built;
  const row = ALG_ROWS.find((one) => one.name === built.input.alg)!;
  if (!validPublicKey(publicKey, row)) return fail("signing_key_invalid");
  const copiedContext = readContext();
  if (!copiedContext.ok) return copiedContext;
  const context = copiedContext.value;
  const provisional = `${built.input.message.toString("utf8")}.${Buffer.alloc(row.signatureBytes).toString("base64url")}`;
  let prepared: Result<PreparedArtifact>;
  let verifyWith: SigningContext;
  if (kind === "descriptor") {
    const previous = reverifyPredecessor(context as DescriptorPredecessor | null, settings.value);
    if (!previous.ok) return previous;
    prepared = prepareDescriptor(provisional, previous.value, settings.value);
    verifyWith = { kind, predecessor: previous.value ? { descriptor_digest: previous.value.digest, lineage: [...previous.value.lineage!] } : null };
  } else if (artifactKind === "acceptance" || artifactKind === "termination") {
    // Limits cover the whole set; the caller's profile covers the routed view.
    const chain = chainFromInput(context as ChainInput, { ...settings.value, profile: DEFAULT_SETTINGS.profile });
    if (!chain.ok) return chain;
    const refusal = signingRefusalInChain(artifactKind, kid, claims, chain.value);
    if (!refusal.ok) return refusal;
    const routed = signingContextFromSet(new Map(chain.value.revisions.map((one) => [one.digest, one])), chain.value.descriptors,
      artifactKind === "acceptance" ? claims.revision_digest : claims.governing_revision_digest, claims.party_descriptor_digest, `${artifactKind}_claims_mismatch`);
    if (!routed.ok) return routed;
    const revisionText = routed.value.revision.bytes.toString("utf8");
    const descriptorCompacts = routed.value.chain.descriptors.map((one) => one.compact);
    const revision = revisionWithProfile(revisionText, settings.value);
    if (!revision.ok) return revision;
    const partyChain = descriptorChain(descriptorCompacts, settings.value);
    if (!partyChain.ok) return partyChain;
    prepared = artifactKind === "acceptance" ? prepareAcceptance(provisional, revision.value, partyChain.value, settings.value) : prepareTermination(provisional, revision.value, partyChain.value, settings.value);
    verifyWith = { kind: artifactKind, revisionText, descriptorCompacts: [...descriptorCompacts] };
  } else {
    const chain = chainFromInput(context as ChainInput, settings.value);
    if (!chain.ok) return chain;
    const receipt = prepareReceipt(provisional, chain.value, settings.value);
    if (!receipt.ok) return receipt;
    if (receipt.value.facts.namedRevision !== "accepted") return fail("signing_refused");
    prepared = receipt;
    verifyWith = { kind: "receipt", context: context as ChainInput };
  }
  if (!prepared.ok) return prepared;
  const eligibleKeys = prepared.value.holderKeys ?? prepared.value.keys;
  if (prepared.value.keys.length > 0 && eligibleKeys.length === 0) return fail("receipt_claims_mismatch");
  if (!eligibleKeys.some((key) => keyMatchesRow(key, row) && key.public_key === publicKey)) return fail("signing_key_mismatch");
  if (!runtimeSupportsAlgorithm(row.keyAlgorithm)) return fail("algorithm_unsupported_on_substrate");
  if (prepared.value.scopeStatus === "outside") return fail(kind === "descriptor" ? "descriptor_chain_invalid" : "signing_refused");
  const request: Omit<SigningRequest, "transcript"> = {
    purpose: kind === "descriptor" ? "descriptor_continuity" : kind,
    kind: artifactKind === "descriptor" ? "party_descriptor" : artifactKind,
    protocol_revision: prepared.value.decoded.payload.protocol_revision,
    kid, alg: row.name,
  };
  return { ok: true, plan: createSigningPlan(kind, built.input, request, verifyWith, settings.value) };
}

/** Assemble under the retained limits and run public verification. */
export function finishSigning(plan: SigningPlan, signature: Uint8Array): FinishResult {
  try {
    if (!(plan instanceof SigningPlan)) return fail("invalid_type");
    const plain = plainInputs(signature);
    return plain.ok ? finishSigningPlan(plan, plain.value[0]) : plain;
  } catch (_error) {
    return fail("invalid_type");
  }
}

export type SigningPurpose = Exclude<SigningKind, "descriptor"> | "descriptor_continuity" | "descriptor_possession";
export type SigningRequest = {
  purpose: SigningPurpose;
  kind: "party_descriptor" | "acceptance" | "termination" | "receipt";
  protocol_revision: number;
  kid: string;
  alg: string;
  transcript: Buffer;
};

export type SigningInput = { alg: string; protectedSegment: string; payloadSegment: string; message: Buffer };
export type ProducerResult = { ok: true; input: SigningInput } | { ok: false; code: string };

const PRODUCER_TYPES: Record<"descriptor" | "acceptance" | "termination" | "receipt", string> = {
  descriptor: "cap+party",
  acceptance: "cap+acceptance",
  termination: "cap+termination",
  receipt: "cap+receipt",
};



// The reference producer's tagged/1: claims must be pure JSON values -
// undefined, functions, symbols, bigints, and non-finite numbers get the
// typed producer code, never a canonicalization throw.
function jsonValueError(value: unknown): boolean {
  if (value === null) return false;
  const type = typeof value;
  if (type === "string" || type === "boolean") return false;
  if (type === "number") return !Number.isFinite(value);
  if (type !== "object") return true;
  if (Array.isArray(value)) return value.some(jsonValueError);
  if (Buffer.isBuffer(value)) return true;
  return Object.values(value as AnyRecord).some(jsonValueError);
}

// The shared build path: algorithm -> claims shape/JSON values -> emission
// binding -> kid -> framing -> size gate -> claims schema -> provisional
// decode (the reference producer's exact ordering, so error precedence
// matches too).
function buildSigningInput(
  operation: SigningKind,
  kid: unknown,
  claims: unknown,
  algorithm: unknown,
  limits: Limits = DEFAULT_LIMITS,
): ProducerResult {
  const kind = operation === "party_replacement" ? "acceptance" : operation;
  if (typeof algorithm === "undefined") algorithm = defaultEmissionName();
  if (typeof algorithm !== "string" || typeof kid !== "string" ||
      !claims || typeof claims !== "object" || Array.isArray(claims)) {
    return fail("signing_input_invalid");
  }
  if (kind === "acceptance" &&
      (operation === "party_replacement") !== Object.hasOwn(claims, "replacement_role")) {
    return fail("signing_refused");
  }
  if (!Object.hasOwn(emissions(), algorithm)) return fail("signing_input_invalid");
  const record = claims as AnyRecord;
  try {
    if (jsonValueError(record)) return { ok: false, code: "signing_input_invalid" };
  } catch (_error) {
    return { ok: false, code: "signing_input_invalid" };
  }
  if (integerTokenError(record, schemaForType(PRODUCER_TYPES[kind]))) return fail("signing_input_invalid");
  const revision = record.protocol_revision;
  if (typeof revision !== "number" || !Number.isInteger(revision) || (revision !== emissions()[algorithm as string] && !(revision === 8 && kind !== "receipt") && !(revision === 9 && kind === "descriptor"))) {
    return { ok: false, code: "signing_input_invalid" };
  }
  if (kid.length === 0 || kid.length > 128 || !/^[A-Za-z0-9._~-]+$/.test(kid)) {
    return { ok: false, code: "signing_input_invalid" };
  }
  const row = ALG_ROWS.find((one) => one.name === algorithm);
  if (!row) return { ok: false, code: "signing_input_invalid" };

  let payloadSegment: string;
  try {
    payloadSegment = Buffer.from(canonical(record as never), "utf8").toString("base64url");
  } catch (_error) {
    return { ok: false, code: "signing_input_invalid" };
  }
  const protectedSegment = Buffer.from(
    canonical({ alg: algorithm, kid, typ: PRODUCER_TYPES[kind] } as never), "utf8",
  ).toString("base64url");
  const message = Buffer.from(`${protectedSegment}.${payloadSegment}`, "utf8");
  const signatureSegmentLength = Math.ceil((row.signatureBytes * 4) / 3);
  if (message.length + 1 + signatureSegmentLength > limits.max_bytes) {
    return { ok: false, code: "signing_input_invalid" };
  }

  // The reference build's decode step: the claims schema gate runs inside
  // the producer, after framing and size - the same precedence as
  // decode_for_signing inside the Elixir build pipeline.
  const claimsGate = signingClaims(kind, record);
  if (!claimsGate.ok) return { ok: false, code: "signing_input_invalid" };

  // The provisional check: a zero signature at the row's exact length must
  // frame and bind.
  const zeroSignature = Buffer.alloc(row.signatureBytes);
  const provisional = `${protectedSegment}.${payloadSegment}.${zeroSignature.toString("base64url")}`;
  const decoded = decodeSigningArtifact(provisional, limits);
  if (!decoded.ok) return { ok: false, code: "signing_input_invalid" };

  return { ok: true, input: { alg: algorithm as string, protectedSegment, payloadSegment, message } };
}

/** Build one possession transcript per active key in prospective descriptor claims. */
export function descriptorPossessionSigningInputs(claims: unknown, options: VerificationOptions = {}): Result<SigningRequest[]> {
  const plain = descriptorJsonInput(claims, options);
  if (!plain.ok) return plain;
  const { value, limits } = plain.value;
  if (!isRecord(value) || value.protocol_revision !== 9) return fail("descriptor_invalid");
  let text: string;
  try {
    text = canonical(value);
  } catch (error) {
    return fail(error instanceof Error ? error.message : "invalid_type");
  }
  const decoded = decodeJsonText(text, limits);
  if (!decoded.ok) return decoded;
  const error = descriptorClaimsError(value, true);
  if (error) return fail(error);
  const digest = possessionContentDigest(value);
  const requests: SigningRequest[] = [];
  for (const { thumbprint, key } of possessionKeys(value)) {
    const row = ALG_ROWS.find((candidate) => candidate.name === key.algorithm)!;
    if (!validPublicKey(key.public_key, row)) return fail("descriptor_key_invalid");
    requests.push({
      purpose: "descriptor_possession", kind: "party_descriptor", protocol_revision: 9,
      kid: key.key_id, alg: key.algorithm, transcript: possessionTranscript(digest, thumbprint, key.algorithm),
    });
  }
  return ok(requests);
}

export function descriptorSigningInput(kid: string, claims: AnyRecord, algorithm?: string): ProducerResult {
  const plain = plainVerificationInputs({}, [kid, claims, algorithm], 1);
  if (!plain.ok) return plain;
  [kid, claims, algorithm] = plain.value;
  return buildSigningInput("descriptor", kid, claims, algorithm);
}

export function receiptSigningInput(kid: string, claims: AnyRecord, algorithm?: string): ProducerResult {
  const plain = plainVerificationInputs({}, [kid, claims, algorithm], 1);
  if (!plain.ok) return plain;
  [kid, claims, algorithm] = plain.value;
  return buildSigningInput("receipt", kid, claims, algorithm);
}

// Set-aware producers check the outer context, then build the signing input
// before validating the contents of the set and applying the refusal rules.
export function acceptanceSigningInput(kid: string, claims: AnyRecord, chainInput: AnyRecord, algorithm?: string): ProducerResult {
  return setSigningInput("acceptance", kid, claims, chainInput, algorithm);
}

/** Build an assignor's acceptance after checking the declared replacement. */
export function partyReplacementSigningInput(kid: string, claims: AnyRecord, chainInput: AnyRecord, algorithm?: string): ProducerResult {
  return setSigningInput("party_replacement", kid, claims, chainInput, algorithm);
}

export function terminationSigningInput(kid: string, claims: AnyRecord, chainInput: AnyRecord, algorithm?: string): ProducerResult {
  return setSigningInput("termination", kid, claims, chainInput, algorithm);
}

function setSigningInput(
  operation: "acceptance" | "party_replacement" | "termination", kid: string, claims: AnyRecord,
  chainInput: AnyRecord, algorithm?: string,
): ProducerResult {
  try {
    if (!isRecord(chainInput)) return fail("signing_input_invalid");
  } catch (_error) {
    return fail("invalid_type");
  }
  const plain = plainVerificationInputs({}, [kid, claims, algorithm], 1);
  if (!plain.ok) return plain;
  [kid, claims, algorithm] = plain.value;
  const built = buildSigningInput(operation, kid, claims, algorithm);
  if (!built.ok) return built;
  const context = plainVerificationInputs({}, [chainInput], -1, -1, { 0: CHAIN_MEMBERS });
  if (!context.ok) return context;
  const resolved = refusalChain(context.value[0]);
  if ("invalidSet" in resolved) return fail(resolved.invalidSet);
  const kind = operation === "termination" ? "termination" : "acceptance";
  const refusal = signingRefusalInChain(kind, kid, claims, resolved.chain);
  return refusal.ok ? built : refusal;
}

function decodeSigningArtifact(compact: string, limits: Limits = DEFAULT_LIMITS): Result<null> {
  const decoded = decodeJws(compact, limits);
  if (!decoded.ok) return decoded;
  const kind = (Object.keys(PRODUCER_TYPES) as Array<keyof typeof PRODUCER_TYPES>).find((one) => PRODUCER_TYPES[one] === decoded.value.header.typ);
  if (!kind) return fail("signing_input_invalid");
  const checked = signingClaims(kind, decoded.value.payload);
  if (!checked.ok) return checked;
  return kind === "descriptor" ? verifyPossession(decoded.value.payload, descriptorContentDigest(decoded.value), DEFAULT_SETTINGS.profile) : ok(null);
}

// Assemble a validated signing input and its exact raw signature (the
// reference assemble): registry-row length, full artifact decode, size gate.
export function assembleCompact(input: SigningInput, signature: Buffer): { ok: true; compact: string } | { ok: false; code: string } {
  const plain = plainVerificationInputs({}, [input, signature], -1, -1, { 0: FRAMING_MEMBERS });
  if (!plain.ok) return plain.code === "limit_exceeded" ? fail("signing_input_invalid") : plain;
  [input, signature] = plain.value;
  return assembleUnderLimits(input, signature, DEFAULT_LIMITS);
}

function assembleUnderLimits(input: SigningInput, signature: Buffer, limits: Limits): { ok: true; compact: string } | { ok: false; code: string } {
  if (!input || typeof input !== "object" || !Buffer.isBuffer(signature)) return { ok: false, code: "invalid_type" };
  // The input is a struct the producer minted: the message must BE the
  // protected/payload framing (a caller-modified copy is invalid, never
  // silently assembled).
  if (typeof input.alg !== "string" || typeof input.protectedSegment !== "string" || typeof input.payloadSegment !== "string" ||
      !Buffer.isBuffer(input.message) || input.message.toString("utf8") !== `${input.protectedSegment}.${input.payloadSegment}`) {
    return { ok: false, code: "signing_input_invalid" };
  }
  const row = ALG_ROWS.find((one) => one.name === input.alg);
  if (!row) return { ok: false, code: "algorithm_unsupported" };
  if (signature.length !== row.signatureBytes) return { ok: false, code: "signature_invalid" };
  const compact = `${input.message.toString("utf8")}.${signature.toString("base64url")}`;
  if (Buffer.byteLength(compact) > limits.max_bytes) return { ok: false, code: "signing_input_invalid" };
  const decoded = decodeSigningArtifact(compact, limits);
  if (!decoded.ok) return { ok: false, code: "signing_input_invalid" };
  return { ok: true, compact };
}

// ---------------------------------------------------------------------------
// The honest-signer refusal boundary (R1-R3 from the reference producers).
// Pure set-aware gates over the caller's OWN verified view: the view must
// first pass the full chain discipline (a view that fails is invalid input,
// never a refusal), then the claims are bound against that verified chain.
// Holder-side signers run these BEFORE any key is used; a refusal means the
// claims contradict the caller's own evidence. The rule that fired is
// deliberately not surfaced — one opaque signing_refused code, mirroring the
// reference. These functions never verify signatures themselves and never
// authorize anything.
// ---------------------------------------------------------------------------

export type RefusalResult = { ok: true } | { ok: false; code: string };

function refused(): RefusalResult {
  return { ok: false, code: "signing_refused" };
}

// The producer build gate these checks assume already ran upstream in the
// reference: fields the refusal rules consume must be well-typed, or the
// caller gets the typed producer code instead of a refusal.
function refusalClaimsShape(claims: AnyRecord, stringFields: string[], integerFields: string[]): boolean {
  if (!claims || typeof claims !== "object" || Array.isArray(claims)) return false;
  return stringFields.every((field) => typeof claims[field] === "string") &&
    integerFields.every((field) => typeof claims[field] === "number" && Number.isInteger(claims[field]));
}

// A non-object view mirrors the reference producer's non-ArtifactSet arm
// (the typed producer code); an object that fails the chain discipline is
// the caller's invalid set. Neither may throw out of the refusal boundary.
function refusalChain(chainInput: AnyRecord): { chain: ChainView } | { invalidSet: string } {
  if (!chainInput || typeof chainInput !== "object" || Array.isArray(chainInput)) return { invalidSet: "signing_input_invalid" };
  const chain = chainFromInput(chainInput);
  return chain.ok ? { chain: chain.value } : { invalidSet: chain.code };
}

function signingRefusalInChain(kind: "acceptance" | "termination", kid: string, claims: AnyRecord, chain: ChainView): RefusalResult {
  const refusal = kind === "acceptance" ? acceptanceRefusalInChain(claims, chain) : terminationRefusalInChain(claims, chain);
  if (!refusal.ok) return refusal;
  const descriptor = chain.descriptors.descriptors.find((one: AnyRecord) => one.digest === claims.party_descriptor_digest);
  return scopeForKey(descriptor?.payload, kid, claims.party_role, kind).scope_status === "outside" ? refused() : refusal;
}

function refusalPartyMatches(revision: { value: AnyRecord }, claims: AnyRecord): boolean {
  return (revision.value.parties as AnyRecord[]).some(
    (party) => party.role === claims.party_role && party.party_descriptor_digest === claims.party_descriptor_digest,
  );
}

// Walk up the candidate's prev links through the whole verified revision
// index; the verified chain guarantees strictly decreasing numbers, so the
// walk terminates. Identity is ancestry (re-accepting a head covers itself).
function refusalAncestorOf(candidate: string, target: string, byDigest: Map<string, any>): boolean {
  if (candidate === target) return true;
  const previous = byDigest.get(candidate)?.value.prev_revision_digest;
  return typeof previous === "string" ? refusalAncestorOf(previous, target, byDigest) : false;
}

export function acceptanceRefusal(claims: AnyRecord, chainInput: AnyRecord): RefusalResult {
  const plain = plainVerificationInputs({}, [claims, chainInput], 0, -1, { 1: CHAIN_MEMBERS });
  if (!plain.ok) return plain;
  [claims, chainInput] = plain.value;
  if (!refusalClaimsShape(claims, ["revision_digest", "charter_id", "party_role", "party_descriptor_digest"], ["revision_number"])) {
    return { ok: false, code: "signing_input_invalid" };
  }
  const resolved = refusalChain(chainInput);
  if ("invalidSet" in resolved) return { ok: false, code: resolved.invalidSet };
  return acceptanceRefusalInChain(claims, resolved.chain);
}

function acceptanceRefusalInChain(claims: AnyRecord, chain: ChainView): RefusalResult {

  // R1 claims-truth: the named revision exists and every coordinate binds.
  const revision = chain.revisions.find((one: any) => one.digest === claims.revision_digest);
  if (!revision) return refused();
  const partyMatches = acceptanceBindingMatches(revision, claims);
  if (claims.replacement_role !== undefined && !partyMatches) return fail("acceptance_claims_mismatch");
  const charterId = revision.value.charter_id || revision.digest;
  if (claims.charter_id !== charterId ||
      claims.revision_number !== revision.value.revision_number ||
      (revision.value.prev_revision_digest || undefined) !== (claims.prev_revision_digest || undefined) ||
      (claims.protocol_revision === 8) !== (revision.value.protocol_revision === 8) ||
      !partyMatches) {
    return refused();
  }
  const predecessor = chain.accepted.find((one) => one.digest === revision.value.prev_revision_digest);
  if (revision.value.revision_number !== 1 && (!predecessor ||
      (revision.value.supersedes ?? []).some((digest: string) => !chain.acceptedDigests.includes(digest)))) return refused();
  const ordinaryAssignmentAssent = claims.replacement_role === undefined && replacements(revision.value).length > 0;
  if (!ordinaryAssignmentAssent && acceptanceParticipationReason(claims, revision, predecessor) !== null) return refused();

  // R2 no-equivocation: no existing acceptance holds this charter/number
  // coordinate for a different revision.
  const equivocation = chain.acceptances.some((one: any) =>
    one.claims.charter_id === claims.charter_id &&
    one.claims.revision_number === claims.revision_number &&
    one.claims.revision_digest !== claims.revision_digest,
  );
  if (equivocation) return refused();

  // R3 ancestry coverage: every maximum accepted head is superseded by the
  // candidate or an ancestor of it (an empty accepted set covers trivially).
  const maximum = Math.max(...chain.accepted.map((one: any) => one.value.revision_number));
  const heads = chain.accepted.filter((one: any) => one.value.revision_number === maximum).map((one: any) => one.digest);
  const byDigest = new Map<string, any>(chain.revisions.map((one: any) => [one.digest, one] as [string, any]));
  const covered = heads.every((head: string) =>
    ((revision.value.supersedes as string[]) || []).includes(head) || refusalAncestorOf(revision.digest, head, byDigest),
  );
  if (!covered) return refused();

  return { ok: true };
}

export function terminationRefusal(claims: AnyRecord, chainInput: AnyRecord): RefusalResult {
  const plain = plainVerificationInputs({}, [claims, chainInput], 0, -1, { 1: CHAIN_MEMBERS });
  if (!plain.ok) return plain;
  [claims, chainInput] = plain.value;
  if (!refusalClaimsShape(claims, ["governing_revision_digest", "charter_id", "party_role", "party_descriptor_digest", "reason_code"], [])) {
    return { ok: false, code: "signing_input_invalid" };
  }
  const effectiveAt = parseTimestamp(claims.effective_at);
  if (!effectiveAt) return { ok: false, code: "signing_input_invalid" };
  const resolved = refusalChain(chainInput);
  if ("invalidSet" in resolved) return { ok: false, code: resolved.invalidSet };
  return terminationRefusalInChain(claims, resolved.chain);
}

function terminationRefusalInChain(claims: AnyRecord, chain: ChainView): RefusalResult {

  // R1 claims-truth: the named revision exists, the reason is listed in its
  // termination rules, and the signing party is one of its parties.
  const revision = chain.revisions.find((one: any) => one.digest === claims.governing_revision_digest);
  if (!revision) return refused();
  const charterId = revision.value.charter_id || revision.digest;
  if (claims.charter_id !== charterId ||
      !(revision.value.termination_rules.reason_codes as string[]).includes(claims.reason_code) ||
      (claims.protocol_revision === 8) !== (revision.value.protocol_revision === 8) ||
      !refusalPartyMatches(revision, claims) || !terminationRule(revision).roles.includes(claims.party_role)) {
    return refused();
  }

  // R3 governing coverage: the named revision must be THE unique governing
  // revision at the notice's own effective instant — a stale or contested
  // view refuses.
  if (governing(chain, parseTimestamp(claims.effective_at)!) !== revision.digest) return refused();

  return { ok: true };
}
