// r3, r4, r5-draft and r6-draft added in 0.1.7 (same rules as the issuing idemcore-api and the idemcore CLI 0.3.x verifier).
// Offline verification of Idemcore receipts r1 and r2 (L1 signature, L2 chain, disclosure).
// r2 renames three r1 fields (one of them seed→variant); signing is identical.
import { canonicalBytes, canonicalString } from "./canonical.js";
import { isSafeWholeNumber } from "./whole.js";
import { b64uDec, concat, utf8 } from "./bytes.js";
import { logDigests, promptHash, textHash, tokenHash } from "./hash.js";
import type { TrustedKey } from "./keys.js";

export const RECEIPT_VERSION = "r2";
export const RECEIPT_VERSIONS = ["r1", "r2", "r3", "r4", "r5-draft", "r6-draft"];
/** Versions that use the r2 field names (variant, chain_check, engine_version). */
export const r2Names = (v: unknown) => v === "r2" || v === "r3" || v === "r4" || v === "r5-draft" || v === "r6-draft";
export const LOG_V2_FORMAT = "idemcore-log/v2";
const SIG_DOMAIN = utf8("idemcore-receipt/r1\n");
const HEX64 = /^[0-9a-f]{64}$/, HEX16 = /^[0-9a-f]{16}$/;

const COMMON: Record<string, "str" | "int"> = {
  receipt_version: "str", receipt_id: "str", issued_at: "str", tenant_id: "str", model_id: "str",
  weights_hash: "str", engine_build: "str", privacy: "str", prompt_hash: "str",
  params_hash: "str", decoding: "str", prompt_tokens: "int", output_tokens: "int",
  output_token_hash: "str", chain_digest: "str", log_ref: "str", key_id: "str", signature: "str",
};
const REQUIRED_R2: Record<string, "str" | "int"> = { ...COMMON, variant: "int", chain_check: "str", engine_version: "str" };
// r1 receipts carry two more string fields under their earlier names (the r2 chain_check and
// engine_version); they are bound by the signature.
const REQUIRED_R1: Record<string, "str" | "int"> = { ...COMMON, seed: "int" };
const R1_LEGACY_COUNT = 2;
// output_text_hash is a proposed optional field (see EMBED_SPEC in the extension repo).
const OPTIONAL: Record<string, "str"> = { finish_reason: "str", request_id: "str", output_text_hash: "str" };
const HASH_FIELDS = ["weights_hash", "prompt_hash", "params_hash", "output_token_hash", "chain_digest"];
/** r4: the format v2 log the receipt commits to (besides the v1 commitments). */
const REQUIRED_R4_EXTRA: Record<string, "str"> = { log_format: "str", log_chain: "str" };
/** r6-draft: r2 fields without the v1 commitments (chain_digest, chain_check), plus the format v2 log. */
const REQUIRED_R6: Record<string, "str" | "int"> = Object.fromEntries([
  ...Object.entries(REQUIRED_R2).filter(([k]) => k !== "chain_digest" && k !== "chain_check"), ...Object.entries(REQUIRED_R4_EXTRA)]);
const HASH_FIELDS_R6 = ["weights_hash", "prompt_hash", "params_hash", "output_token_hash", "log_chain"];
/** r5-draft (N1 Verdict): every field required, no optional fields. */
const REQUIRED_R5: Record<string, "str" | "int"> = {
  receipt_version: "str", receipt_id: "str", issued_at: "str", tenant_id: "str", model_id: "str", profile: "str",
  profile_hash: "str", weights_hash: "str", weights_sum: "str", engine_build: "str", privacy: "str", prompt_hash: "str",
  params_hash: "str", decoding: "str", prompt_tokens: "int", output_tokens: "int", output_token_hash: "str", log_format: "str",
  log_chain: "str", log_ref: "str", variant: "int", engine_version: "str", finish_reason: "str", key_id: "str", signature: "str",
};
const HASH_FIELDS_R5 = ["weights_hash", "weights_sum", "profile_hash", "prompt_hash", "params_hash", "output_token_hash", "log_chain"];
/** Published N1 profile pins (profile id -> model and pinned hashes). A receipt's profile_hash, weights_hash, weights_sum and
 *  model_id must equal its profile's pins, as the API checks. Only the pins ship here, not the profile descriptor. */
export const N1_PROFILE_PINS: Record<string, { model_id: string; profile_hash: string; weights_sha256: string; weights_sum: string }> = {
  "icsn/q36-35b-n1hyb-pt16/v1": {
    model_id: "qwen3.6-35b-a3b-n1",
    profile_hash: "c2357cc5aa6371b3e394cd236d09dce7d836a3f9a80b8bcba10bc1a0b51c3162",
    weights_sha256: "e7f99e9dd3b05871a2dae716dce9bef4eeb2cdbdc905d9acfe2251a185d01a8c",
    weights_sum: "e7f99e9dd3b05871a2dae716dce9bef4eeb2cdbdc905d9acfe2251a185d01a8c",
  },
};
const RFC3339 = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z$/;
const MAX_ATTACHMENTS = 10;
const ATT_MIMES = new Set(["image/jpeg", "image/png", "image/webp", "image/heic", "image/heif"]);
/** Format errors for an r3/r4/r6 attachments array (signed image evidence). */
export function checkAttachments(v: unknown): string[] {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_ATTACHMENTS) return ["attachments must be an array of 1-" + MAX_ATTACHMENTS + " entries"];
  const errs: string[] = [], seen = new Set<string>();
  v.forEach((a, i) => {
    const p = "attachments[" + i + "]";
    if (typeof a !== "object" || a === null || Array.isArray(a)) { errs.push(p + " is not an object"); return; }
    const o = a as Record<string, unknown>;
    for (const k of Object.keys(o)) if (!["id", "sha256", "bytes", "mime", "width", "height", "uploaded_at", "exif"].includes(k)) errs.push(p + ": unknown field " + k);
    if (typeof o.id !== "string" || !/^att_[0-9a-f]{24}$/.test(o.id)) errs.push(p + ".id is invalid");
    else if (seen.has(o.id)) errs.push(p + ".id is duplicated"); else seen.add(o.id);
    if (typeof o.sha256 !== "string" || !HEX64.test(o.sha256)) errs.push(p + ".sha256 must be 64 lowercase hex");
    for (const k of ["bytes", "width", "height"]) if (!Number.isSafeInteger(o[k]) || (o[k] as number) < 1) errs.push(p + "." + k + " must be a positive int");
    if (typeof o.mime !== "string" || !ATT_MIMES.has(o.mime)) errs.push(p + ".mime is not a supported image format");
    if (typeof o.uploaded_at !== "string" || !RFC3339.test(o.uploaded_at)) errs.push(p + ".uploaded_at must be RFC 3339 UTC (Z)");
    if ("exif" in o) {
      const e = o.exif as Record<string, unknown>;
      if (typeof e !== "object" || e === null || Array.isArray(e) || !Object.keys(e).length) errs.push(p + ".exif must be a non-empty object");
      else for (const [k, x] of Object.entries(e)) {
        if (!["datetime_original", "make", "model"].includes(k)) errs.push(p + ".exif: unknown field " + k);
        else if (typeof x !== "string" || !x || x.length > 64) errs.push(p + ".exif." + k + " must be a string (max 64)");
      }
    }
  });
  return errs;
}
function typed(o: Record<string, unknown>, req: Record<string, "str" | "int">): string[] {
  const errs: string[] = [];
  for (const [k, t] of Object.entries(req)) {
    if (!(k in o)) errs.push("missing field " + k);
    else if (t === "int" ? !isSafeWholeNumber(o[k]) : typeof o[k] !== "string") errs.push("field " + k + " must be " + t);
  }
  return errs;
}
function tail(o: Record<string, unknown>, errs: string[]): string[] {
  if (o.privacy !== "hash_only" && o.privacy !== "full") errs.push("privacy must be hash_only or full");
  if ((o.prompt_tokens as number) < 1 || (o.output_tokens as number) < 0) errs.push("token counts out of range");
  if (!RFC3339.test(o.issued_at as string)) errs.push("issued_at must be RFC 3339 UTC (Z)");
  try { canonicalString(o); } catch (e) { errs.push((e as Error).message); }
  return errs;
}
function checkFormatR6(o: Record<string, unknown>): string[] {
  const errs = typed(o, REQUIRED_R6);
  for (const k of Object.keys(o)) if (!(k in REQUIRED_R6) && !(k in OPTIONAL) && k !== "attachments") errs.push("unknown field " + k);
  if ("attachments" in o) errs.push(...checkAttachments(o.attachments));
  for (const k of Object.keys(OPTIONAL)) if (k in o && typeof o[k] !== "string") errs.push("field " + k + " must be str");
  if (errs.length) return errs;
  for (const k of HASH_FIELDS_R6) if (!HEX64.test(o[k] as string)) errs.push(k + " must be 64 lowercase hex");
  if ("output_text_hash" in o && !HEX64.test(o.output_text_hash as string)) errs.push("output_text_hash must be 64 lowercase hex");
  if (o.log_format !== LOG_V2_FORMAT) errs.push("log_format must be " + LOG_V2_FORMAT);
  return tail(o, errs);
}
function checkFormatR5(o: Record<string, unknown>): string[] {
  const errs = typed(o, REQUIRED_R5);
  for (const k of Object.keys(o)) if (!(k in REQUIRED_R5)) errs.push("unknown field " + k);
  if (errs.length) return errs;
  for (const k of HASH_FIELDS_R5) if (!HEX64.test(o[k] as string)) errs.push(k + " must be 64 lowercase hex");
  if (o.log_format !== LOG_V2_FORMAT) errs.push("log_format must be " + LOG_V2_FORMAT);
  return tail(o, errs);
}
/** r5-draft: the receipt must name a published N1 profile and match its pins. */
export function checkProfileR5(r: Record<string, unknown>): string[] {
  const p = N1_PROFILE_PINS[String(r.profile)];
  if (!p) return ["unknown profile " + String(r.profile)];
  if (p.profile_hash !== r.profile_hash) return ["profile_hash mismatch"];
  if (p.weights_sha256 !== r.weights_hash || p.weights_sum !== r.weights_sum) return ["weights pins do not match the profile"];
  if (p.model_id !== r.model_id) return ["model_id does not match the profile"];
  return [];
}

const r1Legacy = (r: Record<string, unknown>) =>
  Object.keys(r).filter((k) => !(k in REQUIRED_R1) && !(k in OPTIONAL)).sort();
/** Name of the 16-hex chain check field for this receipt's version (`chain_check` in r2; its earlier name in r1). */
export function chainCheckField(r: Record<string, unknown>): string {
  if (r2Names(r.receipt_version)) return "chain_check";
  for (const k of r1Legacy(r)) if (typeof r[k] === "string" && HEX16.test(r[k] as string)) return k;
  return "chain_check";
}
/** Value of an r2 field name, also for r1 receipts (variant, chain_check, engine_version read from their r1 names). */
export function receiptField(r: Record<string, unknown>, name: string): unknown {
  if (name in r || r.receipt_version !== "r1") return r[name];
  if (name === "variant") return r.seed;
  if (name === "chain_check") return r[chainCheckField(r)];
  if (name === "engine_version") {
    const rest = r1Legacy(r).filter((k) => k !== chainCheckField(r));
    return rest.length === 1 ? r[rest[0]] : undefined;
  }
  return undefined;
}

export type Receipt = Record<string, unknown>;
export interface Result { level: string; ok: boolean; errors: string[]; [k: string]: unknown }
const result = (level: string, errors: string[], extra: Record<string, unknown> = {}): Result =>
  ({ level, ok: errors.length === 0, errors, ...extra });

export function signingPayload(r: Receipt): Uint8Array {
  const { signature: _s, ...body } = r;
  return concat(SIG_DOMAIN, canonicalBytes(body));
}

export function checkFormat(r: unknown): string[] {
  if (typeof r !== "object" || r === null || Array.isArray(r)) return ["receipt is not an object"];
  const o = r as Record<string, unknown>, errs: string[] = [];
  if (!RECEIPT_VERSIONS.includes(o.receipt_version as string)) return [`unsupported receipt_version ${String(o.receipt_version)}`];
  if (o.receipt_version === "r5-draft") return checkFormatR5(o);
  if (o.receipt_version === "r6-draft") return checkFormatR6(o);
  const r3 = o.receipt_version === "r3", r4 = o.receipt_version === "r4";
  if (r3 && !("attachments" in o)) errs.push("missing field attachments");
  const REQUIRED = r2Names(o.receipt_version) ? (r4 ? { ...REQUIRED_R2, ...REQUIRED_R4_EXTRA } : REQUIRED_R2) : REQUIRED_R1, CHK = chainCheckField(o);
  for (const [k, t] of Object.entries(REQUIRED)) {
    if (!(k in o)) errs.push(`missing field ${k}`);
    else if (t === "int" ? !isSafeWholeNumber(o[k]) : typeof o[k] !== "string") errs.push(`field ${k} must be ${t}`);
  }
  const extra = Object.keys(o).filter((k) => !(k in REQUIRED) && !(k in OPTIONAL) && !((r3 || r4) && k === "attachments"));
  if ((r3 || r4) && "attachments" in o) errs.push(...checkAttachments(o.attachments));
  if (o.receipt_version === "r1") {
    const strs = extra.filter((k) => typeof o[k] === "string");
    for (const k of extra) if (!strs.includes(k)) errs.push(`unknown field ${k}`);
    if (strs.length !== R1_LEGACY_COUNT) errs.push(`r1 receipt must have ${R1_LEGACY_COUNT} more string fields, found ${strs.length}`);
  } else for (const k of extra) errs.push(`unknown field ${k}`);
  for (const k of Object.keys(OPTIONAL)) if (k in o && typeof o[k] !== "string") errs.push(`field ${k} must be str`);
  if (errs.length) return errs;
  for (const k of HASH_FIELDS) if (!HEX64.test(o[k] as string)) errs.push(`${k} must be 64 lowercase hex`);
  if ("output_text_hash" in o && !HEX64.test(o.output_text_hash as string)) errs.push("output_text_hash must be 64 lowercase hex");
  if (typeof o[CHK] !== "string" || !HEX16.test(o[CHK] as string)) errs.push(`${CHK} must be 16 lowercase hex`);
  if (r4 && o.log_format !== LOG_V2_FORMAT) errs.push("log_format must be " + LOG_V2_FORMAT);
  if (r4 && !HEX64.test(o.log_chain as string)) errs.push("log_chain must be 64 lowercase hex");
  if (o.privacy !== "hash_only" && o.privacy !== "full") errs.push("privacy must be hash_only or full");
  if ((o.prompt_tokens as number) < 1 || (o.output_tokens as number) < 0) errs.push("token counts out of range");
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z$/.test(o.issued_at as string)) errs.push("issued_at must be RFC 3339 UTC (Z)");
  try { canonicalString(o); } catch (e) { errs.push((e as Error).message); }
  return errs;
}

export async function verifyL1(r: unknown, keys: TrustedKey[]): Promise<Result> {
  const errs = checkFormat(r);
  if (errs.length) return result("L1", errs);
  const rc = r as Receipt;
  const profileErrs = rc.receipt_version === "r5-draft" ? checkProfileR5(rc) : [];
  const pk = keys.find((k) => k.keyId === rc.key_id);
  if (profileErrs.length) return result("L1", [...profileErrs, ...(pk ? [] : ["unknown key_id " + String(rc.key_id) + " (not in the trusted key set)"])]);
  if (!pk) return result("L1", [`unknown key_id ${String(rc.key_id)} (not in the trusted key set)`]);
  let sig: Uint8Array;
  try { sig = b64uDec(rc.signature as string); } catch { return result("L1", ["signature is not base64url"]); }
  if (sig.length !== 64 || !(await pk.verify(sig, signingPayload(rc)))) return result("L1", ["signature does not verify"]);
  return result("L1", [], { key_id: pk.keyId, key_source: pk.source });
}

export async function verifyL2(r: Receipt, logText: string): Promise<Result> {
  let d;
  try { d = await logDigests(logText); } catch (e) { return result("L2", [`log parse error: ${(e as Error).message}`]); }
  const errs: string[] = [];
  if (d.chain_digest !== r.chain_digest) errs.push("chain_digest mismatch");
  const want = Number(r.prompt_tokens ?? 0) + Number(r.output_tokens ?? 0);
  if (d.positions !== want) errs.push(`log covers ${d.positions} positions, receipt says ${want}`);
  return result("L2", errs, { positions: d.positions });
}

export interface Disclosure { messages?: unknown; outputIds?: number[]; outputText?: string; salt?: Uint8Array | null }

export async function verifyDisclosure(r: Receipt, d: Disclosure): Promise<Result> {
  const salt = r.privacy === "full" ? new Uint8Array(0) : d.salt;
  if (salt == null) return result("disclosure", ["salt required for hash_only receipts"]);
  const errs: string[] = [], checked: string[] = [];
  if (d.messages !== undefined) {
    checked.push("prompt_hash");
    if ((await promptHash(d.messages, salt)) !== r.prompt_hash) errs.push("prompt_hash mismatch");
  }
  if (d.outputIds !== undefined) {
    checked.push("output_token_hash");
    if ((await tokenHash(d.outputIds, salt)) !== r.output_token_hash) errs.push("output_token_hash mismatch");
  }
  if (d.outputText !== undefined) {
    if (typeof r.output_text_hash !== "string") {
      errs.push("receipt has no output_text_hash; displayed text cannot be bound (use output token ids instead)");
    } else {
      checked.push("output_text_hash");
      if ((await textHash(d.outputText, salt)) !== r.output_text_hash) errs.push("output_text_hash mismatch");
    }
  }
  return result("disclosure", errs, { checked });
}
