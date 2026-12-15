// Receipt versions r3, r4, r5-draft and r6-draft (0.1.7). The r6-draft vectors are the public verifier's test vectors
// (hashes, signatures and the public half of their test keys).
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { verifyL1, signingPayload, checkFormat } from "../src/receipt.js";
import { importJwk } from "../src/keys.js";

const FIX = new URL("../vectors/", import.meta.url).pathname;
const join = (a: string, b: string) => a + b;
const b64u = (b: Uint8Array) => Buffer.from(b).toString("base64url");
async function signer() {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const key = await importJwk({ kty: "OKP", crv: "Ed25519", x: jwk.x! } as any, "test");
  const sign = async (f: Record<string, unknown>) => { const r: Record<string, unknown> = { ...f, key_id: key.keyId }; r.signature = b64u(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, signingPayload(r) as BufferSource))); return r; };
  return { key, sign };
}
const H = (c: string) => c.repeat(64);
const R5 = { receipt_version: "r5-draft", receipt_id: "rcpt_000000000000000000000005", issued_at: "2026-12-01T00:00:00Z", tenant_id: "t", model_id: "qwen3.6-35b-a3b-n1",
  profile: "icsn/q36-35b-n1hyb-pt16/v1", profile_hash: "c2357cc5aa6371b3e394cd236d09dce7d836a3f9a80b8bcba10bc1a0b51c3162",
  weights_hash: "e7f99e9dd3b05871a2dae716dce9bef4eeb2cdbdc905d9acfe2251a185d01a8c", weights_sum: "e7f99e9dd3b05871a2dae716dce9bef4eeb2cdbdc905d9acfe2251a185d01a8c",
  engine_build: "b", privacy: "hash_only", prompt_hash: H("a"), params_hash: H("b"), decoding: "greedy", prompt_tokens: 3, output_tokens: 2, output_token_hash: H("c"),
  log_format: "idemcore-log/v2", log_chain: H("d"), log_ref: "idemcore://log/x", variant: 0, engine_version: "e", finish_reason: "stop" };
const R2BASE = { receipt_id: "rcpt_000000000000000000000004", issued_at: "2026-12-01T00:00:00Z", tenant_id: "t", model_id: "m", weights_hash: H("1"), engine_version: "e",
  engine_build: "b", privacy: "full", prompt_hash: H("2"), params_hash: H("3"), variant: 0, decoding: "greedy", prompt_tokens: 3, output_tokens: 2, output_token_hash: H("4"),
  chain_digest: H("5"), chain_check: "0123456789abcdef", log_ref: "idemcore://log/y" };

describe("receipt versions r3, r4, r5-draft, r6-draft", () => {
  it("r6-draft public test vectors verify with their test key; a changed field fails", async () => {
    const key = await importJwk(JSON.parse(readFileSync(join(FIX, "r6_draft_test_key.jwk.json"), "utf8")), "test");
    for (const f of ["r6_draft_receipt.json"]) {
      const r = JSON.parse(readFileSync(join(FIX, f), "utf8"));
      const ok = await verifyL1(r, [key]); expect(ok.errors).toEqual([]); expect(ok.ok).toBe(true);
      expect((await verifyL1({ ...r, output_tokens: r.output_tokens + 1 }, [key])).errors).toEqual(["signature does not verify"]);
      expect(checkFormat({ ...r, chain_digest: H("0") })).toContain("unknown field chain_digest");
    }
  });
  it("r6-draft optional-field vector: signature verifies, but its attachment entries are not the issuer's attachment shape (the CLI follows the issuing API's strict check)", async () => {
    const key = await importJwk(JSON.parse(readFileSync(join(FIX, "r6_draft_optional_key.jwk.json"), "utf8")), "test");
    const r = JSON.parse(readFileSync(join(FIX, "r6_draft_receipt_optional.json"), "utf8"));
    const res = await verifyL1(r, [key]);
    expect(res.errors.length).toBeGreaterThan(0); expect(res.errors.every((e: string) => e.startsWith("attachments[0]"))).toBe(true);
    const { attachments: _a, ...noAtt } = r; expect(checkFormat(noAtt)).toEqual([]);
  });
  it("r5-draft: signed receipt with the published profile pins verifies; wrong pins, unknown profile and extra fields fail", async () => {
    const { key, sign } = await signer();
    expect((await verifyL1(await sign(R5), [key])).ok).toBe(true);
    expect((await verifyL1(await sign({ ...R5, profile_hash: H("e") }), [key])).errors).toEqual(["profile_hash mismatch"]);
    expect((await verifyL1(await sign({ ...R5, weights_sum: H("e") }), [key])).errors).toEqual(["weights pins do not match the profile"]);
    expect((await verifyL1(await sign({ ...R5, profile: "x/y/v1" }), [key])).errors).toEqual(["unknown profile x/y/v1"]);
    expect((await verifyL1(await sign({ ...R5, request_id: "r" }), [key])).errors).toContain("unknown field request_id");
    const { finish_reason: _f, ...noFinish } = R5;
    expect((await verifyL1(await sign(noFinish), [key])).errors).toContain("missing field finish_reason");
    const good = await sign(R5);
    expect((await verifyL1({ ...good, prompt_tokens: 4 }, [key])).errors).toEqual(["signature does not verify"]);
  });
  it("r4 needs log_format + log_chain on top of r2; r3 needs attachments", async () => {
    const { key, sign } = await signer();
    expect((await verifyL1(await sign({ receipt_version: "r4", ...R2BASE, log_format: "idemcore-log/v2", log_chain: H("6") }), [key])).ok).toBe(true);
    expect((await verifyL1(await sign({ receipt_version: "r4", ...R2BASE }), [key])).errors).toContain("missing field log_format");
    const att = [{ id: "att_" + "0".repeat(24), sha256: H("7"), bytes: 10, mime: "image/png", width: 1, height: 1, uploaded_at: "2026-12-01T00:00:00Z" }];
    expect((await verifyL1(await sign({ receipt_version: "r3", ...R2BASE, attachments: att }), [key])).ok).toBe(true);
    expect((await verifyL1(await sign({ receipt_version: "r3", ...R2BASE }), [key])).errors).toContain("missing field attachments");
    expect((await verifyL1(await sign({ receipt_version: "r3", ...R2BASE, attachments: [{ ...att[0], mime: "image/gif" }] }), [key])).errors[0]).toMatch(/mime/);
    expect((await verifyL1(await sign({ receipt_version: "r2", ...R2BASE, attachments: att }), [key])).errors).toContain("unknown field attachments");
  });
});

