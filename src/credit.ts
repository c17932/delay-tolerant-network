import { createPublicKey, randomBytes, sign, verify } from "node:crypto";
import type { Identity, PublicIdentity } from "./index.js";
import { validatePublicIdentity } from "./index.js";

/**
 * A signed transfer of bit-moment credit. `from` holds credit at the node `at`
 * (earned by storing that node's data) and hands `amount` byte-seconds of it to
 * `to`, who redeems it at `at`. Anyone can issue one; dedicated storage nodes
 * use them to sell the credit they harvest.
 */
export interface CreditNote {
  readonly from: PublicIdentity;
  readonly to: string;
  readonly at: string;
  readonly amount: number;
  readonly expiresAt: number;
  readonly nonce: string;
  readonly signature: string;
}

export interface CreditNoteTerms {
  readonly to: string;
  readonly at: string;
  readonly amount: number;
  readonly expiresAt: number;
}

function payload(note: Omit<CreditNote, "signature">): Buffer {
  return Buffer.from(
    ["dtn-credit-v1", note.from.id, note.to, note.at, note.amount, note.expiresAt, note.nonce].join("\n")
  );
}

export function issueCreditNote(identity: Identity, terms: CreditNoteTerms): CreditNote {
  if (!Number.isFinite(terms.amount) || terms.amount <= 0 || !Number.isFinite(terms.expiresAt)) {
    throw new Error("Credit note amount and expiry must be valid");
  }
  const unsigned = {
    from: identity.publicIdentity,
    to: terms.to,
    at: terms.at,
    amount: terms.amount,
    expiresAt: terms.expiresAt,
    nonce: randomBytes(16).toString("base64url")
  };
  return {
    ...unsigned,
    signature: sign(null, payload(unsigned), identity.signingPrivateKey).toString("base64url")
  };
}

/** Throws unless the note is well formed, signed by its issuer and unexpired. */
export function verifyCreditNote(note: CreditNote, now: number): void {
  if (
    typeof note !== "object" || note === null ||
    typeof note.to !== "string" || typeof note.at !== "string" ||
    typeof note.nonce !== "string" || note.nonce.length === 0 || note.nonce.length > 64 ||
    typeof note.signature !== "string" ||
    typeof note.amount !== "number" || !Number.isFinite(note.amount) || note.amount <= 0 ||
    typeof note.expiresAt !== "number" || !Number.isFinite(note.expiresAt)
  ) {
    throw new Error("Credit note is malformed");
  }
  validatePublicIdentity(note.from);
  if (note.expiresAt <= now) {
    throw new Error("Credit note has expired");
  }
  const key = createPublicKey({
    key: Buffer.from(note.from.signingKey, "base64url"),
    format: "der",
    type: "spki"
  });
  if (!verify(null, payload(note), key, Buffer.from(note.signature, "base64url"))) {
    throw new Error("Credit note signature is invalid");
  }
}
