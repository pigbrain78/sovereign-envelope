// Command-line interface for the TypeScript reference implementation.
//
// Subcommands: keygen, seal, open, verify, vectors, negative.
// Key files share one JSON format with the Python CLI.

import * as fs from "node:fs";
import { GENESIS_DIGEST, EnvelopeError, openEnvelope, seal, verifyChain, verifyEnvelope } from "./envelope.js";
import {
  Identity,
  generateIdentity,
  loadIdentityFile,
  loadPublicIdentityFile,
  saveIdentity,
  savePublicIdentity,
} from "./keys.js";
import { checkVector, loadNegativeVectors, loadVectors, openNegativeVector } from "./vectors.js";

function readJson(filePath: string): any {
  return JSON.parse(fs.readFileSync(filePath, "utf-8"));
}

function readJsonl(filePath: string): any[] {
  return fs
    .readFileSync(filePath, "utf-8")
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));
}

function writeJson(filePath: string, value: unknown): void {
  fs.writeFileSync(filePath, JSON.stringify(value, null, 2) + "\n", "utf-8");
}

function argValue(args: string[], name: string): string | undefined {
  const index = args.indexOf(name);
  return index >= 0 && index + 1 < args.length ? args[index + 1] : undefined;
}

function hasFlag(args: string[], name: string): boolean {
  return args.includes(name);
}

function cmdKeygen(args: string[]): number {
  const out = argValue(args, "--out");
  if (!out) throw new Error("--out is required");
  const identity = generateIdentity();
  saveIdentity(identity, `${out}/identity.json`);
  savePublicIdentity(identity.public(), `${out}/identity.pub.json`);
  console.log(
    JSON.stringify({
      ed25519_key_id: identity.ed25519KeyId,
      p256_key_id: identity.p256KeyId,
      key_source: "generated",
    }),
  );
  return 0;
}

function cmdSeal(args: string[]): number {
  const senderKey = argValue(args, "--sender-key");
  const recipientPub = argValue(args, "--recipient-pub");
  const input = argValue(args, "--in");
  const output = argValue(args, "--out");
  if (!senderKey || !recipientPub || !input || !output) {
    throw new Error("--sender-key, --recipient-pub, --in and --out are required");
  }
  const sender = loadIdentityFile(senderKey);
  const recipient = loadPublicIdentityFile(recipientPub);
  const payload = readJson(input);
  const envelope = seal(payload, sender, recipient, {
    prevDigest: argValue(args, "--prev-digest") ?? GENESIS_DIGEST,
    eventType: argValue(args, "--event-type") ?? "envelope.sealed",
    traceId: argValue(args, "--trace-id"),
    createdAt: argValue(args, "--created-at"),
    expiresAt: argValue(args, "--expires-at"),
  });
  if (hasFlag(args, "--append")) {
    fs.appendFileSync(output, JSON.stringify(envelope) + "\n", "utf-8");
  } else {
    writeJson(output, envelope);
  }
  console.log(JSON.stringify({ digest: envelope.digest, seal_id: envelope.seal_id }));
  return 0;
}

function cmdOpen(args: string[]): number {
  const recipientKey = argValue(args, "--recipient-key");
  const senderPub = argValue(args, "--sender-pub");
  const input = argValue(args, "--in");
  if (!recipientKey || !senderPub || !input) {
    throw new Error("--recipient-key, --sender-pub and --in are required");
  }
  const recipient = loadIdentityFile(recipientKey);
  const senderPublic = loadPublicIdentityFile(senderPub);
  const envelope = readJson(input);
  try {
    const payload = openEnvelope(envelope, recipient, senderPublic, {
      expectedPrevDigest: argValue(args, "--prev-digest") ?? GENESIS_DIGEST,
    });
    console.log(JSON.stringify(payload));
    return 0;
  } catch (err) {
    if (err instanceof EnvelopeError) {
      console.error(`open failed: ${err.code}: ${err.message}`);
      return 1;
    }
    throw err;
  }
}

function cmdVerify(args: string[]): number {
  const input = argValue(args, "--in");
  const senderPub = argValue(args, "--sender-pub");
  if (!input) throw new Error("--in is required");
  const senderPublic = senderPub ? loadPublicIdentityFile(senderPub) : undefined;
  const envelopes = readJsonl(input);
  if (envelopes.length === 1 && hasFlag(args, "--single")) {
    const result = verifyEnvelope(envelopes[0], senderPublic);
    console.log(JSON.stringify(result));
    return result.ok ? 0 : 1;
  }
  const result = verifyChain(envelopes, senderPublic);
  console.log(JSON.stringify(result));
  return result.valid ? 0 : 1;
}

function cmdVectors(args: string[]): number {
  const fixtures = argValue(args, "--fixtures");
  if (!fixtures) throw new Error("--fixtures is required");
  const vectors = loadVectors(fixtures);
  let reproduced = 0;
  for (const vector of vectors) {
    const { ok, mismatches } = checkVector(vector);
    if (ok) reproduced++;
    else console.error(`FAIL ${vector.name}: ${mismatches.join("; ")}`);
  }
  console.log(`vectors reproduced: ${reproduced}/${vectors.length}`);
  return reproduced === vectors.length ? 0 : 1;
}

function cmdNegative(args: string[]): number {
  const fixtures = argValue(args, "--fixtures");
  if (!fixtures) throw new Error("--fixtures is required");
  const vectors = loadNegativeVectors(fixtures);
  let matched = 0;
  for (const vector of vectors) {
    const got = openNegativeVector(vector);
    const expected = vector.expected_error;
    const status = got === expected ? "OK" : "FAIL";
    if (got === expected) matched++;
    console.log(`${status} ${vector.name}: ${got} (expected ${expected})`);
  }
  console.log(`negative vectors matched: ${matched}/${vectors.length}`);
  return matched === vectors.length ? 0 : 1;
}

export function main(argv: string[]): number {
  const [command, ...args] = argv;
  switch (command) {
    case "keygen":
      return cmdKeygen(args);
    case "seal":
      return cmdSeal(args);
    case "open":
      return cmdOpen(args);
    case "verify":
      return cmdVerify(args);
    case "vectors":
      return cmdVectors(args);
    case "negative":
      return cmdNegative(args);
    default:
      console.error(
        "usage: sev <keygen|seal|open|verify|vectors|negative> [options]",
      );
      return 2;
  }
}

const exitCode = main(process.argv.slice(2));
process.exit(exitCode);
