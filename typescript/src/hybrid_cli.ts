// EXPERIMENTAL hybrid stanza helper CLI (HPKE-inspired prototype;
// not RFC 9180 HPKE, not X-Wing). Used by python/hybrid_demo.py and
// tools/cross-check.sh to prove live cross-language seal/open.
// Not part of the v2 envelope CLI surface.
//
//   hybrid_cli.ts keygen --out <dir>
//   hybrid_cli.ts seal --recipient-pub <file> --in <payload.json>
//       --out <stanza.json> --purpose <p>
//       --approval-context-json <json> --expires-at <iso>
//   hybrid_cli.ts open --recipient-key <file> --in <stanza.json>
//       [--expected-purpose <p>]

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  HybridPublicKey,
  HybridRecipientKey,
  generateHybridRecipientKey,
  openHybrid,
  sealHybrid,
} from "./hybrid.js";
import { EnvelopeError } from "./envelope.js";

function flag(args: string[], name: string): string {
  const idx = args.indexOf(name);
  if (idx < 0 || idx + 1 >= args.length) throw new Error(`missing ${name}`);
  return args[idx + 1];
}

function main(): number {
  const [command, ...args] = process.argv.slice(2);
  try {
    if (command === "keygen") {
      const out = flag(args, "--out");
      const key = generateHybridRecipientKey();
      mkdirSync(out, { recursive: true, mode: 0o700 });
      writeFileSync(join(out, "hybrid-identity.json"), JSON.stringify(key.toJSON(), null, 2), {
        mode: 0o600,
      });
      writeFileSync(
        join(out, "hybrid-identity.pub.json"),
        JSON.stringify(key.public().toJSON(), null, 2),
      );
      console.log(key.recipientKeyId);
      return 0;
    }
    if (command === "seal") {
      const recipient = HybridPublicKey.fromJSON(
        JSON.parse(readFileSync(flag(args, "--recipient-pub"), "utf-8")),
      );
      const payload = JSON.parse(readFileSync(flag(args, "--in"), "utf-8"));
      const stanza = sealHybrid(payload, recipient, {
        purpose: flag(args, "--purpose"),
        approvalContext: JSON.parse(flag(args, "--approval-context-json")),
        expiresAt: flag(args, "--expires-at"),
      });
      const out = flag(args, "--out");
      mkdirSync(dirname(out), { recursive: true });
      writeFileSync(out, JSON.stringify(stanza) + "\n");
      console.log(stanza.recipient_key_id);
      return 0;
    }
    if (command === "open") {
      const recipient = HybridRecipientKey.fromJSON(
        JSON.parse(readFileSync(flag(args, "--recipient-key"), "utf-8")),
      );
      const stanza = JSON.parse(readFileSync(flag(args, "--in"), "utf-8"));
      const expectedPurpose = args.includes("--expected-purpose")
        ? flag(args, "--expected-purpose")
        : undefined;
      const payload = openHybrid(stanza, recipient, { expectedPurpose });
      console.log(JSON.stringify(payload));
      return 0;
    }
    console.error(`unknown command: ${command}`);
    return 2;
  } catch (err) {
    if (err instanceof EnvelopeError) {
      console.error(`${err.code}: ${err.message}`);
      return 1;
    }
    throw err;
  }
}

process.exit(main());
