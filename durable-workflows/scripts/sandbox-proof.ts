#!/usr/bin/env node
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import {
  formatSandboxProofSummary,
  runSandboxProof,
} from "../src/sandboxProof.js";

const workDir =
  process.env.SANDBOX_PROOF_DIR ?? join(process.cwd(), "data", "sandbox-proof");
mkdirSync(workDir, { recursive: true });

const result = await runSandboxProof({ workDir });
process.stdout.write(formatSandboxProofSummary(result));
process.exit(result.ok ? 0 : 1);
