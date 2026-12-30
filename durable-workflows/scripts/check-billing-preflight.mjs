#!/usr/bin/env node
/**
 * Read-only, zero-dependency, zero-secret preflight validator for
 * durable-workflows Stripe billing & Mercury ACH readiness (PR #432).
 *
 * Security invariant: This script NEVER prints, logs, hashes, or transmits
 * any secret or token value. It reports only variable names and status flags
 * (PRESENT / MISSING / PLACEHOLDER / CONFIGURED).
 *
 * Usage:
 *   node durable-workflows/scripts/check-billing-preflight.mjs
 *   node durable-workflows/scripts/check-billing-preflight.mjs --env-file .dev.vars
 *   node durable-workflows/scripts/check-billing-preflight.mjs --dir durable-workflows --json
 *   node durable-workflows/scripts/check-billing-preflight.mjs --allow-placeholders
 */

import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const PLACEHOLDER_D1_ID = '00000000-0000-0000-0000-000000000000';
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const REQUIRED_WORKER_SECRETS = [
  'STRIPE_SECRET_KEY',
  'STRIPE_WEBHOOK_SECRET',
  'MERCURY_API_TOKEN',
  'ADMIN_BEARER_TOKEN',
  'WEBHOOK_HMAC_SECRET',
  'FORMALOO_WEBHOOK_SECRET',
  'APPROVAL_HMAC_SECRET',
  'FORMALOO_API_KEY',
  'FORMALOO_API_TOKEN',
];

export const REQUIRED_STRIPE_PRICE_VARS = [
  'STRIPE_PRICE_FOUNDING_CUSTOMER_50',
  'STRIPE_PRICE_WEBSITE_CARE',
  'STRIPE_PRICE_REPUTATION_ESSENTIALS',
  'STRIPE_PRICE_AI_WORKFLOW_READINESS',
  'STRIPE_PRICE_ONE_TIME_PROJECT',
];

export const OPTIONAL_STRIPE_VARS = [
  'STRIPE_PUBLISHABLE_KEY',
  'STRIPE_PRICE_FRIENDS_AND_FAMILY',
  'STRIPE_COUPON_FRIENDS_AND_FAMILY',
];

function parseArgs(argv) {
  const opts = {
    dir: resolve(fileURLToPath(new URL('..', import.meta.url))),
    envFile: null,
    json: false,
    allowPlaceholders: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') opts.json = true;
    else if (arg === '--allow-placeholders') opts.allowPlaceholders = true;
    else if (arg === '--dir' && argv[i + 1]) opts.dir = resolve(argv[(i += 1)]);
    else if (arg === '--env-file' && argv[i + 1]) opts.envFile = resolve(argv[(i += 1)]);
  }
  return opts;
}

function parseEnvFileNames(filePath) {
  const present = new Set();
  if (!filePath || !existsSync(filePath)) return present;
  const lines = readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    // Record only presence boolean — never retain or return the value.
    if (val.length > 0 && val !== '""' && val !== "''") {
      present.add(key);
    }
  }
  return present;
}

function inspectWrangler(filePath, expectedWorkflowName) {
  if (!existsSync(filePath)) {
    return {
      file: filePath,
      exists: false,
      databaseIdStatus: 'MISSING_FILE',
      billingWorkflowBinding: false,
      ok: false,
    };
  }
  const text = readFileSync(filePath, 'utf8');
  const ids = [...text.matchAll(/^\s*database_id\s*=\s*"([^"]*)"/gm)].map((m) => m[1].trim());
  let databaseIdStatus = 'MISSING';
  if (ids.length > 0) {
    if (ids.some((id) => id === PLACEHOLDER_D1_ID || !UUID_RE.test(id))) {
      databaseIdStatus = 'PLACEHOLDER';
    } else {
      databaseIdStatus = 'CONFIGURED';
    }
  }
  const hasBillingClass = /class_name\s*=\s*"BillingWorkflow"/.test(text);
  const hasBillingName = expectedWorkflowName
    ? new RegExp(`name\\s*=\\s*"${expectedWorkflowName}"`).test(text)
    : true;
  const billingWorkflowBinding = hasBillingClass && hasBillingName;
  return {
    file: filePath,
    exists: true,
    databaseIdCount: ids.length,
    databaseIdStatus,
    billingWorkflowBinding,
    ok: databaseIdStatus === 'CONFIGURED' && billingWorkflowBinding,
  };
}

export function runPreflight({ dir, envFile = null, env = process.env, allowPlaceholders = false }) {
  const fileNames = parseEnvFileNames(envFile);
  const isPresent = (name) => {
    const val = env[name];
    return (typeof val === 'string' && val.trim().length > 0) || fileNames.has(name);
  };

  const wranglerProd = inspectWrangler(resolve(dir, 'wrangler.toml'), 'ldw-billing-workflow');
  const wranglerSandbox = inspectWrangler(
    resolve(dir, 'wrangler.sandbox.toml'),
    'ldw-billing-workflow-sandbox',
  );

  const workerSecrets = REQUIRED_WORKER_SECRETS.map((name) => ({
    name,
    status: isPresent(name) ? 'PRESENT' : 'MISSING',
  }));
  const stripePrices = REQUIRED_STRIPE_PRICE_VARS.map((name) => ({
    name,
    status: isPresent(name) ? 'PRESENT' : 'MISSING',
  }));
  const optionalVars = OPTIONAL_STRIPE_VARS.map((name) => ({
    name,
    status: isPresent(name) ? 'PRESENT' : 'MISSING',
  }));

  const missingSecrets = workerSecrets.filter((x) => x.status === 'MISSING').map((x) => x.name);
  const missingPrices = stripePrices.filter((x) => x.status === 'MISSING').map((x) => x.name);
  const configErrors = [];
  for (const [label, cfg] of [
    ['wrangler.toml', wranglerProd],
    ['wrangler.sandbox.toml', wranglerSandbox],
  ]) {
    if (!cfg.exists) configErrors.push(`${label}: file missing`);
    else if (cfg.databaseIdStatus === 'MISSING') configErrors.push(`${label}: database_id missing`);
    else if (cfg.databaseIdStatus === 'PLACEHOLDER' && !allowPlaceholders) {
      configErrors.push(`${label}: database_id is still placeholder (${PLACEHOLDER_D1_ID})`);
    }
    if (cfg.exists && !cfg.billingWorkflowBinding) {
      configErrors.push(`${label}: BillingWorkflow binding missing`);
    }
  }

  const ready =
    configErrors.length === 0 &&
    (allowPlaceholders || (missingSecrets.length === 0 && missingPrices.length === 0));

  return {
    ready,
    allowPlaceholders,
    wrangler: { prod: wranglerProd, sandbox: wranglerSandbox },
    workerSecrets,
    stripePrices,
    optionalVars,
    summary: {
      missingSecretsCount: missingSecrets.length,
      missingPricesCount: missingPrices.length,
      configErrors,
    },
  };
}

function printHuman(report) {
  console.log('=== durable-workflows Billing Preflight (Read-Only / Zero-Secret) ===');
  for (const [label, cfg] of [
    ['wrangler.toml', report.wrangler.prod],
    ['wrangler.sandbox.toml', report.wrangler.sandbox],
  ]) {
    console.log(
      `[CONFIG] ${label}: exists=${cfg.exists} database_id=${cfg.databaseIdStatus} BillingWorkflow=${cfg.billingWorkflowBinding}`,
    );
  }
  console.log('\nRequired Worker Secrets (names only):');
  for (const item of report.workerSecrets) console.log(`  - ${item.name}: ${item.status}`);
  console.log('\nRequired Stripe Price IDs (names only):');
  for (const item of report.stripePrices) console.log(`  - ${item.name}: ${item.status}`);
  console.log('\nOptional Stripe Vars (names only):');
  for (const item of report.optionalVars) console.log(`  - ${item.name}: ${item.status}`);

  if (report.summary.configErrors.length > 0) {
    console.log('\nConfig Issues:');
    for (const err of report.summary.configErrors) console.log(`  ! ${err}`);
  }
  console.log(
    `\nResult: ${report.ready ? 'READY' : 'NOT_READY'} (missingSecrets=${report.summary.missingSecretsCount}, missingPrices=${report.summary.missingPricesCount}, configErrors=${report.summary.configErrors.length})`,
  );
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const opts = parseArgs(process.argv.slice(2));
  const report = runPreflight(opts);
  if (opts.json) console.log(JSON.stringify(report, null, 2));
  else printHuman(report);
  process.exit(report.ready ? 0 : 1);
}
