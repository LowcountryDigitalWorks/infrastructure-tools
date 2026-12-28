import {
  evaluateReputationDelta,
  inspectSslExpiry,
  parseWqtArtifact,
  probeHttpsAvailability,
} from "./collectors.js";
import { buildHealthEvaluation } from "./evaluate.js";
import type { CollectHealthInput } from "./validate.js";
import type {
  ClientHealthEvaluation,
  FetchLike,
  TlsProbe,
  ValidationResult,
} from "./types.js";

export interface CollectHealthDeps {
  fetchImpl?: FetchLike;
  tlsProbe?: TlsProbe;
  allowLiveProbes?: boolean;
}

export async function collectClientHealth(
  input: CollectHealthInput,
  deps: CollectHealthDeps = {},
): Promise<ValidationResult<ClientHealthEvaluation>> {
  const wqt = parseWqtArtifact(input.wqt_artifact);
  if (!wqt.ok) {
    return wqt;
  }
  if (input.reputation_current === null) {
    return { ok: false, reasons: ["missing_reputation_current"] };
  }

  const nowIso = input.now ?? new Date().toISOString();
  const allowLive = deps.allowLiveProbes === true;

  if (!input.https_fixture && !allowLive && !deps.fetchImpl) {
    return { ok: false, reasons: ["missing_https_probe"] };
  }
  if (!input.ssl_fixture && !allowLive && !deps.tlsProbe) {
    return { ok: false, reasons: ["missing_ssl_probe"] };
  }

  const https = await probeHttpsAvailability(input.target.https_url, {
    probedAt: nowIso,
    ...(deps.fetchImpl ? { fetchImpl: deps.fetchImpl } : {}),
    ...(input.https_fixture ? { fixture: input.https_fixture } : {}),
  });

  const ssl = await inspectSslExpiry(input.target.domain, {
    now: nowIso,
    ...(deps.tlsProbe ? { tlsProbe: deps.tlsProbe } : {}),
    ...(input.ssl_fixture ? { fixture: input.ssl_fixture } : {}),
  });

  const reputation = evaluateReputationDelta(
    input.reputation_current,
    input.reputation_previous,
  );

  return {
    ok: true,
    value: buildHealthEvaluation({
      target: input.target,
      https,
      ssl,
      wqt: wqt.value,
      reputation,
      https_samples: input.https_samples,
    }),
  };
}
