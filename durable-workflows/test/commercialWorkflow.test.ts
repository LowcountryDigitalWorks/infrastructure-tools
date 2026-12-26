import { describe, expect, it } from "vitest";
import { InMemoryWorkflowStore } from "../src/adapters/inMemoryStore.js";
import { D1WorkflowStore } from "../src/adapters/d1Store.js";
import {
  applyCommercialTransition,
  ensureCommercialLead,
} from "../src/core/commercialWorkflow.js";
import { createSqliteD1 } from "./sqliteD1.js";

async function walkToQualified(store: InMemoryWorkflowStore | D1WorkflowStore) {
  await ensureCommercialLead(store, "rznrlPYZ", "piAiLYG1");
  return applyCommercialTransition(store, {
    workspaceId: "rznrlPYZ",
    formId: "piAiLYG1",
    requestedStage: "QUALIFIED",
    requestedRevision: 2,
  });
}

describe("commercial workflow", () => {
  it("requires pinned draft_ref and source_revision for QUALIFIED -> PROPOSED", async () => {
    const store = new InMemoryWorkflowStore();
    await walkToQualified(store);
    const missing = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "PROPOSED",
      requestedRevision: 3,
    });
    expect(missing).toMatchObject({ action: "hold", reason: "missing_draft_ref" });

    const applied = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "PROPOSED",
      requestedRevision: 3,
      draftRef: "draft_001",
      sourceRevision: "src_9",
    });
    expect(applied.action).toBe("apply");
  });

  it("requires Eddie approval, contract_ref, and unique service_ref for PROPOSED -> WON", async () => {
    const store = new InMemoryWorkflowStore();
    await walkToQualified(store);
    await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "PROPOSED",
      requestedRevision: 3,
      draftRef: "draft_001",
      sourceRevision: "src_9",
    });
    const denied = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "WON",
      requestedRevision: 4,
      contractRef: "contract_1",
      serviceRef: "svc_1",
    });
    expect(denied).toMatchObject({ action: "hold", reason: "missing_approval" });

    const won = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "WON",
      requestedRevision: 4,
      eddieApproved: true,
      contractRef: "contract_1",
      serviceRef: "svc_1",
    });
    expect(won.action).toBe("apply");
  });

  it("requires commercial readiness and a single primary portal for WON -> ACTIVE", async () => {
    const store = new D1WorkflowStore(createSqliteD1());
    await ensureCommercialLead(store, "rznrlPYZ", "piAiLYG1");
    await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "QUALIFIED",
      requestedRevision: 2,
    });
    await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "PROPOSED",
      requestedRevision: 3,
      draftRef: "draft_001",
      sourceRevision: "src_9",
    });
    await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "WON",
      requestedRevision: 4,
      eddieApproved: true,
      contractRef: "contract_1",
      serviceRef: "svc_sqlite",
    });
    const badPortal = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "ACTIVE",
      requestedRevision: 5,
      commercialReady: true,
      primaryPortal: "BOTH",
    });
    expect(badPortal).toMatchObject({
      action: "hold",
      reason: "invalid_primary_portal",
    });
    const active = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "ACTIVE",
      requestedRevision: 5,
      commercialReady: true,
      primaryPortal: "FORMALOO",
    });
    expect(active.action).toBe("apply");
    const renewal = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "RENEWAL_DUE",
      requestedRevision: 6,
    });
    const ended = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "ENDED",
      requestedRevision: 7,
    });
    expect(renewal.action).toBe("apply");
    expect(ended.action).toBe("apply");
  });

  it("treats replay as no-op and stale or cross-scope as HOLD", async () => {
    const store = new InMemoryWorkflowStore();
    await walkToQualified(store);
    const replay = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "QUALIFIED",
      requestedRevision: 2,
    });
    expect(replay).toMatchObject({ action: "noop", reason: "replay" });
    const stale = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "PROPOSED",
      requestedRevision: 1,
      draftRef: "draft_001",
      sourceRevision: "src_9",
    });
    expect(stale).toMatchObject({ action: "hold", reason: "stale" });
    const cross = await applyCommercialTransition(store, {
      workspaceId: "other",
      formId: "piAiLYG1",
      scopeKey: "test-scope-commercial-intake",
      requestedStage: "PROPOSED",
      requestedRevision: 3,
      draftRef: "draft_001",
      sourceRevision: "src_9",
    });
    expect(cross).toMatchObject({ action: "hold", reason: "cross_scope" });
    const lost = await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "LOST",
      requestedRevision: 3,
    });
    expect(lost.action).toBe("apply");
  });
});
