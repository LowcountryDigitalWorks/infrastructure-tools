import { describe, expect, it } from "vitest";
import { InMemoryWorkflowStore } from "../src/adapters/inMemoryStore.js";
import { MemoryFormalooClient } from "../src/adapters/memoryFormaloo.js";
import { writeAndVerifyFormalooRecord } from "../src/core/formalooGatekeeper.js";

describe("Formaloo gatekeeper", () => {
  const fields = {
    client_name: "Ada Lovelace",
    email: "ada@example.invalid",
    summary: "Verified write",
    operation_ref: "op_synth_001",
    Shq0yQ48: "op_synth_001",
  };

  it("reserves DISPATCHING, writes once, and verifies the mandatory read-back", async () => {
    const client = new MemoryFormalooClient();
    const store = new InMemoryWorkflowStore();
    const result = await writeAndVerifyFormalooRecord(
      { client, store },
      {
        operation: "create",
        workspaceId: "rznrlPYZ",
        formId: "piAiLYG1",
        fields,
      },
    );
    expect(result.status).toBe("VERIFIED");
    expect(client.createCalls).toBe(1);
    expect(client.getCalls).toBe(1);
    if (result.status === "VERIFIED") {
      expect(result.readback_verified).toBe(true);
      expect(result.record.fields.email).toBe("ada@example.invalid");
      const dispatch = await store.getDispatch(result.operation_key);
      expect(dispatch?.status).toBe("VERIFIED");
    }
  });

  it("holds HELD on half-succeed create without retrying the write", async () => {
    const client = new MemoryFormalooClient();
    const store = new InMemoryWorkflowStore();
    client.failNextCreate = "half_mismatch";
    const result = await writeAndVerifyFormalooRecord(
      { client, store },
      {
        operation: "create",
        workspaceId: "rznrlPYZ",
        formId: "piAiLYG1",
        fields,
      },
    );
    expect(result.status).toBe("HELD");
    expect(client.createCalls).toBe(1);
    expect(client.updateCalls).toBe(0);
    if (result.status === "HELD") {
      expect(result.readback_verified).toBe(false);
      expect(result.ambiguous_hold_reason).toMatch(/readback_field_mismatch/);
    }
  });

  it("holds HELD when the write throws after a possible persist", async () => {
    const client = new MemoryFormalooClient();
    const store = new InMemoryWorkflowStore();
    client.failNextCreate = "throw";
    const result = await writeAndVerifyFormalooRecord(
      { client, store },
      {
        operation: "create",
        workspaceId: "rznrlPYZ",
        formId: "piAiLYG1",
        fields,
      },
    );
    expect(result.status).toBe("HELD");
    expect(client.createCalls).toBe(1);
    if (result.status === "HELD") {
      expect(result.ambiguous_hold_reason).toMatch(/uncertain_write/);
    }
  });

  it("holds HELD when read-back fails after a successful write", async () => {
    const client = new MemoryFormalooClient();
    const store = new InMemoryWorkflowStore();
    client.failNextGet = true;
    const result = await writeAndVerifyFormalooRecord(
      { client, store },
      {
        operation: "create",
        workspaceId: "rznrlPYZ",
        formId: "piAiLYG1",
        fields,
      },
    );
    expect(result.status).toBe("HELD");
    expect(client.createCalls).toBe(1);
    if (result.status === "HELD") {
      expect(result.ambiguous_hold_reason).toMatch(/readback_threw/);
    }
  });

  it("treats a matching PATCH replay as a no-op without calling update", async () => {
    const client = new MemoryFormalooClient();
    const store = new InMemoryWorkflowStore();
    client.records.set("row_existing", {
      id: "row_existing",
      form_id: "piAiLYG1",
      fields: {
        ...fields,
        Shq0yQ48: "op_synth_001",
        operation_ref: "op_synth_001",
      },
    });
    const first = await writeAndVerifyFormalooRecord(
      { client, store },
      {
        operation: "create",
        workspaceId: "rznrlPYZ",
        formId: "piAiLYG1",
        fields,
      },
    );
    expect(first.status).toBe("VERIFIED");
    if (first.status !== "VERIFIED") {
      return;
    }
    const replay = await writeAndVerifyFormalooRecord(
      { client, store },
      {
        operation: "update",
        workspaceId: "rznrlPYZ",
        formId: "piAiLYG1",
        recordId: first.formaloo_record_id,
        fields: first.record.fields,
      },
    );
    expect(replay.status).toBe("VERIFIED");
    expect(client.updateCalls).toBe(0);
  });
});
