import { MemoryFormalooClient } from "./adapters/memoryFormaloo.js";
import { FormalooHttpClient } from "./adapters/formalooHttp.js";
import { openSqliteStore } from "./adapters/sqliteStore.js";
import { runLocalReconcile } from "./localServer.js";

const sqlitePath = process.env.SQLITE_PATH ?? "data/durable-workflows.sqlite";
const formId = process.env.FORMALOO_FORM_ID ?? "piAiLYG1";
const store = openSqliteStore(sqlitePath);
const formaloo =
  process.env.FORMALOO_API_KEY && process.env.FORMALOO_API_TOKEN
    ? new FormalooHttpClient({
        baseUrl: process.env.FORMALOO_API_BASE ?? "https://api.formaloo.me",
        apiKey: process.env.FORMALOO_API_KEY,
        apiToken: process.env.FORMALOO_API_TOKEN,
        workspaceId: process.env.FORMALOO_WORKSPACE_ID ?? "rznrlPYZ",
      })
    : new MemoryFormalooClient();

const report = await runLocalReconcile(store, formaloo, formId);
console.log(JSON.stringify(report, null, 2));
