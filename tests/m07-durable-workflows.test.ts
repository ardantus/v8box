import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DurableWorkflowEngine } from "../core/workflows.ts";

test("M07: DurableWorkflowEngine checkpoints steps in SQLite and resumes after crash without replaying completed steps", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m07-"));
  const dbPath = path.join(tmp, "workflows.sqlite");
  try {
    let step1Calls = 0;
    let step2Calls = 0;
    let crashOnStep2 = true;

    const workflowHandler = async (step: { do: <T>(name: string, fn: () => Promise<T> | T) => Promise<T> }) => {
      const a = await step.do("charge-payment", async () => {
        step1Calls++;
        return { receipt: "rcpt-001" };
      });
      const b = await step.do("send-email", async () => {
        step2Calls++;
        if (crashOnStep2) throw new Error("Simulated process crash mid-run");
        return { sent: true, receipt: a.receipt };
      });
      return b;
    };

    // First process crashes on step 2
    const engine1 = new DurableWorkflowEngine(dbPath);
    const run = engine1.createRun("proj-1", "order-fulfillment", { orderId: 99 });
    const failed = await engine1.executeRun(run.id, workflowHandler);
    assert.equal(failed.status, "failed");
    assert.equal(step1Calls, 1);
    assert.equal(step2Calls, 1);
    engine1.close();

    // New process resumes same runId after restart
    crashOnStep2 = false;
    const engine2 = new DurableWorkflowEngine(dbPath);
    const completed = await engine2.executeRun(run.id, workflowHandler);
    assert.equal(completed.status, "completed");
    assert.equal(step1Calls, 1); // Step 1 was NOT replayed!
    assert.equal(step2Calls, 2); // Step 2 ran and succeeded
    assert.deepEqual(JSON.parse(completed.outputJson!), { sent: true, receipt: "rcpt-001" });
    assert.equal(engine2.getSteps(run.id).length, 2);
    engine2.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
