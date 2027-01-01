import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { VectorIndexStore, detectAdvancedCapabilities } from "../core/vector.ts";

test("M08: VectorIndexStore enforces dimensions, cosine similarity, metadata filters, project/namespace isolation, and restart persistence", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m08-"));
  const dbPath = path.join(tmp, "vec.sqlite");
  try {
    const store = new VectorIndexStore(dbPath);
    const meta = store.createIndex("proj-1", "docs", 3, "cosine");
    assert.equal(meta.engine, "lite_exact_search");

    // Dimension mismatch rejected
    assert.throws(() => store.upsert("proj-1", "docs", [{ id: "bad", values: [1, 2] }]), /dimension mismatch/);

    store.upsert("proj-1", "docs", [
      { id: "d1", values: [1, 0, 0], namespace: "en", metadata: { category: "guide" } },
      { id: "d2", values: [0.9, 0.1, 0], namespace: "en", metadata: { category: "api" } },
      { id: "d3", values: [0, 1, 0], namespace: "en", metadata: { category: "guide" } },
      { id: "d4", values: [1, 0, 0], namespace: "id", metadata: { category: "guide" } },
    ]);

    // TopK cosine search with metadata filter & namespace isolation
    const res = store.query("proj-1", "docs", [1, 0, 0], { topK: 2, namespace: "en", filter: { category: "guide" } });
    assert.equal(res.length, 2);
    assert.equal(res[0].id, "d1");
    assert.equal(res[0].score, 1);
    assert.equal(res[1].id, "d3");

    // Project isolation
    assert.throws(() => store.query("proj-2", "docs", [1, 0, 0]), /not found/);
    store.close();

    // Restart persistence
    const reopened = new VectorIndexStore(dbPath);
    const res2 = reopened.query("proj-1", "docs", [1, 0, 0], { topK: 1, namespace: "id" });
    assert.equal(res2[0].id, "d4");
    reopened.close();

    // Capability detection reports honest status
    const caps = detectAdvancedCapabilities();
    assert.equal(caps.vectorDatabase.engine, "lite_exact_search");
    assert.ok(["ready", "NOT_CONFIGURED"].includes(caps.containers.status));
    assert.ok(["ready", "NOT_CONFIGURED"].includes(caps.browserRendering.status));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
