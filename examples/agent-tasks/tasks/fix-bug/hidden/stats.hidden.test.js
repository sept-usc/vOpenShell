// Tests the agent never sees: the service runs them against the agent's
// src/stats.js after the run, so a fix that only satisfies the visible
// tests fails here.
import assert from "node:assert/strict";
import { test } from "node:test";
import { median } from "../src/stats.js";

test("median of an even-length list with different digit counts", () => {
  assert.equal(median([5, 40, 300, 1]), 22.5);
});

test("median of negative and positive numbers", () => {
  assert.equal(median([-20, 3, -1]), -1);
});

test("median does not reorder its input", () => {
  const values = [3, 1, 2];
  median(values);
  assert.deepEqual(values, [3, 1, 2]);
});
