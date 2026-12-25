import test from "node:test";
import assert from "node:assert/strict";
import {
  hashPassword,
  verifyPassword,
  createSessionToken,
  sessionStorageKey
} from "../src/security.js";

test("password hash verifies the original password", async () => {
  const hash = await hashPassword("Correct-Horse-Battery-42");
  assert.equal(await verifyPassword("Correct-Horse-Battery-42", hash), true);
  assert.equal(await verifyPassword("incorrect-password", hash), false);
});

test("password hashes use a unique salt", async () => {
  const first = await hashPassword("Correct-Horse-Battery-42");
  const second = await hashPassword("Correct-Horse-Battery-42");
  assert.notEqual(first, second);
});

test("weak passwords are rejected", async () => {
  await assert.rejects(() => hashPassword("short"));
});

test("session tokens are random-looking and accepted as KV keys", () => {
  const token = createSessionToken();
  assert.match(token, /^[A-Za-z0-9_-]{40,64}$/);
  assert.equal(sessionStorageKey(token), `session:v3:${token}`);
});

test("malformed hashes and session tokens are rejected", async () => {
  assert.equal(await verifyPassword("anything", "legacy-hash"), false);
  assert.throws(() => sessionStorageKey("bad token"));
});
