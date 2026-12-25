import test from "node:test";
import assert from "node:assert/strict";
import {
  hashPassword,
  verifyPassword,
  createSessionToken,
  sessionStorageKey,
  createSession,
  readSession,
  revokeSession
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

test("sessions persist forced password change state and can be revoked", async () => {
  const values = new Map();
  const env = {
    BOT_KV: {
      async put(key, value) { values.set(key, value); },
      async get(key) { return values.get(key) ?? null; },
      async delete(key) { values.delete(key); }
    }
  };

  const created = await createSession(env, {
    userAgent: "security-test",
    mustChangePassword: true
  });
  const session = await readSession(env, created.token);
  assert.equal(session.mustChangePassword, true);
  assert.equal(session.userAgent, "security-test");

  await revokeSession(env, created.token);
  assert.equal(await readSession(env, created.token), null);
});
