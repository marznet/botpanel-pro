/**
 * BotPanel Pro v3 foundation — security primitives.
 *
 * Uses Web Crypto APIs available in Cloudflare Workers and modern Node.js.
 * This module is intentionally not wired into src/index.js yet. Follow
 * docs/SECURITY-INTEGRATION.fa.md before replacing existing authentication.
 */

const PBKDF2_ITERATIONS = 310_000;
const SALT_BYTES = 16;
const KEY_BYTES = 32;
const SESSION_TTL_SECONDS = 60 * 60 * 8;
const SESSION_PREFIX = "session:v3:";

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid base64url value");
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, ch => ch.charCodeAt(0));
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

async function derivePasswordBits(password, salt, iterations) {
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    material,
    KEY_BYTES * 8
  ));
}

/**
 * Format:
 * pbkdf2-sha256$iterations$salt-base64url$derived-key-base64url
 */
export async function hashPassword(password) {
  if (typeof password !== "string" || password.length < 12) {
    throw new Error("رمز عبور باید حداقل ۱۲ کاراکتر باشد.");
  }

  const salt = randomBytes(SALT_BYTES);
  const derived = await derivePasswordBits(password, salt, PBKDF2_ITERATIONS);

  return [
    "pbkdf2-sha256",
    PBKDF2_ITERATIONS,
    toBase64Url(salt),
    toBase64Url(derived)
  ].join("$");
}

export async function verifyPassword(password, encoded) {
  if (typeof password !== "string" || typeof encoded !== "string") return false;

  const parts = encoded.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2-sha256") return false;

  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 100_000 || iterations > 1_000_000) {
    return false;
  }

  try {
    const salt = fromBase64Url(parts[2]);
    const expected = fromBase64Url(parts[3]);
    if (salt.length !== SALT_BYTES || expected.length !== KEY_BYTES) return false;

    const actual = await derivePasswordBits(password, salt, iterations);
    // Compare every byte; do not exit early on the first mismatch.
    let difference = 0;
    for (let i = 0; i < expected.length; i++) difference |= expected[i] ^ actual[i];
    return difference === 0;
  } catch {
    return false;
  }
}

export function createSessionToken() {
  return toBase64Url(randomBytes(32));
}

export function sessionStorageKey(token) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{40,64}$/.test(token)) {
    throw new Error("Invalid session token");
  }
  return `${SESSION_PREFIX}${token}`;
}

export async function createSession(env, metadata = {}) {
  const token = createSessionToken();
  await env.BOT_KV.put(
    sessionStorageKey(token),
    JSON.stringify({
      createdAt: Date.now(),
      lastSeenAt: Date.now(),
      userAgent: String(metadata.userAgent || "").slice(0, 300),
      mustChangePassword: metadata.mustChangePassword === true
    }),
    { expirationTtl: SESSION_TTL_SECONDS }
  );
  return { token, expiresIn: SESSION_TTL_SECONDS };
}

export async function readSession(env, token) {
  try {
    const raw = await env.BOT_KV.get(sessionStorageKey(token));
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export async function revokeSession(env, token) {
  try {
    await env.BOT_KV.delete(sessionStorageKey(token));
  } catch {
    // A logout request should not expose storage internals to the client.
  }
}

export const SECURITY_DEFAULTS = Object.freeze({
  sessionTtlSeconds: SESSION_TTL_SECONDS,
  cookieName: "bp_session",
  cookieOptions: Object.freeze({
    httpOnly: true,
    secure: true,
    sameSite: "Strict",
    path: "/"
  })
});
