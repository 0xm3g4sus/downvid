import { createHash, createHmac, randomBytes, timingSafeEqual } from "crypto";

const TOKEN_PREFIX = "dv1";
const JOB_PREFIX = "jv1";
const MIN_SECRET_LENGTH = 32;

export type CliTokenType = "code" | "access" | "refresh";

export interface CliTokenPayload {
  v: 1;
  typ: CliTokenType;
  sub: string;
  iat: number;
  exp: number;
  jti: string;
  /** PKCE S256 challenge, only on authorization codes. */
  ch?: string;
  /** Loopback redirect URI, only on authorization codes. */
  ru?: string;
}

const STATE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const VERIFIER_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/;
const CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;

function secret(): string | null {
  const value = process.env.CLI_TOKEN_SECRET?.trim();
  return value && value.length >= MIN_SECRET_LENGTH ? value : null;
}

/** True when CLI_TOKEN_SECRET is configured (at least 32 chars). */
export function cliAuthEnabled(): boolean {
  return secret() !== null;
}

function sign(signedPrefixAndBody: string, key: string): Buffer {
  return createHmac("sha256", key).update(signedPrefixAndBody).digest();
}

function safeEqualBase64Url(provided: string, expected: Buffer): boolean {
  let providedBytes: Buffer;
  try {
    providedBytes = Buffer.from(provided, "base64url");
  } catch {
    return false;
  }
  return (
    providedBytes.length === expected.length &&
    timingSafeEqual(providedBytes, expected)
  );
}

export function newTokenId(): string {
  return randomBytes(16).toString("base64url");
}

export function newDeviceId(): string {
  return `dev_${randomBytes(16).toString("base64url")}`;
}

export function isValidState(value: string): boolean {
  return STATE_PATTERN.test(value);
}

export function isValidCodeChallenge(value: string): boolean {
  return CHALLENGE_PATTERN.test(value);
}

/**
 * Native clients redirect to a loopback callback with an explicit port.
 * Anything else (remote origins, custom schemes, paths with queries) is
 * rejected so authorization codes can never leave the local machine.
 */
export function isLoopbackRedirect(value: string): boolean {
  try {
    const url = new URL(value);
    if (url.protocol !== "http:") return false;
    if (url.username || url.password) return false;
    if (!url.port) return false;
    if (url.pathname !== "/callback") return false;
    if (url.search || url.hash) return false;
    const host = url.hostname.replace(/^\[|\]$/g, "");
    return host === "127.0.0.1" || host === "localhost" || host === "::1";
  } catch {
    return false;
  }
}

export function issueCliToken(
  payload: Omit<CliTokenPayload, "v" | "iat" | "exp">,
  ttlSeconds: number,
): string {
  const key = secret();
  if (!key) throw new Error("CLI authentication is not configured");

  const now = Math.floor(Date.now() / 1000);
  const full: CliTokenPayload = {
    v: 1,
    ...payload,
    iat: now,
    exp: now + ttlSeconds,
  };
  const body = Buffer.from(JSON.stringify(full)).toString("base64url");
  const sig = sign(`${TOKEN_PREFIX}.${body}`, key).toString("base64url");
  return `${TOKEN_PREFIX}.${body}.${sig}`;
}

export function verifyCliToken(
  token: unknown,
  expectedType: CliTokenType,
): CliTokenPayload | null {
  const key = secret();
  if (!key || typeof token !== "string" || token.length > 4096) return null;

  const parts = token.split(".");
  const [prefix, body, providedSig] = parts;
  if (parts.length !== 3 || prefix !== TOKEN_PREFIX || !body || !providedSig) {
    return null;
  }

  if (!safeEqualBase64Url(providedSig, sign(`${TOKEN_PREFIX}.${body}`, key))) {
    return null;
  }

  let data: Partial<CliTokenPayload>;
  try {
    data = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return null;
  }

  const now = Math.floor(Date.now() / 1000);
  if (
    data.v !== 1 ||
    data.typ !== expectedType ||
    typeof data.sub !== "string" ||
    !data.sub ||
    typeof data.jti !== "string" ||
    !data.jti ||
    typeof data.exp !== "number" ||
    !Number.isFinite(data.exp) ||
    data.exp <= now
  ) {
    return null;
  }

  return data as CliTokenPayload;
}

/** Verify a PKCE S256 code verifier against the stored challenge. */
export function pkceChallengeMatches(
  verifier: string,
  challenge: string,
): boolean {
  if (!VERIFIER_PATTERN.test(verifier) || !CHALLENGE_PATTERN.test(challenge)) {
    return false;
  }
  const computed = createHash("sha256")
    .update(verifier)
    .digest("base64url");
  const a = Buffer.from(computed);
  const b = Buffer.from(challenge);
  return a.length === b.length && timingSafeEqual(a, b);
}

export interface JobCapability {
  sub: string;
  id: string;
  exp: number;
}

/**
 * Bind a backend job id to the device that started it. The CLI never sees the
 * raw backend id, so one device cannot read another device's progress or file
 * even if it guesses the id.
 */
export function issueJobCapability(
  deviceId: string,
  jobId: string,
  ttlSeconds = 60 * 60,
): string {
  const key = secret();
  if (!key) throw new Error("CLI authentication is not configured");

  const now = Math.floor(Date.now() / 1000);
  const body = Buffer.from(
    JSON.stringify({
      v: 1,
      sub: deviceId,
      id: jobId,
      iat: now,
      exp: now + ttlSeconds,
      jti: newTokenId(),
    }),
  ).toString("base64url");
  const sig = sign(`${JOB_PREFIX}.${body}`, key).toString("base64url");
  return `${JOB_PREFIX}.${body}.${sig}`;
}

export function isJobReference(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 1024 &&
    /^jv1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)
  );
}

export function verifyJobCapability(token: unknown): JobCapability | null {
  const key = secret();
  if (!key || !isJobReference(token)) return null;

  const [, body, providedSig] = token.split(".");
  if (!body || !providedSig) return null;
  if (!safeEqualBase64Url(providedSig, sign(`${JOB_PREFIX}.${body}`, key))) {
    return null;
  }

  let data: { v?: unknown; sub?: unknown; id?: unknown; exp?: unknown };
  try {
    data = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return null;
  }

  const now = Math.floor(Date.now() / 1000);
  if (
    data.v !== 1 ||
    typeof data.sub !== "string" ||
    !data.sub ||
    typeof data.id !== "string" ||
    !data.id ||
    typeof data.exp !== "number" ||
    !Number.isFinite(data.exp) ||
    data.exp <= now
  ) {
    return null;
  }

  return { sub: data.sub, id: data.id, exp: data.exp };
}

export function bearerToken(request: Request): string {
  const header = request.headers.get("authorization") || "";
  return header.replace(/^Bearer\s+/i, "").trim();
}
