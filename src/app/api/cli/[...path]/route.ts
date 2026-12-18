import { NextResponse } from "next/server";
import { backendBase, backendHeaders, backendUrl } from "@/lib/backend";
import {
  bearerToken,
  isJobReference,
  issueJobCapability,
  verifyCliToken,
  verifyJobCapability,
} from "@/lib/cliTokens";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 60;

const ID_PATTERN = /^[A-Za-z0-9_-]{4,128}$/;
const CLIENT_ID_PATTERN = /^[A-Za-z0-9._-]{1,128}$/;
const MAX_BODY_BYTES = 100_000;

type Route =
  | { method: "POST"; path: string[]; timeoutMs: number }
  | { method: "GET"; path: string[]; timeoutMs: number };

function matchRoute(method: string, segments: string[]): Route | null {
  const [a, b, c] = segments;

  if (method === "POST" && segments.length === 1 && a === "download") {
    return { method, path: ["download"], timeoutMs: 35_000 };
  }
  if (
    method === "GET" &&
    segments.length === 2 &&
    a === "progress" &&
    isJobReference(b)
  ) {
    return { method, path: ["progress", b], timeoutMs: 25_000 };
  }
  if (
    method === "POST" &&
    segments.length === 3 &&
    a === "file" &&
    isJobReference(b) &&
    c === "ticket"
  ) {
    return { method, path: ["file", b, "ticket"], timeoutMs: 25_000 };
  }
  if (
    method === "POST" &&
    segments.length === 2 &&
    a === "music" &&
    b === "search"
  ) {
    return { method, path: ["music", "search"], timeoutMs: 55_000 };
  }
  if (
    method === "POST" &&
    segments.length === 2 &&
    a === "music" &&
    b === "download"
  ) {
    return { method, path: ["music", "download"], timeoutMs: 35_000 };
  }
  if (
    method === "GET" &&
    segments.length === 2 &&
    a === "info" &&
    isJobReference(b)
  ) {
    return { method, path: ["info", b], timeoutMs: 25_000 };
  }

  return null;
}

function json(data: unknown, status: number, headers: Record<string, string> = {}) {
  return NextResponse.json(data, {
    status,
    headers: { "Cache-Control": "no-store", ...headers },
  });
}

function wrapJobId(data: unknown, deviceId: string): unknown | null {
  if (!data || typeof data !== "object") return null;
  const record = data as Record<string, unknown>;
  if (typeof record.id !== "string" || !ID_PATTERN.test(record.id)) return null;
  return { ...record, id: issueJobCapability(deviceId, record.id) };
}

export async function GET(
  request: Request,
  { params }: { params: Promise<{ path: string[] }> },
) {
  return handle(request, params, "GET");
}

export async function POST(
  request: Request,
  { params }: { params: Promise<{ path: string[] }> },
) {
  return handle(request, params, "POST");
}

async function handle(
  request: Request,
  paramsPromise: Promise<{ path: string[] }>,
  method: "GET" | "POST",
) {
  const payload = verifyCliToken(bearerToken(request), "access");
  if (!payload) {
    return json(
      { error: "Unauthorized" },
      401,
      { "WWW-Authenticate": 'Bearer realm="downvid-cli"' },
    );
  }

  const { path: segments } = await paramsPromise;
  const route = matchRoute(method, Array.isArray(segments) ? segments : []);
  if (!route) {
    return json({ error: "Not found" }, 404);
  }

  // Job-scoped routes carry a signed capability instead of the raw backend id.
  let backendPath = route.path;
  if (
    route.path[0] === "progress" ||
    route.path[0] === "file" ||
    route.path[0] === "info"
  ) {
    const reference = route.path[1];
    const capability = verifyJobCapability(reference);
    if (!capability) {
      return json(
        { error: "This download reference is invalid or expired." },
        403,
      );
    }
    if (capability.sub !== payload.sub) {
      return json({ error: "This download belongs to another device." }, 403);
    }
    if (!ID_PATTERN.test(capability.id)) {
      return json({ error: "Invalid download reference." }, 403);
    }
    backendPath = [route.path[0], capability.id, ...route.path.slice(2)];
  }

  const extraHeaders: Record<string, string> = {};
  let body: string | undefined;

  if (route.method === "POST") {
    const declared = Number(request.headers.get("content-length") || "0");
    if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
      return json({ error: "Request body too large" }, 413);
    }
    body = await request.text().catch(() => "");
    if (Buffer.byteLength(body, "utf8") > MAX_BODY_BYTES) {
      return json({ error: "Request body too large" }, 413);
    }
    extraHeaders["Content-Type"] = "application/json";
  }

  if (route.path[0] === "music") {
    const clientId = request.headers.get("x-client-id") || "";
    if (CLIENT_ID_PATTERN.test(clientId)) {
      extraHeaders["x-client-id"] = clientId;
    }
  }

  let backendRes: Response;
  try {
    backendRes = await fetch(backendUrl(`/api/${backendPath.join("/")}`), {
      method: route.method,
      headers: backendHeaders(request, extraHeaders),
      body,
      cache: "no-store",
      signal: AbortSignal.timeout(route.timeoutMs),
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "TimeoutError") {
      return json({ error: "The download service timed out. Please try again." }, 504);
    }
    return json({ error: "The download service is unavailable." }, 502);
  }

  let data: unknown;
  try {
    data = await backendRes.json();
  } catch {
    return json({ error: "Invalid response from the download service." }, 502);
  }

  const createsJob =
    route.path[0] === "download" ||
    (route.path[0] === "music" && route.path[1] === "download");

  if (backendRes.ok && createsJob) {
    const wrapped = wrapJobId(data, payload.sub);
    if (!wrapped) {
      return json({ error: "Invalid response from the download service." }, 502);
    }
    data = wrapped;
  }

  if (
    backendRes.ok &&
    route.path[0] === "file" &&
    route.path[2] === "ticket" &&
    data &&
    typeof data === "object"
  ) {
    const ticket = data as { path?: unknown; ticket?: unknown };
    const ticketId = typeof ticket.ticket === "string" ? ticket.ticket : "";
    if (
      typeof ticket.path === "string" &&
      /^\/dl\/[A-Za-z0-9_-]{16,256}$/.test(ticket.path) &&
      /^[A-Za-z0-9_-]{16,256}$/.test(ticketId)
    ) {
      data = { ...ticket, url: `${backendBase()}${ticket.path}` };
    } else {
      return json({ error: "Invalid response from the download service." }, 502);
    }
  }

  const headers: Record<string, string> = {};
  const retryAfter = backendRes.headers.get("retry-after");
  if (retryAfter) headers["Retry-After"] = retryAfter;

  return json(data, backendRes.status, headers);
}
