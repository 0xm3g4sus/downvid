import { NextResponse } from "next/server";
import { getClientIp } from "@/lib/backend";
import {
  cliAuthEnabled,
  isLoopbackRedirect,
  isValidCodeChallenge,
  isValidState,
  issueCliToken,
  newDeviceId,
  newTokenId,
} from "@/lib/cliTokens";
import { verifyTurnstile } from "@/lib/turnstile";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const AUTH_CODE_TTL_SECONDS = 5 * 60;

export async function POST(request: Request) {
  if (!cliAuthEnabled()) {
    return NextResponse.json(
      { error: "CLI sign-in is not enabled on this server." },
      { status: 503 },
    );
  }

  let body: {
    redirectUri?: unknown;
    state?: unknown;
    codeChallenge?: unknown;
    turnstileToken?: unknown;
  };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
  }

  const redirectUri =
    typeof body.redirectUri === "string" ? body.redirectUri : "";
  const state = typeof body.state === "string" ? body.state : "";
  const codeChallenge =
    typeof body.codeChallenge === "string" ? body.codeChallenge : "";

  if (!isLoopbackRedirect(redirectUri)) {
    return NextResponse.json(
      { error: "Invalid redirect URI" },
      { status: 400 },
    );
  }
  if (!isValidState(state)) {
    return NextResponse.json({ error: "Invalid state" }, { status: 400 });
  }
  if (!isValidCodeChallenge(codeChallenge)) {
    return NextResponse.json(
      { error: "Invalid code challenge" },
      { status: 400 },
    );
  }

  const turnstileToken =
    typeof body.turnstileToken === "string" ? body.turnstileToken : undefined;
  const captcha = await verifyTurnstile(
    turnstileToken,
    getClientIp(request),
    "cli_authorize",
  );
  if (!captcha.ok) {
    return NextResponse.json(
      { error: captcha.error || "Captcha verification failed." },
      { status: 403 },
    );
  }

  const code = issueCliToken(
    {
      typ: "code",
      sub: newDeviceId(),
      jti: newTokenId(),
      ch: codeChallenge,
      ru: redirectUri,
    },
    AUTH_CODE_TTL_SECONDS,
  );

  const redirect = new URL(redirectUri);
  redirect.searchParams.set("code", code);
  redirect.searchParams.set("state", state);

  return NextResponse.json(
    { redirect: redirect.toString(), expiresIn: AUTH_CODE_TTL_SECONDS },
    { headers: { "Cache-Control": "no-store" } },
  );
}
