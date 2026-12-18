import { NextResponse } from "next/server";
import {
  cliAuthEnabled,
  issueCliToken,
  newTokenId,
  pkceChallengeMatches,
  verifyCliToken,
} from "@/lib/cliTokens";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
const REFRESH_TOKEN_TTL_SECONDS = 90 * 24 * 60 * 60;

const noStore = { "Cache-Control": "no-store" };

export async function POST(request: Request) {
  if (!cliAuthEnabled()) {
    return NextResponse.json(
      { error: "CLI sign-in is not enabled on this server." },
      { status: 503 },
    );
  }

  let body: {
    code?: unknown;
    codeVerifier?: unknown;
    redirectUri?: unknown;
  };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
  }

  const code = typeof body.code === "string" ? body.code : "";
  const codeVerifier =
    typeof body.codeVerifier === "string" ? body.codeVerifier : "";
  const redirectUri =
    typeof body.redirectUri === "string" ? body.redirectUri : "";

  const payload = verifyCliToken(code, "code");
  if (
    !payload ||
    !payload.ch ||
    payload.ru !== redirectUri ||
    !pkceChallengeMatches(codeVerifier, payload.ch)
  ) {
    return NextResponse.json(
      { error: "Invalid or expired authorization code" },
      { status: 400, headers: noStore },
    );
  }

  const accessToken = issueCliToken(
    { typ: "access", sub: payload.sub, jti: newTokenId() },
    ACCESS_TOKEN_TTL_SECONDS,
  );
  const refreshToken = issueCliToken(
    { typ: "refresh", sub: payload.sub, jti: newTokenId() },
    REFRESH_TOKEN_TTL_SECONDS,
  );

  return NextResponse.json(
    {
      access_token: accessToken,
      refresh_token: refreshToken,
      token_type: "Bearer",
      expires_in: ACCESS_TOKEN_TTL_SECONDS,
      device_id: payload.sub,
    },
    { headers: noStore },
  );
}
