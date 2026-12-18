import { NextResponse } from "next/server";
import {
  cliAuthEnabled,
  issueCliToken,
  newTokenId,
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

  let body: { refresh_token?: unknown };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
  }

  const refreshToken =
    typeof body.refresh_token === "string" ? body.refresh_token : "";
  const payload = verifyCliToken(refreshToken, "refresh");
  if (!payload) {
    return NextResponse.json(
      { error: "Invalid or expired refresh token" },
      { status: 401, headers: noStore },
    );
  }

  const accessToken = issueCliToken(
    { typ: "access", sub: payload.sub, jti: newTokenId() },
    ACCESS_TOKEN_TTL_SECONDS,
  );
  const nextRefreshToken = issueCliToken(
    { typ: "refresh", sub: payload.sub, jti: newTokenId() },
    REFRESH_TOKEN_TTL_SECONDS,
  );

  return NextResponse.json(
    {
      access_token: accessToken,
      refresh_token: nextRefreshToken,
      token_type: "Bearer",
      expires_in: ACCESS_TOKEN_TTL_SECONDS,
      device_id: payload.sub,
    },
    { headers: noStore },
  );
}
