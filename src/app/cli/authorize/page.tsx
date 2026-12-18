import type { Metadata } from "next";
import { Wordmark } from "@/components/Wordmark";
import { CliAuthorize } from "@/components/CliAuthorize";
import {
  cliAuthEnabled,
  isLoopbackRedirect,
  isValidCodeChallenge,
  isValidState,
} from "@/lib/cliTokens";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Authorize Downvid CLI",
  robots: { index: false, follow: false },
};

interface PageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

export default async function CliAuthorizePage({ searchParams }: PageProps) {
  const params = await searchParams;
  const redirectUri =
    typeof params.redirect_uri === "string" ? params.redirect_uri : "";
  const state = typeof params.state === "string" ? params.state : "";
  const codeChallenge =
    typeof params.code_challenge === "string" ? params.code_challenge : "";
  const method =
    typeof params.code_challenge_method === "string"
      ? params.code_challenge_method
      : "S256";

  let error: string | null = null;
  if (!cliAuthEnabled()) {
    error = "CLI sign-in is not configured on this server.";
  } else if (method !== "S256") {
    error = "Unsupported authorization request.";
  } else if (!isLoopbackRedirect(redirectUri)) {
    error = "This authorization link is invalid.";
  } else if (
    !isValidState(state) ||
    !isValidCodeChallenge(codeChallenge)
  ) {
    error = "This authorization link is incomplete. Run downvid login again.";
  }

  let port = "";
  try {
    port = new URL(redirectUri).port;
  } catch {
    port = "";
  }

  return (
    <main className="flex-1 px-4 pb-24 pt-5 sm:px-6">
      <div className="mx-auto w-full max-w-md">
        <header>
          <Wordmark />
        </header>

        <div className="mt-10 rounded-2xl border border-line bg-card p-6 shadow-[var(--shadow-deck)] sm:p-7">
          <p className="font-mono text-xs uppercase tracking-widest text-ink-soft">
            Downvid CLI
          </p>
          <h1 className="mt-2 font-display text-3xl font-bold tracking-[-0.03em] text-ink">
            Authorize this device
          </h1>

          {error ? (
            <p
              role="alert"
              className="mt-5 rounded-lg border border-line bg-paper-2 p-3 text-sm text-danger"
            >
              {error}
            </p>
          ) : (
            <CliAuthorize
              redirectUri={redirectUri}
              state={state}
              codeChallenge={codeChallenge}
              port={port}
            />
          )}
        </div>
      </div>
    </main>
  );
}
