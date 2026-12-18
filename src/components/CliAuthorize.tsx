"use client";

import { useState } from "react";
import { Button } from "@/components/ui/Button";
import { Turnstile } from "@/components/Turnstile";
import { useTurnstile } from "@/hooks/useTurnstile";

interface CliAuthorizeProps {
  redirectUri: string;
  state: string;
  codeChallenge: string;
  port: string;
}

export function CliAuthorize({
  redirectUri,
  state,
  codeChallenge,
  port,
}: CliAuthorizeProps) {
  const { token, setToken, reset, resetKey, siteKey, enabled } = useTurnstile();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function approve() {
    if (busy) return;
    setError("");
    setBusy(true);
    try {
      const res = await fetch("/api/cli/authorize", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          redirectUri,
          state,
          codeChallenge,
          turnstileToken: token || undefined,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        redirect?: string;
        error?: string;
      };
      if (!res.ok || typeof data.redirect !== "string") {
        setError(data.error || "Could not authorize this device. Please try again.");
        reset();
        setBusy(false);
        return;
      }
      window.location.assign(data.redirect);
    } catch {
      setError("Could not reach Downvid. Check your connection and try again.");
      reset();
      setBusy(false);
    }
  }

  return (
    <>
      <p className="mt-3 text-sm leading-relaxed text-ink-soft">
        A command-line app on this computer asked to download media through
        Downvid. Only approve if you just ran{" "}
        <code className="rounded bg-paper-2 px-1 py-0.5 font-mono text-xs text-ink">
          downvid login
        </code>
        .
      </p>

      <div className="mt-5 rounded-lg border border-line bg-paper-2 p-3 text-xs leading-relaxed text-ink-soft">
        Approval is sent only to{" "}
        <span className="font-mono text-ink">127.0.0.1:{port || "?"}</span> on
        this computer. If something else opened this page, close it.
      </div>

      {enabled ? (
        <div className="mt-5 flex justify-center">
          <Turnstile
            key={resetKey}
            siteKey={siteKey}
            action="cli_authorize"
            onToken={setToken}
          />
        </div>
      ) : null}

      {error ? (
        <p
          role="alert"
          className="mt-4 rounded-lg border border-line bg-paper-2 p-3 text-sm text-danger"
        >
          {error}
        </p>
      ) : null}

      <Button
        type="button"
        className="mt-5 w-full"
        size="lg"
        loading={busy}
        onClick={approve}
      >
        Authorize CLI
      </Button>

      <p className="mt-4 text-center text-xs text-ink-soft">
        Pressing Authorize signs this device in for 90 days. Run{" "}
        <code className="font-mono text-ink">downvid logout</code> to remove it
        from this computer.
      </p>
    </>
  );
}
