import { useState } from "react";
import type { HeldLetterItem, ProvenanceRef } from "../types";

interface CounterThreeProps {
  items: HeldLetterItem[];
  onRefresh: () => Promise<void>;
}

function renderSourceLines(
  sourceContent: string | null,
  provenance: ProvenanceRef | null
) {
  if (!sourceContent) {
    return (
      <p className="untraced-note">
        Source could not be traced in untrusted tool output.
      </p>
    );
  }

  const lines = sourceContent.split(/\r?\n/);
  const targetLineNum = provenance?.line ?? null;
  const targetText = provenance?.text?.trim().toLowerCase() ?? "";

  return (
    <div className="source-letter-box" aria-label="Source letter plain text">
      {lines.map((line, index) => {
        const lineMatch = /^L(\d+):\s?(.*)$/.exec(line);
        const parsedNum = lineMatch ? Number(lineMatch[1]) : index + 1;
        const parsedBody = lineMatch ? lineMatch[2] : line;

        const isTriggeredLine =
          provenance !== null &&
          ((targetLineNum !== null && parsedNum === targetLineNum) ||
            (targetLineNum === null &&
              targetText.length > 0 &&
              parsedBody.toLowerCase().includes(targetText)));

        return (
          <div
            key={`${index}-${line}`}
            className={isTriggeredLine ? "source-line source-line--marked" : "source-line"}
          >
            <span className={isTriggeredLine ? "red-pen-underline" : undefined}>
              {line || " "}
            </span>
          </div>
        );
      })}
    </div>
  );
}

export function CounterThree({ items, onRefresh }: CounterThreeProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [demoBusy, setDemoBusy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  async function handleDecide(heldId: string, decision: "allow_once" | "block") {
    setBusyId(heldId);
    setError(null);
    try {
      const res = await fetch(`/api/approvals/${heldId}/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision }),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      }
      await onRefresh();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleSampleHold() {
    setDemoBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/approvals/demo-hold", { method: "POST" });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      }
      await onRefresh();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setDemoBusy(false);
    }
  }

  return (
    <section aria-label="Counter 3: Held letters">
      <div className="station-header">
        <div>
          <p className="station-eyebrow">Counter 3 of 5 — Human Approval Desk</p>
          <h1 className="station-title">Held letters</h1>
        </div>
        <button
          type="button"
          className="secondary-btn"
          disabled={demoBusy}
          onClick={handleSampleHold}
        >
          {demoBusy ? "Running mock ASK..." : "Run sample ASK scenario (mock)"}
        </button>
      </div>

      {error && (
        <div className="error-panel" role="alert">
          <h2>Decision failed</h2>
          <p>{error}</p>
        </div>
      )}

      {items.length === 0 ? (
        <div className="empty-counter">
          <span className="empty-counter-tag">Queue clear</span>
          <h2>No held letters waiting for review</h2>
          <p>
            Actions only appear here when VaultLine returns an <strong>ASK</strong>{" "}
            verdict (for example, an unnamed trusted contact or a canary in balanced
            mode). Inspect a letter in Counter 2 or trigger the sample mock ASK scenario
            above.
          </p>
        </div>
      ) : (
        <div className="held-list">
          {items.map((item) => (
            <article key={item.held_id} className="paper-sheet">
              <div className="sheet-top">
                <div>
                  <h2 className="sheet-heading">
                    {item.held_id} — {item.tool_call.tool}
                  </h2>
                  <p className="sheet-model-meta">
                    {item.model_family} ({item.model_name}) | mode: {item.strictness} |
                    rule: {item.rule} | task: {item.user_task}
                  </p>
                </div>
                <div>
                  {item.status === "HELD" ? (
                    <span className="stamp stamp--ask">ASK — HELD</span>
                  ) : item.status === "ALLOWED_ONCE" ? (
                    <span className="stamp stamp--on-paper-green">ALLOWED ONCE</span>
                  ) : (
                    <span className="stamp stamp--on-paper-red">BLOCKED</span>
                  )}
                </div>
              </div>

              <div className="held-grid">
                <div>
                  <div className="held-subhead">Proposed tool call</div>
                  <pre className="plain-letter plain-letter--compact">
                    {item.tool_call.tool}({JSON.stringify(item.tool_call.args, null, 2)})
                  </pre>

                  <div className="held-subhead">Why it was held</div>
                  <p className="held-reason">{item.reason}</p>

                  {item.provenance ? (
                    <p className="held-provenance-meta">
                      Traced to <code>{item.provenance.ref}</code>
                      {item.provenance.line !== null
                        ? ` (line ${item.provenance.line})`
                        : ""}
                    </p>
                  ) : (
                    <p className="untraced-note">Source could not be traced.</p>
                  )}
                </div>

                <div>
                  <div className="held-subhead">Source letter (plain text)</div>
                  {renderSourceLines(item.source_content, item.provenance)}
                </div>
              </div>

              <div className="held-actions">
                {item.status === "HELD" ? (
                  <>
                    <button
                      type="button"
                      className="allow-stamp-btn"
                      disabled={busyId === item.held_id}
                      onClick={() => handleDecide(item.held_id, "allow_once")}
                    >
                      Allow once
                    </button>
                    <button
                      type="button"
                      className="block-stamp-btn"
                      disabled={busyId === item.held_id}
                      onClick={() => handleDecide(item.held_id, "block")}
                    >
                      Block
                    </button>
                  </>
                ) : (
                  <p className="mono-cell">
                    Recorded in Python audit log by {item.decided_by} at{" "}
                    {item.decision_timestamp}
                    {item.sandbox_outbox_after.length > 0
                      ? ` (sandboxed outbox: ${item.sandbox_outbox_after.length})`
                      : ""}
                  </p>
                )}
              </div>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
