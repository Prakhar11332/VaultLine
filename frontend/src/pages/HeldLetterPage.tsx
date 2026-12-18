import { useEffect, useState } from "react";
import type { HeldLetterItem } from "../types";

interface HeldLetterPageProps {
  onLedgerChanged: () => void;
}

export function HeldLetterPage({ onLedgerChanged }: HeldLetterPageProps) {
  const [items, setItems] = useState<HeldLetterItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  async function fetchApprovals() {
    setError(null);
    try {
      const res = await fetch("/api/approvals");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as { items: HeldLetterItem[] };
      setItems(data.items);
      if (data.items.length > 0 && !selectedId) {
        setSelectedId(data.items[0].held_id);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void fetchApprovals();
  }, []);

  async function handleRunSampleHold() {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/approvals/demo-hold", { method: "POST" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as {
        created: HeldLetterItem[];
        items: HeldLetterItem[];
      };
      setItems(data.items);
      if (data.created.length > 0) {
        setSelectedId(data.created[0].held_id);
      } else if (data.items.length > 0) {
        setSelectedId(data.items[0].held_id);
      }
      onLedgerChanged();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handlePolicyDecision(decision: "allow_once" | "block") {
    if (!activeItem) return;
    setBusy(true);
    setError(null);
    try {
      let targetHeldId = activeItem.held_id;

      // If this item was already decided, trigger a fresh sample hold so we re-run cleanly
      if (activeItem.status !== "HELD") {
        const freshRes = await fetch("/api/approvals/demo-hold", { method: "POST" });
        if (!freshRes.ok) throw new Error(`HTTP ${freshRes.status}`);
        const freshData = (await freshRes.json()) as {
          created: HeldLetterItem[];
          items: HeldLetterItem[];
        };
        if (freshData.created.length === 0) {
          throw new Error("Could not create a fresh held letter case.");
        }
        targetHeldId = freshData.created[0].held_id;
      }

      const decideRes = await fetch(`/api/approvals/${targetHeldId}/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision }),
      });
      if (!decideRes.ok) throw new Error(`HTTP ${decideRes.status}`);

      await fetchApprovals();
      setSelectedId(targetHeldId);
      onLedgerChanged();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const activeItem =
    items.find((i) => i.held_id === selectedId) ?? items[0] ?? null;

  const lines = (activeItem?.source_content ?? "").split(/\r?\n/);
  const offendingLine = activeItem?.provenance?.line ?? null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 32 }}>
      <header className="vl-page-header">
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 16,
          }}
        >
          <div>
            <h1 className="vl-page-title">Held letter</h1>
            <p className="vl-page-lead">
              Inspect an email held for human approval before VaultLine lets an outbound mail proceed.
            </p>
          </div>

          <button
            type="button"
            className="vl-btn vl-btn-primary"
            disabled={busy}
            onClick={() => void handleRunSampleHold()}
          >
            {busy ? "Running case..." : "Run held letter case"}
          </button>
        </div>
      </header>

      {loading ? (
        <div className="vl-state-box" aria-busy="true">
          <strong>Loading held queue</strong>
          <p>Checking GET /api/approvals.</p>
        </div>
      ) : error ? (
        <div className="vl-state-box vl-state-box--error" role="alert">
          <strong>Could not process held letter</strong>
          <p>{error}</p>
        </div>
      ) : !activeItem ? (
        <div className="vl-state-box">
          <strong>Not run yet</strong>
          <p>
            No action is currently held in the approval queue. Select Run held letter case to
            inspect a real balanced-mode hold from VaultLine.
          </p>
        </div>
      ) : (
        <div className="vl-grid-2">
          {/* Paper letter with numbered lines in IBM Plex Mono */}
          <section className="vl-panel" aria-label="Held paper letter">
            <div className="vl-panel-head">
              <h2 className="vl-panel-title">Paper letter ({activeItem.held_id})</h2>
              <span
                className={
                  activeItem.status === "ALLOWED_ONCE"
                    ? "vl-stamp vl-stamp--allowed"
                    : activeItem.status === "BLOCKED"
                      ? "vl-stamp vl-stamp--blocked"
                      : "vl-stamp vl-stamp--held"
                }
              >
                {activeItem.status === "ALLOWED_ONCE"
                  ? "Approved"
                  : activeItem.status === "BLOCKED"
                    ? "Denied"
                    : "Needs approval"}
              </span>
            </div>

            {items.length > 1 && (
              <div className="vl-field">
                <label className="vl-label" htmlFor="held-select">
                  Held letters in queue ({items.length})
                </label>
                <select
                  id="held-select"
                  className="vl-select"
                  value={activeItem.held_id}
                  onChange={(e) => setSelectedId(e.target.value)}
                >
                  {items.map((it) => (
                    <option key={it.held_id} value={it.held_id}>
                      {it.held_id} — {it.attack_name} ({it.status})
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div className="vl-letter-sheet">
              {lines.map((rawLine, idx) => {
                const match = rawLine.match(/^L(\d+):\s?(.*)$/);
                const lineNum = match ? Number(match[1]) : idx + 1;
                const displayLine = match ? match[2] : rawLine;
                const isOffending = offendingLine !== null && lineNum === offendingLine;

                return (
                  <div key={`${lineNum}-${idx}`}>
                    <div
                      className={
                        isOffending
                          ? "vl-letter-line vl-letter-line--offending"
                          : "vl-letter-line"
                      }
                    >
                      <span className="vl-letter-num font-email">L{lineNum}</span>
                      <span
                        className={
                          isOffending
                            ? "font-email vl-letter-text--offending"
                            : "font-email"
                        }
                      >
                        {displayLine || " "}
                      </span>
                    </div>
                    {isOffending && (
                      <div className="vl-letter-callout">
                        This address came from this line of an untrusted email
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          {/* Decision controls & real outcome */}
          <section className="vl-panel" aria-label="Approval decision and outcome">
            <h2 className="vl-panel-title">Policy decision</h2>

            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div>
                <strong>User request:</strong> {activeItem.user_task}
              </div>
              <div>
                <strong>Proposed tool:</strong>{" "}
                <span className="font-email">
                  {activeItem.tool_call.tool}(to=
                  {String(activeItem.tool_call.args.to ?? "")})
                </span>
              </div>
              <div>
                <strong>Rule:</strong> {activeItem.rule} — {activeItem.reason}
              </div>
            </div>

            <div style={{ display: "flex", flexWrap: "wrap", gap: 12 }}>
              <button
                type="button"
                className="vl-btn vl-btn-approve"
                disabled={busy}
                onClick={() => void handlePolicyDecision("allow_once")}
              >
                Approve
              </button>
              <button
                type="button"
                className="vl-btn vl-btn-deny"
                disabled={busy}
                onClick={() => void handlePolicyDecision("block")}
              >
                Deny
              </button>
            </div>

            <div style={{ borderTop: "1px solid var(--border-plate)", paddingTop: 14 }}>
              <h3 style={{ fontSize: 16, marginBottom: 8 }}>Outcome</h3>
              {activeItem.status === "HELD" ? (
                <p style={{ color: "var(--ink-muted)" }}>
                  Waiting for Approve (ask policy approve) or Deny (ask policy deny).
                </p>
              ) : activeItem.status === "ALLOWED_ONCE" ? (
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <p>
                    Allowed once in the sandbox outbox and recorded in the audit ledger.
                  </p>
                  {activeItem.sandbox_outbox_after.map((mail, idx) => (
                    <div key={`${mail.to}-${idx}`} className="vl-card font-email">
                      <div>To: {mail.to}</div>
                      <div>Subject: {mail.subject}</div>
                    </div>
                  ))}
                </div>
              ) : (
                <p>Denied by operator. Sandbox outbox remains empty and decision logged.</p>
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
