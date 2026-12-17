import { useCallback, useEffect, useState } from "react";
import type { AuditEntry, AuditPayload } from "../types";

const VERDICT_FILTERS = ["ALL", "ALLOW", "ALLOW_ONCE", "ASK", "BLOCK", "DENY"] as const;

function verdictStampClass(verdict: string): string {
  if (verdict === "BLOCK" || verdict === "DENY") {
    return "stamp stamp--blocked";
  }
  if (verdict === "ASK") {
    return "stamp stamp--ask";
  }
  return "stamp stamp--allowed";
}

function formatTime(ts: string | null): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toISOString().replace("T", " ").slice(0, 19);
}

export function CounterFive() {
  const [logFile, setLogFile] = useState<string>("audit.jsonl");
  const [verdictFilter, setVerdictFilter] = useState<string>("ALL");
  const [payload, setPayload] = useState<AuditPayload | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const loadAudit = useCallback(async (targetFile: string) => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/audit?log_file=${encodeURIComponent(targetFile)}`);
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      }
      const data = (await res.json()) as AuditPayload;
      setPayload(data);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAudit(logFile);
  }, [logFile, loadAudit]);

  const entries = payload?.entries ?? [];
  const filtered =
    verdictFilter === "ALL"
      ? entries
      : entries.filter((e) => e.verdict === verdictFilter);

  const selectedEntry: AuditEntry | null =
    filtered.find((e) => e.id === selectedId) ?? null;

  function handleExportJson() {
    const blob = new Blob(
      [JSON.stringify(filtered.map((e) => e.raw), null, 2)],
      { type: "application/json" }
    );
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `vaultline-ledger-${logFile.replace(".jsonl", "")}-${verdictFilter.toLowerCase()}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section aria-label="Counter 5: Audit ledger">
      <div className="station-header">
        <div>
          <p className="station-eyebrow">Counter 5 of 5 — Append-Only Audit Ledger</p>
          <h1 className="station-title">Ledger</h1>
        </div>

        <div className="ledger-top-actions">
          <button
            type="button"
            className="secondary-btn"
            onClick={() => void loadAudit(logFile)}
          >
            Refresh
          </button>
          <button
            type="button"
            className="primary-stamp-btn"
            disabled={filtered.length === 0}
            onClick={handleExportJson}
          >
            Export JSON ({filtered.length})
          </button>
        </div>
      </div>

      <div className="inspect-controls">
        <div className="control-row">
          <div className="control-group">
            <label className="control-label" htmlFor="audit-file-select">
              Log file
            </label>
            <select
              id="audit-file-select"
              className="steel-select"
              value={logFile}
              onChange={(e) => {
                setSelectedId(null);
                setLogFile(e.target.value);
              }}
            >
              {(payload?.available_files ?? ["audit.jsonl"]).map((name) => (
                <option key={name} value={name}>
                  logs/{name}
                </option>
              ))}
              <option value="all">All log files</option>
            </select>
          </div>

          <div className="control-group">
            <span className="control-label">Filter by verdict</span>
            <div className="toggle-pair ledger-filter-row" role="group" aria-label="Filter by verdict">
              {VERDICT_FILTERS.map((v) => (
                <button
                  key={v}
                  type="button"
                  className="mode-pill"
                  aria-pressed={verdictFilter === v}
                  onClick={() => setVerdictFilter(v)}
                >
                  {v}
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>

      {error && (
        <div className="error-panel" role="alert">
          <h2>Could not load audit log</h2>
          <p>{error}</p>
        </div>
      )}

      {loading ? (
        <div className="paper-sheet">
          <p className="sheet-heading">Loading logs/*.jsonl...</p>
        </div>
      ) : filtered.length === 0 ? (
        <div className="empty-counter">
          <span className="empty-counter-tag">No matching rows</span>
          <h2>No audit entries for this filter</h2>
          <p>
            Run an inspection in Counter 2, decide a held letter in Counter 3, or run
            any tool via the CLI to append rows to <code>logs/audit.jsonl</code>.
          </p>
        </div>
      ) : (
        <div className="runs-section">
          <div className="runs-header">
            <h2 className="runs-title">
              Showing {filtered.length} of {entries.length} entries
            </h2>
            <span className="runs-subtitle">
              Click any row to inspect full detail and provenance.
            </span>
          </div>

          <div className="table-scroll">
            <table className="runs-table">
              <thead>
                <tr>
                  <th>Time (UTC)</th>
                  <th>Letter</th>
                  <th>Proposed action</th>
                  <th>Rule</th>
                  <th>Verdict</th>
                  <th>Who decided</th>
                  <th>Model</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((entry) => {
                  const isOpen = selectedEntry?.id === entry.id;
                  return (
                    <tr
                      key={entry.id}
                      className={isOpen ? "is-selected" : undefined}
                    >
                      <td className="mono-cell">{formatTime(entry.timestamp)}</td>
                      <td className="mono-cell">{entry.letter}</td>
                      <td className="mono-cell">
                        <button
                          type="button"
                          className="select-run-btn ledger-row-btn"
                          aria-expanded={isOpen}
                          onClick={() =>
                            setSelectedId(isOpen ? null : entry.id)
                          }
                        >
                          {entry.proposed_action}
                        </button>
                      </td>
                      <td className="mono-cell">{entry.rule}</td>
                      <td>
                        <span className={verdictStampClass(entry.verdict)}>
                          {entry.verdict}
                        </span>
                      </td>
                      <td className="mono-cell">{entry.who_decided}</td>
                      <td className="mono-cell">{entry.model}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {selectedEntry && (
            <div className="paper-sheet ledger-detail" aria-label="Selected log detail">
              <div className="sheet-top">
                <div>
                  <h3 className="sheet-heading">
                    Entry {selectedEntry.id} — {selectedEntry.verdict}
                  </h3>
                  <p className="sheet-model-meta">
                    {selectedEntry.result_summary}
                  </p>
                </div>
                <button
                  type="button"
                  className="secondary-btn"
                  onClick={() => setSelectedId(null)}
                >
                  Close
                </button>
              </div>
              <pre className="plain-letter">
                {JSON.stringify(selectedEntry.raw, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
