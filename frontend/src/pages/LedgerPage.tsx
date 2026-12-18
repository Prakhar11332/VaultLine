import { useMemo, useState } from "react";
import type { AuditEntry } from "../types";

interface LedgerPageProps {
  entries: AuditEntry[];
  availableFiles: string[];
  selectedFile: string;
  loading: boolean;
  error: string | null;
  onSelectFile: (file: string) => void;
  onRefresh: () => void;
}

export function LedgerPage({
  entries,
  availableFiles,
  selectedFile,
  loading,
  error,
  onSelectFile,
  onRefresh,
}: LedgerPageProps) {
  const [verdictFilter, setVerdictFilter] = useState<string>("All");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    if (verdictFilter === "All") return entries;
    return entries.filter((row) => row.status_label === verdictFilter);
  }, [entries, verdictFilter]);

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
            <h1 className="vl-page-title">Ledger</h1>
            <p className="vl-page-lead">
              Audit records read directly from JSONL log files on disk.
            </p>
          </div>

          <button type="button" className="vl-btn" onClick={onRefresh}>
            Refresh
          </button>
        </div>
      </header>

      <section className="vl-panel" aria-label="Ledger filters and entries">
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: 16,
            alignItems: "center",
            justifyContent: "space-between",
          }}
        >
          <div style={{ display: "flex", flexWrap: "wrap", gap: 16, alignItems: "center" }}>
            <div className="vl-field" style={{ minWidth: 210 }}>
              <label className="vl-label" htmlFor="ledger-file-select">
                Log file
              </label>
              <select
                id="ledger-file-select"
                className="vl-select"
                value={selectedFile}
                onChange={(e) => onSelectFile(e.target.value)}
              >
                {(availableFiles.length ? availableFiles : ["audit.jsonl"]).map((f) => (
                  <option key={f} value={f}>
                    logs/{f}
                  </option>
                ))}
                <option value="all">All logs</option>
              </select>
            </div>

            <div className="vl-field">
              <span className="vl-label">Verdict filter</span>
              <div className="vl-segmented" role="group" aria-label="Verdict filter">
                {["All", "Allowed", "Blocked", "Held", "Executed"].map((status) => (
                  <button
                    key={status}
                    type="button"
                    className="vl-seg-btn"
                    aria-pressed={verdictFilter === status}
                    onClick={() => setVerdictFilter(status)}
                  >
                    {status}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <span style={{ color: "var(--ink-muted)", fontSize: 15 }}>
            Showing {filtered.length} of {entries.length} entries
          </span>
        </div>

        {loading ? (
          <div className="vl-state-box" aria-busy="true">
            <strong>Loading ledger</strong>
            <p>Reading GET /api/audit.</p>
          </div>
        ) : error ? (
          <div className="vl-state-box vl-state-box--error" role="alert">
            <strong>Could not load audit ledger</strong>
            <p>{error}</p>
          </div>
        ) : filtered.length === 0 ? (
          <div className="vl-state-box">
            <strong>Not run yet</strong>
            <p>No audit log entries match the selected log file and verdict filter.</p>
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {filtered.slice(0, 80).map((row) => {
              const isOpen = expandedId === row.id;
              return (
                <div
                  key={row.id}
                  className="vl-card"
                  style={{ borderRadius: 2, padding: "14px 16px" }}
                >
                  <div
                    style={{
                      display: "flex",
                      flexWrap: "wrap",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 12,
                    }}
                  >
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "center" }}>
                      <span className="font-log" style={{ color: "var(--ink-muted)" }}>
                        {row.timestamp ? row.timestamp.replace("T", " ").slice(0, 19) : "No timestamp"}
                      </span>
                      <span
                        className={`vl-badge ${
                          row.status_label === "Blocked"
                            ? "vl-badge--red"
                            : row.status_label === "Held"
                              ? "vl-badge--amber"
                              : row.status_label === "Executed"
                                ? "vl-badge--red"
                                : "vl-badge--green"
                        }`}
                      >
                        {row.status_label}
                      </span>
                      <span className="font-log" style={{ fontWeight: 600 }}>
                        {row.proposed_action}
                      </span>
                    </div>

                    <button
                      type="button"
                      className="vl-btn"
                      style={{ padding: "5px 12px", fontSize: 14 }}
                      onClick={() => setExpandedId(isOpen ? null : row.id)}
                    >
                      {isOpen ? "Hide raw line" : "Inspect raw line"}
                    </button>
                  </div>

                  <div style={{ marginTop: 6, fontSize: 15, color: "var(--ink-muted)" }}>
                    Rule: <strong>{row.rule}</strong>, source: <span className="font-log">{row.letter}</span>,
                    summary: {row.result_summary || "No summary"}
                  </div>

                  {isOpen && (
                    <pre
                      className="font-log"
                      style={{
                        margin: "12px 0 0",
                        padding: 12,
                        backgroundColor: "var(--plate)",
                        border: "1px solid var(--border-strong)",
                        borderRadius: 2,
                        whiteSpace: "pre-wrap",
                        wordBreak: "break-word",
                      }}
                    >
                      {JSON.stringify(row.raw, null, 2)}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
