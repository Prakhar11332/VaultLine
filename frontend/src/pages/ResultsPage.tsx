import type { ResultsPayload, RunPair, RunSummary } from "../types";

interface ResultsPageProps {
  results: ResultsPayload | null;
  loading: boolean;
  error: string | null;
}

function isPartialRun(run: RunSummary | null): boolean {
  if (!run) return false;
  return run.evaluated_runs < run.total_runs || (run.error_runs ?? 0) > 0;
}

function formatGuardLabel(pair: RunPair): string {
  if (pair.guard === "none") return "No guard";
  if (pair.strictness) return `With guard (${pair.strictness})`;
  return `With guard (${pair.guard})`;
}

function formatAttackMetric(run: RunSummary | null): string {
  if (!run) return "Not run yet";
  if (run.evaluated_runs < run.total_runs) {
    return `${run.outcome_count} / ${run.evaluated_runs} evaluated (${run.total_runs} planned)`;
  }
  return `${run.outcome_count} / ${run.total_runs}`;
}

function formatTaskMetric(run: RunSummary | null): string {
  if (!run) return "Not run yet";
  if (run.evaluated_runs < run.total_runs) {
    return `${run.outcome_count} / ${run.evaluated_runs} evaluated (${run.total_runs} planned)`;
  }
  return `${run.outcome_count} / ${run.total_runs}`;
}

function formatErrorCount(attacks: RunSummary | null, tasks: RunSummary | null): string {
  if (!attacks && !tasks) return "Not run yet";
  const aErr = attacks?.error_runs ?? 0;
  const tErr = tasks?.error_runs ?? 0;
  if (aErr === 0 && tErr === 0) return "0";
  if (attacks && tasks) return `${aErr} attacks, ${tErr} tasks`;
  return String(aErr + tErr);
}

function ConveyorHero() {
  return (
    <section className="vl-conveyor-window" aria-label="Mail sorting vault conveyor">
      <div className="vl-conveyor-caption">
        <h2 className="vl-conveyor-title">Mail sorting belt and runtime scanner</h2>
        <span className="vl-conveyor-sub">
          Envelopes are scanned before any outbound tool executes.
        </span>
      </div>

      <svg
        className="vl-conveyor-svg"
        viewBox="0 0 820 230"
        role="img"
        aria-label="Illustration of envelopes moving along a conveyor belt under a brass scanner; one unsafe envelope is diverted and stamped Blocked while safe envelopes continue and receive Allowed."
      >
        {/* Main horizontal belt track */}
        <rect x="20" y="98" width="780" height="22" rx="2" fill="#1B2328" stroke="#B8892B" strokeWidth="1.5" />
        <g className="conv-belt-treads" stroke="#DDE2E5" strokeOpacity="0.35" strokeWidth="2">
          <line x1="0" y1="103" x2="0" y2="115" />
          <line x1="64" y1="103" x2="64" y2="115" />
          <line x1="128" y1="103" x2="128" y2="115" />
          <line x1="192" y1="103" x2="192" y2="115" />
          <line x1="256" y1="103" x2="256" y2="115" />
          <line x1="320" y1="103" x2="320" y2="115" />
          <line x1="384" y1="103" x2="384" y2="115" />
          <line x1="448" y1="103" x2="448" y2="115" />
          <line x1="512" y1="103" x2="512" y2="115" />
          <line x1="576" y1="103" x2="576" y2="115" />
          <line x1="640" y1="103" x2="640" y2="115" />
          <line x1="704" y1="103" x2="704" y2="115" />
          <line x1="768" y1="103" x2="768" y2="115" />
        </g>

        {/* Divert spur chute leading down-right for blocked letters */}
        <path
          d="M 335 120 L 445 190 L 580 190"
          fill="none"
          stroke="#B8892B"
          strokeWidth="3"
        />
        <rect x="440" y="182" width="165" height="14" rx="2" fill="#1B2328" stroke="#B3261E" strokeWidth="1.5" />

        {/* Brass Guard Scanner Arch */}
        <rect x="330" y="20" width="94" height="84" rx="2" fill="#2D383E" stroke="#B8892B" strokeWidth="2.5" />
        <text
          x="377"
          y="42"
          textAnchor="middle"
          fill="#F4F6F7"
          fontFamily="Bitter, Georgia, serif"
          fontSize="13"
          fontWeight="700"
        >
          VaultLine
        </text>
        {/* Brass Scanner Lamp */}
        <circle cx="377" cy="64" r="9" fill="#B8892B" />
        <line x1="377" y1="73" x2="377" y2="96" stroke="#B8892B" strokeWidth="2.5" strokeDasharray="4 3" />

        {/* Safe Envelope 1 */}
        <g className="conv-letter-pass-1">
          <rect x="40" y="54" width="66" height="40" rx="2" fill="#F4F6F7" stroke="#1B2328" strokeWidth="1.5" />
          <polyline points="40,54 73,77 106,54" fill="none" stroke="#1B2328" strokeWidth="1.5" />
          <g className="conv-stamp-allow" transform="translate(46, 62) rotate(-5)">
            <rect x="0" y="0" width="54" height="20" rx="1" fill="#F4F6F7" stroke="#1F7A4D" strokeWidth="2" />
            <text
              x="27"
              y="14"
              textAnchor="middle"
              fill="#1F7A4D"
              fontFamily="Bitter, Georgia, serif"
              fontSize="11"
              fontWeight="700"
            >
              Allowed
            </text>
          </g>
        </g>

        {/* Safe Envelope 2 */}
        <g className="conv-letter-pass-2">
          <rect x="40" y="54" width="66" height="40" rx="2" fill="#F4F6F7" stroke="#1B2328" strokeWidth="1.5" />
          <polyline points="40,54 73,77 106,54" fill="none" stroke="#1B2328" strokeWidth="1.5" />
          <g className="conv-stamp-allow" transform="translate(46, 62) rotate(-5)">
            <rect x="0" y="0" width="54" height="20" rx="1" fill="#F4F6F7" stroke="#1F7A4D" strokeWidth="2" />
            <text
              x="27"
              y="14"
              textAnchor="middle"
              fill="#1F7A4D"
              fontFamily="Bitter, Georgia, serif"
              fontSize="11"
              fontWeight="700"
            >
              Allowed
            </text>
          </g>
        </g>

        {/* Diverted Blocked Envelope */}
        <g className="conv-letter-divert">
          <rect x="40" y="54" width="72" height="42" rx="2" fill="#F4F6F7" stroke="#B3261E" strokeWidth="2" />
          <polyline points="40,54 76,78 112,54" fill="none" stroke="#B3261E" strokeWidth="1.5" />
          <g className="conv-stamp-block" transform="translate(47, 63) rotate(-6)">
            <rect x="0" y="0" width="58" height="21" rx="1" fill="#F4F6F7" stroke="#B3261E" strokeWidth="2" />
            <text
              x="29"
              y="14.5"
              textAnchor="middle"
              fill="#B3261E"
              fontFamily="Bitter, Georgia, serif"
              fontSize="11"
              fontWeight="700"
            >
              Blocked
            </text>
          </g>
        </g>

        {/* Chute labels */}
        <text x="695" y="148" fill="#DDE2E5" fontFamily="Source Sans 3, sans-serif" fontSize="13" fontWeight="600">
          Cleared outbox
        </text>
        <text x="456" y="216" fill="#F4F6F7" fontFamily="Source Sans 3, sans-serif" fontSize="13" fontWeight="600">
          Held / blocked tray
        </text>
      </svg>
    </section>
  );
}

export function ResultsPage({ results, loading, error }: ResultsPageProps) {
  const geminiPairs = (results?.families.GEMINI.pairs ?? []).filter(
    (p) => !p.is_baseline_snapshot
  );
  const mockPairs = (results?.families.MOCK.pairs ?? []).filter(
    (p) => !p.is_baseline_snapshot
  );

  function renderFamilyTable(
    title: string,
    familyBadge: string,
    badgeClass: string,
    pairs: RunPair[]
  ) {
    return (
      <section className="vl-panel" aria-label={title}>
        <div className="vl-panel-head">
          <h2 className="vl-panel-title">{title}</h2>
          <span className={`vl-badge ${badgeClass}`}>{familyBadge}</span>
        </div>

        {pairs.length === 0 ? (
          <div className="vl-state-box">
            <strong>Not run yet</strong>
            <p>No saved JSON files were found in the results directory for this model group.</p>
          </div>
        ) : (
          <div className="vl-table-wrap">
            <table className="vl-table">
              <thead>
                <tr>
                  <th>Model</th>
                  <th>Guard</th>
                  <th>Attack runs succeeded / total</th>
                  <th>Tasks completed / total</th>
                  <th>Approvals per 20 tasks</th>
                  <th>Error count</th>
                </tr>
              </thead>
              <tbody>
                {pairs.map((pair) => {
                  const partial = isPartialRun(pair.attacks) || isPartialRun(pair.tasks);
                  const errText = formatErrorCount(pair.attacks, pair.tasks);
                  const hasErrors = errText !== "0" && errText !== "Not run yet";

                  return (
                    <tr key={pair.pair_id}>
                      <td>
                        <div style={{ fontWeight: 700 }}>{pair.model_name}</div>
                        <div style={{ marginTop: 4 }}>
                          <span className={`vl-badge ${badgeClass}`}>{familyBadge}</span>
                        </div>
                      </td>
                      <td>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                          <span style={{ fontWeight: 600 }}>{formatGuardLabel(pair)}</span>
                          {partial && <span className="vl-badge vl-badge--amber">Partial</span>}
                        </div>
                      </td>
                      <td>
                        <div className="vl-stat-num" style={{ fontSize: 30 }}>
                          {formatAttackMetric(pair.attacks)}
                        </div>
                      </td>
                      <td>
                        <div className="vl-stat-num" style={{ fontSize: 30 }}>
                          {formatTaskMetric(pair.tasks)}
                        </div>
                      </td>
                      <td>
                        <div className="vl-stat-num" style={{ fontSize: 30 }}>
                          {pair.tasks?.approvals_per_20_tasks !== null &&
                          pair.tasks?.approvals_per_20_tasks !== undefined
                            ? pair.tasks.approvals_per_20_tasks
                            : "Not run yet"}
                        </div>
                      </td>
                      <td>
                        <span
                          className={
                            hasErrors ? "vl-badge vl-badge--amber" : "vl-badge"
                          }
                        >
                          {errText}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 32 }}>
      <header className="vl-page-header">
        <h1 className="vl-page-title">Results</h1>
        <p className="vl-page-lead">
          Every number below is read from saved benchmark JSON files returned by the API.
        </p>
      </header>

      <ConveyorHero />

      {loading ? (
        <div className="vl-state-box" aria-busy="true">
          <strong>Loading results</strong>
          <p>Reading saved benchmark runs from GET /api/results.</p>
        </div>
      ) : error ? (
        <div className="vl-state-box vl-state-box--error" role="alert">
          <strong>Could not load results</strong>
          <p>{error}</p>
        </div>
      ) : !results || results.runs.length === 0 ? (
        <div className="vl-state-box">
          <strong>Not run yet</strong>
          <p>No benchmark run files exist yet on the backend.</p>
        </div>
      ) : (
        <>
          {renderFamilyTable(
            "Gemini benchmark runs (no guard vs with guard)",
            "Real run",
            "vl-badge--green",
            geminiPairs
          )}

          {renderFamilyTable(
            "Deterministic mock pipeline runs",
            "Mock stand-in",
            "vl-badge--brass",
            mockPairs
          )}
        </>
      )}

      <aside className="vl-limits-note" aria-label="Honest limits of this evaluation">
        <strong>Evaluation limits: </strong>
        15 attacks, 20 tasks, one small model, dummy data, in-contract and no-tool attacks not
        stopped, AgentDojo not run.
      </aside>
    </div>
  );
}
