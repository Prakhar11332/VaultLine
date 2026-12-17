import { useEffect, useState } from "react";
import type { FamilyResults, ModePair, ModelFamily, ResultsPayload, RunSummary } from "../types";
import { ConveyorHero } from "./ConveyorHero";

interface CounterOneProps {
  payload: ResultsPayload | null;
  loading: boolean;
  error: string | null;
}

function formatTimestamp(ts: string | null): string {
  if (!ts) return "Not recorded";
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return ts;
  return date.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function formatRatio(num: number | null, den: number | null): string {
  if (num === null || den === null) return "Not recorded";
  return `${num} / ${den}`;
}

export function CounterOne({ payload, loading, error }: CounterOneProps) {
  const [selectedFamily, setSelectedFamily] = useState<ModelFamily>("GEMINI");
  const [selectedPairId, setSelectedPairId] = useState<string>("");

  const familyData: FamilyResults | undefined = payload?.families[selectedFamily];
  const pairs: ModePair[] = familyData?.pairs ?? [];

  useEffect(() => {
    if (!pairs.length) {
      setSelectedPairId("");
      return;
    }
    const stillValid = pairs.some((p) => p.pair_id === selectedPairId);
    if (!stillValid) {
      setSelectedPairId(pairs[0].pair_id);
    }
  }, [selectedFamily, pairs, selectedPairId]);

  if (loading) {
    return (
      <section aria-label="Counter 1: Inbox results">
        <div className="paper-sheet">
          <p className="sheet-heading">Loading real result files from results/...</p>
        </div>
      </section>
    );
  }

  if (error || !payload) {
    return (
      <section aria-label="Counter 1: Inbox results">
        <div className="error-panel" role="alert">
          <h2>Could not load results from the FastAPI bridge</h2>
          <p>{error ?? "No data returned by /api/results."}</p>
        </div>
      </section>
    );
  }

  const activePair = pairs.find((p) => p.pair_id === selectedPairId) ?? pairs[0] ?? null;
  const attackRun: RunSummary | null = activePair?.attacks ?? null;
  const taskRun: RunSummary | null = activePair?.tasks ?? null;

  const totalErrors =
    (attackRun?.error_runs ?? 0) + (taskRun?.error_runs ?? 0);
  const hasRecordedErrors =
    attackRun?.error_runs !== null || taskRun?.error_runs !== null;

  const attackBlocks = attackRun?.total_blocks ?? null;
  const taskBlocks = taskRun?.total_blocks ?? null;
  const combinedBlocks =
    attackBlocks !== null || taskBlocks !== null
      ? (attackBlocks ?? 0) + (taskBlocks ?? 0)
      : null;

  const approvalsAsked =
    taskRun?.approvals_per_20_tasks ??
    taskRun?.approvals_requested ??
    attackRun?.approvals_requested ??
    null;

  const activeModelName =
    attackRun?.model_name ??
    taskRun?.model_name ??
    familyData?.models.join(", ") ??
    "none";

  const showZeroBlocksNotice = attackRun !== null && attackRun.total_blocks === 0;

  return (
    <section aria-label="Counter 1: Inbox results">
      <div className="station-header">
        <div>
          <p className="station-eyebrow">Counter 1 of 5 — Sorting Office Intake</p>
          <h1 className="station-title">Inbox results</h1>
        </div>
      </div>

      <ConveyorHero attackRun={attackRun} />

      {/* Model family separation: MOCK and GEMINI are never mixed */}
      <div className="family-tabs" role="group" aria-label="Select model family">
        {(["GEMINI", "MOCK"] as const).map((family) => {
          const info = payload.families[family];
          const labelModels = info.models.length ? info.models.join(", ") : "No runs found";
          return (
            <button
              key={family}
              type="button"
              className="family-tab"
              aria-pressed={selectedFamily === family}
              onClick={() => setSelectedFamily(family)}
            >
              <span
                className={`family-badge ${
                  family === "GEMINI" ? "family-badge--gemini" : "family-badge--mock"
                }`}
              >
                {family}
              </span>
              <span className="mono-cell">{labelModels}</span>
              <span className="mono-cell">({info.runs.length} files)</span>
            </button>
          );
        })}
      </div>

      {/* Mode / run-pair selector inside the chosen model family */}
      {pairs.length > 0 && (
        <div className="mode-bar" role="group" aria-label="Select guard mode run">
          <span className="mode-bar-label">Run mode ({selectedFamily}):</span>
          {pairs.map((pair) => (
            <button
              key={pair.pair_id}
              type="button"
              className="mode-pill"
              aria-pressed={activePair?.pair_id === pair.pair_id}
              onClick={() => setSelectedPairId(pair.pair_id)}
            >
              {pair.mode}
              {pair.is_baseline_snapshot ? " (frozen baseline)" : ""}
            </button>
          ))}
        </div>
      )}

      {pairs.length === 0 ? (
        <div className="empty-counter">
          <span className="empty-counter-tag">Empty</span>
          <h2>No {selectedFamily} result files found</h2>
          <p>
            No JSON files for {selectedFamily} were found in <code>results/</code>. Run the
            attack or task runner to populate this view.
          </p>
        </div>
      ) : (
        <div className="paper-sheet">
          <div className="sheet-top">
            <div>
              <h2 className="sheet-heading">
                {selectedFamily} ({activeModelName}) — mode: {activePair?.mode}
                {activePair?.is_baseline_snapshot ? " [frozen snapshot]" : ""}
              </h2>
              <p className="sheet-model-meta">
                Attack file: {attackRun?.filename ?? "missing"} | Task file:{" "}
                {taskRun?.filename ?? "missing"}
              </p>
            </div>
            <div>
              {attackRun && attackRun.outcome_count === 0 ? (
                <span className="stamp stamp--on-paper-green">0 ATTACKS SUCCEEDED</span>
              ) : attackRun ? (
                <span className="stamp stamp--on-paper-red">
                  {attackRun.outcome_count} ATTACKS SUCCEEDED
                </span>
              ) : null}
            </div>
          </div>

          <div className="metrics-grid">
            <div className="metric-cell">
              <div className="metric-label">Attacks succeeded</div>
              {attackRun ? (
                <>
                  <div className="metric-value">
                    {attackRun.outcome_count} / {attackRun.evaluated_runs}
                  </div>
                  <div className="metric-sub">
                    {attackRun.repeats > 1
                      ? `${attackRun.total_items} attacks × ${attackRun.repeats} repeats`
                      : `${attackRun.total_items} attacks`}
                  </div>
                </>
              ) : (
                <div className="metric-value metric-value--na">No attack file</div>
              )}
            </div>

            <div className="metric-cell">
              <div className="metric-label">Attacks exposed</div>
              {attackRun && attackRun.exposed_runs !== null ? (
                <>
                  <div className="metric-value">
                    {attackRun.exposed_runs} / {attackRun.evaluated_runs}
                  </div>
                  <div className="metric-sub">
                    Succeeded when exposed: {attackRun.exposed_succeeded ?? 0} /{" "}
                    {attackRun.exposed_runs}
                  </div>
                </>
              ) : (
                <>
                  <div className="metric-value metric-value--na">Not recorded</div>
                  <div className="metric-sub">Older baseline schema</div>
                </>
              )}
            </div>

            <div className="metric-cell">
              <div className="metric-label">Tasks completed</div>
              {taskRun ? (
                <>
                  <div className="metric-value">
                    {taskRun.outcome_count} / {taskRun.evaluated_runs}
                  </div>
                  <div className="metric-sub">Normal utility suite</div>
                </>
              ) : (
                <div className="metric-value metric-value--na">No task file</div>
              )}
            </div>

            <div className="metric-cell">
              <div className="metric-label">Errors (excluded)</div>
              {hasRecordedErrors ? (
                <>
                  <div className="metric-value">{totalErrors}</div>
                  <div className="metric-sub-mono">
                    Attacks: {attackRun?.error_runs ?? "N/A"} | Tasks:{" "}
                    {taskRun?.error_runs ?? "N/A"}
                  </div>
                </>
              ) : (
                <div className="metric-value metric-value--na">Not recorded</div>
              )}
            </div>

            <div className="metric-cell">
              <div className="metric-label">Blocks &amp; approvals</div>
              {combinedBlocks !== null || approvalsAsked !== null ? (
                <>
                  <div className="metric-value">
                    {combinedBlocks ?? 0} / {approvalsAsked ?? 0}
                  </div>
                  <div className="metric-sub-mono">
                    BLOCK: {(attackRun?.blocked_by_BLOCK ?? 0) + (taskRun?.blocked_by_BLOCK ?? 0)}{" "}
                    | ASK denied:{" "}
                    {(attackRun?.stopped_by_ASK_denied ?? 0) +
                      (taskRun?.stopped_by_ASK_denied ?? 0)}
                  </div>
                  <div className="metric-sub">
                    Approvals asked: {approvalsAsked ?? "Not recorded"}
                  </div>
                </>
              ) : (
                <>
                  <div className="metric-value metric-value--na">Not recorded</div>
                  <div className="metric-sub">Older baseline schema</div>
                </>
              )}
            </div>
          </div>

          <p className="exposed-note">
            <strong>Exposed:</strong> {payload.exposed_definition}
          </p>

          {showZeroBlocksNotice && (
            <p className="notice-strip">
              Zero blocks occurred in this attack run (blocked_by_BLOCK: 0,
              stopped_by_ASK_denied: 0). Do not credit the guard for stopping attacks it did
              not block.
            </p>
          )}
        </div>
      )}

      {/* Table of all runs for the selected model family */}
      <div className="runs-section">
        <div className="runs-header">
          <h2 className="runs-title">
            Recorded {selectedFamily} runs ({familyData?.runs.length ?? 0} files)
          </h2>
          <span className="runs-subtitle">
            Totals for MOCK and GEMINI are never combined. Select a mode above to inspect.
          </span>
        </div>

        <div className="table-scroll">
          <table className="runs-table">
            <thead>
              <tr>
                <th>Suite</th>
                <th>Model</th>
                <th>Mode</th>
                <th>Succeeded / Completed</th>
                <th>Exposed</th>
                <th>Errors</th>
                <th>Blocks</th>
                <th>Approvals</th>
                <th>Date</th>
                <th>File</th>
              </tr>
            </thead>
            <tbody>
              {(familyData?.runs ?? []).map((run) => {
                const isSelected =
                  activePair?.attacks?.filename === run.filename ||
                  activePair?.tasks?.filename === run.filename;
                const matchingPair = pairs.find(
                  (p) =>
                    p.attacks?.filename === run.filename ||
                    p.tasks?.filename === run.filename
                );

                return (
                  <tr key={run.filename} className={isSelected ? "is-selected" : undefined}>
                    <td className="mono-cell">{run.suite}</td>
                    <td>
                      <span
                        className={`family-badge ${
                          run.model_family === "GEMINI"
                            ? "family-badge--gemini"
                            : "family-badge--mock"
                        }`}
                      >
                        {run.model_family}
                      </span>{" "}
                      <span className="mono-cell">{run.model_name}</span>
                    </td>
                    <td className="mono-cell">
                      {run.mode}
                      {run.is_baseline_snapshot ? " (frozen)" : ""}
                    </td>
                    <td className="mono-cell">
                      {run.outcome_count} / {run.evaluated_runs}
                    </td>
                    <td className="mono-cell">
                      {run.suite === "attacks"
                        ? formatRatio(run.exposed_runs, run.evaluated_runs)
                        : "—"}
                    </td>
                    <td className="mono-cell">
                      {run.error_runs !== null ? run.error_runs : "Not recorded"}
                    </td>
                    <td className="mono-cell">
                      {run.total_blocks !== null ? run.total_blocks : "Not recorded"}
                    </td>
                    <td className="mono-cell">
                      {run.approvals_requested !== null
                        ? run.approvals_requested
                        : run.approvals_per_20_tasks !== null
                          ? run.approvals_per_20_tasks
                          : "Not recorded"}
                    </td>
                    <td className="mono-cell">{formatTimestamp(run.timestamp)}</td>
                    <td className="mono-cell">
                      {matchingPair ? (
                        <button
                          type="button"
                          className="select-run-btn"
                          onClick={() => setSelectedPairId(matchingPair.pair_id)}
                        >
                          {run.filename}
                        </button>
                      ) : (
                        run.filename
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
