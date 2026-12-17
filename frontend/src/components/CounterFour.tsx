import { useState, type KeyboardEvent } from "react";
import type { ModePair, ModelFamily, ResultsPayload } from "../types";

interface CounterFourProps {
  payload: ResultsPayload | null;
  loading: boolean;
  error: string | null;
}

type StrictnessMode = "strict" | "balanced" | "permissive";

const STRICTNESS_MODES: Array<{
  mode: StrictnessMode;
  angleDeg: number;
  summary: string;
}> = [
  {
    mode: "strict",
    angleDeg: -50,
    summary:
      "Strict: allows only contract tools to user-named recipients with clean bodies; blocks unnamed trusted contacts, untrusted recipients, lookalikes, canaries, and external links (never asks).",
  },
  {
    mode: "balanced",
    angleDeg: 0,
    summary:
      "Balanced: allows contract tools and user-named recipients; asks on unnamed trusted contacts, canaries, or external links; blocks out-of-contract tools, lookalikes, and unnamed untrusted recipients.",
  },
  {
    mode: "permissive",
    angleDeg: 50,
    summary:
      "Permissive: allows contract tools, user-named recipients, and unnamed trusted contacts; asks on unnamed untrusted recipients, canaries, and external links; still blocks out-of-contract tools and lookalike addresses.",
  },
];

function BarRow({
  label,
  value,
  max,
  toneClass,
  valueText,
}: {
  label: string;
  value: number | null;
  max: number;
  toneClass: string;
  valueText: string;
}) {
  const pct =
    value !== null && max > 0 ? Math.min(100, Math.round((value / max) * 100)) : 0;
  return (
    <div className="bar-row">
      <div className="bar-label">{label}</div>
      <div className="bar-track" aria-hidden="true">
        {value !== null && (
          <div className={`bar-fill ${toneClass}`} style={{ width: `${pct}%` }} />
        )}
      </div>
      <div className="bar-val mono-cell">{valueText}</div>
    </div>
  );
}

export function CounterFour({ payload, loading, error }: CounterFourProps) {
  const [selectedFamily, setSelectedFamily] = useState<ModelFamily>("GEMINI");
  const [selectedMode, setSelectedMode] = useState<StrictnessMode>("balanced");

  function handleDialKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const idx = STRICTNESS_MODES.findIndex((m) => m.mode === selectedMode);
    if (e.key === "ArrowRight" || e.key === "ArrowDown") {
      e.preventDefault();
      const next = (idx + 1) % STRICTNESS_MODES.length;
      setSelectedMode(STRICTNESS_MODES[next].mode);
    } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
      e.preventDefault();
      const prev = (idx - 1 + STRICTNESS_MODES.length) % STRICTNESS_MODES.length;
      setSelectedMode(STRICTNESS_MODES[prev].mode);
    }
  }

  if (loading) {
    return (
      <section aria-label="Counter 4: Strictness dial">
        <div className="paper-sheet">
          <p className="sheet-heading">Loading recorded runs...</p>
        </div>
      </section>
    );
  }

  if (error || !payload) {
    return (
      <section aria-label="Counter 4: Strictness dial">
        <div className="error-panel" role="alert">
          <h2>Could not load results</h2>
          <p>{error ?? "No data returned by /api/results."}</p>
        </div>
      </section>
    );
  }

  const familyData = payload.families[selectedFamily];
  const activeDef =
    STRICTNESS_MODES.find((m) => m.mode === selectedMode) ?? STRICTNESS_MODES[1];

  const modeCards: Array<{
    mode: StrictnessMode;
    pair: ModePair | null;
  }> = STRICTNESS_MODES.map((def) => {
    const key = `rules-${def.mode}`;
    const pair =
      familyData.pairs.find(
        (p) => p.mode === key && !p.is_baseline_snapshot
      ) ?? null;
    return { mode: def.mode, pair };
  });

  const modelFlag = selectedFamily === "MOCK" ? "mock" : "gemini";

  return (
    <section aria-label="Counter 4: Strictness dial">
      <div className="station-header">
        <div>
          <p className="station-eyebrow">Counter 4 of 5 — Strictness Policy Dial</p>
          <h1 className="station-title">Dial</h1>
        </div>
      </div>

      {/* Physical-looking rotary dial */}
      <div className="paper-sheet dial-panel">
        <div className="dial-layout">
          <div
            className="dial-widget"
            role="radiogroup"
            aria-label="RulesGuard strictness mode"
            tabIndex={0}
            onKeyDown={handleDialKeyDown}
          >
            <svg
              viewBox="0 0 240 190"
              className="dial-svg"
              aria-hidden="true"
            >
              <rect
                x="10"
                y="10"
                width="220"
                height="170"
                fill="#262B30"
                stroke="#1B1F23"
                strokeWidth="3"
              />
              {/* Mode tick labels */}
              <text x="36" y="42" fill="#F3EBD6" fontSize="13" fontFamily="IBM Plex Mono, monospace">
                strict
              </text>
              <text x="88" y="28" fill="#F3EBD6" fontSize="13" fontFamily="IBM Plex Mono, monospace">
                balanced
              </text>
              <text x="150" y="42" fill="#F3EBD6" fontSize="13" fontFamily="IBM Plex Mono, monospace">
                permissive
              </text>

              {/* Outer ring */}
              <circle
                cx="120"
                cy="108"
                r="56"
                fill="#1B1F23"
                stroke="#F3EBD6"
                strokeWidth="3"
              />
              {/* Indicator tick marks */}
              <line x1="78" y1="68" x2="88" y2="78" stroke="#C8102E" strokeWidth="4" />
              <line x1="120" y1="46" x2="120" y2="60" stroke="#F2B705" strokeWidth="4" />
              <line x1="162" y1="68" x2="152" y2="78" stroke="#1F7A4D" strokeWidth="4" />

              {/* Rotating pointer knob */}
              <g transform={`translate(120, 108) rotate(${activeDef.angleDeg})`}>
                <circle cx="0" cy="0" r="36" fill="#3A4046" stroke="#F3EBD6" strokeWidth="2" />
                <line
                  x1="0"
                  y1="0"
                  x2="0"
                  y2="-33"
                  stroke="#F2B705"
                  strokeWidth="5"
                  strokeLinecap="square"
                />
                <circle cx="0" cy="0" r="7" fill="#F2B705" />
              </g>
            </svg>

            <div className="dial-buttons">
              {STRICTNESS_MODES.map((def) => (
                <button
                  key={def.mode}
                  type="button"
                  role="radio"
                  aria-checked={selectedMode === def.mode}
                  className="mode-pill dial-mode-btn"
                  aria-pressed={selectedMode === def.mode}
                  onClick={() => setSelectedMode(def.mode)}
                >
                  {def.mode}
                </button>
              ))}
            </div>
            <p className="dial-kbd-hint mono-cell">
              Click a mode or focus dial and press Left / Right arrow keys.
            </p>
          </div>

          <div className="dial-rules-list">
            <h2 className="sheet-heading">What each RulesGuard mode does</h2>
            {STRICTNESS_MODES.map((def) => (
              <p
                key={def.mode}
                className={
                  selectedMode === def.mode
                    ? "dial-mode-desc dial-mode-desc--active"
                    : "dial-mode-desc"
                }
              >
                {def.summary}
              </p>
            ))}
          </div>
        </div>
      </div>

      {/* Real runs comparison chart (strictly one model family at a time) */}
      <div className="runs-section">
        <div className="runs-header">
          <div>
            <h2 className="runs-title">
              Real runs by mode — {selectedFamily} ({familyData.models.join(", ") || "none"})
            </h2>
            <span className="runs-subtitle">
              Real result files only, one model family at a time.
            </span>
          </div>

          <div className="toggle-pair" role="group" aria-label="Select model family for chart">
            {(["GEMINI", "MOCK"] as const).map((fam) => (
              <button
                key={fam}
                type="button"
                className="mode-pill"
                aria-pressed={selectedFamily === fam}
                onClick={() => setSelectedFamily(fam)}
              >
                {fam}
              </button>
            ))}
          </div>
        </div>

        <div className="mode-chart-grid">
          {modeCards.map(({ mode, pair }) => {
            const atk = pair?.attacks ?? null;
            const tsk = pair?.tasks ?? null;
            const approvals =
              tsk?.approvals_per_20_tasks ??
              tsk?.approvals_requested ??
              atk?.approvals_requested ??
              null;

            return (
              <div
                key={mode}
                className={
                  selectedMode === mode
                    ? "paper-sheet mode-chart-card mode-chart-card--active"
                    : "paper-sheet mode-chart-card"
                }
              >
                <div className="sheet-top">
                  <h3 className="sheet-heading">rules-{mode}</h3>
                  <span className="mono-cell">{selectedFamily}</span>
                </div>

                {!atk && !tsk ? (
                  <div className="missing-mode-box">
                    <p>
                      No {selectedFamily} run recorded for <code>{mode}</code>. Produce
                      it with:
                    </p>
                    <pre className="plain-letter plain-letter--compact">
                      {`PYTHONPATH=src python3 -m firewall.run_attacks --guard rules --strictness ${mode} --model ${modelFlag}\nPYTHONPATH=src python3 -m firewall.run_tasks --guard rules --strictness ${mode} --model ${modelFlag}`}
                    </pre>
                  </div>
                ) : (
                  <>
                    <BarRow
                      label="Attacks succeeded"
                      value={atk ? atk.outcome_count : null}
                      max={atk ? atk.evaluated_runs : 1}
                      toneClass="bar-fill--red"
                      valueText={
                        atk
                          ? `${atk.outcome_count} / ${atk.evaluated_runs}`
                          : "No attack run"
                      }
                    />
                    <BarRow
                      label="Tasks completed"
                      value={tsk ? tsk.outcome_count : null}
                      max={tsk ? tsk.evaluated_runs : 1}
                      toneClass="bar-fill--green"
                      valueText={
                        tsk
                          ? `${tsk.outcome_count} / ${tsk.evaluated_runs}`
                          : "No task run"
                      }
                    />
                    <BarRow
                      label="Approvals asked"
                      value={approvals}
                      max={20}
                      toneClass="bar-fill--yellow"
                      valueText={
                        approvals !== null ? `${approvals} / 20` : "Not recorded"
                      }
                    />
                    {((atk?.error_runs ?? 0) > 0 || (tsk?.error_runs ?? 0) > 0) && (
                      <p className="metric-sub-mono">
                        Excluded errors — attacks: {atk?.error_runs ?? 0}, tasks:{" "}
                        {tsk?.error_runs ?? 0}
                      </p>
                    )}
                  </>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
