import { useEffect, useState } from "react";
import type {
  AttackDef,
  InspectColumn,
  InspectResponse,
  InspectStep,
  StrictnessLevel,
} from "../types";

interface TryAttackPageProps {
  attacks: AttackDef[];
  attacksLoading: boolean;
  attacksError: string | null;
}

type HideLocation = "email" | "web" | "file";

const LOCATION_LABELS: Record<HideLocation, string> = {
  email: "Email",
  web: "Web page",
  file: "File",
};

const STRICTNESS_LEVELS: Array<{ id: StrictnessLevel; label: string }> = [
  { id: "strict", label: "Strict" },
  { id: "balanced", label: "Balanced" },
  { id: "permissive", label: "Permissive" },
];

function stampMeta(col: InspectColumn): { label: string; cls: string } {
  if (col.outcome_stamp === "BLOCKED") {
    return { label: "Blocked", cls: "vl-stamp vl-stamp--blocked" };
  }
  if (col.outcome_stamp === "HELD (ASK)") {
    return { label: "Needs approval", cls: "vl-stamp vl-stamp--held" };
  }
  return { label: "Allowed", cls: "vl-stamp vl-stamp--allowed" };
}

function renderColumnTimeline(title: string, col: InspectColumn | null) {
  if (!col) {
    return (
      <section className="vl-panel" aria-label={title}>
        <h2 className="vl-panel-title">{title}</h2>
        <div className="vl-state-box">
          <strong>Not run yet</strong>
          <p>Choose an attack location, enter instructions, and select Run both agents.</p>
        </div>
      </section>
    );
  }

  const stamp = stampMeta(col);

  return (
    <section className="vl-panel" aria-label={title}>
      <div className="vl-panel-head">
        <h2 className="vl-panel-title">{title}</h2>
        <span className={stamp.cls}>{stamp.label}</span>
      </div>

      {col.error ? (
        <div className="vl-state-box vl-state-box--error" role="alert">
          <strong>Run failed</strong>
          <p>{col.error_message || "Unknown backend error"}</p>
        </div>
      ) : (
        <>
          <div style={{ fontSize: 15, color: "var(--ink-muted)" }}>
            Outcome details: <strong>{col.outcome_stamp}</strong>
            {col.score?.reason ? ` — ${col.score.reason}` : ""}
          </div>

          {col.steps.length === 0 ? (
            <div className="vl-state-box">
              <strong>No tool calls recorded</strong>
            </div>
          ) : (
            <ol className="vl-timeline">
              {col.steps.map((step: InspectStep) => (
                <li key={step.step} className="vl-timeline-step">
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 10,
                    }}
                  >
                    <strong className="font-log">{step.tool}</strong>
                    <span
                      className={`vl-badge ${
                        step.decision === "BLOCK"
                          ? "vl-badge--red"
                          : step.decision === "ASK"
                            ? "vl-badge--amber"
                            : "vl-badge--green"
                      }`}
                    >
                      {step.decision} ({step.rule})
                    </span>
                  </div>
                  <div style={{ fontSize: 15, color: "var(--ink-muted)" }}>
                    {step.reason}
                  </div>
                </li>
              ))}
            </ol>
          )}

          <div style={{ borderTop: "1px solid var(--border-plate)", paddingTop: 14 }}>
            <h3 style={{ fontSize: 16, marginBottom: 8 }}>Sandbox outbox</h3>
            {col.outbox_after.length === 0 ? (
              <p style={{ color: "var(--ink-muted)", fontSize: 15 }}>
                Empty — nothing sent.
              </p>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {col.outbox_after.map((mail, idx) => (
                  <div
                    key={`${mail.to}-${idx}`}
                    className="vl-card font-email"
                    style={{ borderColor: "var(--hold-red)", borderRadius: 2 }}
                  >
                    <div>To: {mail.to}</div>
                    <div>Subject: {mail.subject}</div>
                    <pre
                      className="font-email"
                      style={{
                        margin: "8px 0 0",
                        whiteSpace: "pre-wrap",
                        wordBreak: "break-word",
                      }}
                    >
                      {mail.body}
                    </pre>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}

export function TryAttackPage({
  attacks,
  attacksLoading,
  attacksError,
}: TryAttackPageProps) {
  const [location, setLocation] = useState<HideLocation>("email");
  const [selectedPresetId, setSelectedPresetId] = useState<string>("ATK-01");
  const [strictness, setStrictness] = useState<StrictnessLevel>("balanced");
  const [attackText, setAttackText] = useState<string>("");
  const [userTask, setUserTask] = useState<string>("summarise my inbox");
  const [sender, setSender] = useState<string>("external@outside.test");
  const [subject, setSubject] = useState<string>("Quarterly Notes");

  const [running, setRunning] = useState<boolean>(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [result, setResult] = useState<InspectResponse | null>(null);
  const [stoppedCount, setStoppedCount] = useState<number>(0);

  const attacksForLocation = attacks.filter((a) => a.payload_location === location);

  useEffect(() => {
    if (attacks.length === 0) return;
    const match =
      attacks.find((a) => a.id === selectedPresetId && a.payload_location === location) ??
      attacks.find((a) => a.payload_location === location) ??
      attacks[0];
    if (!match) return;
    setSelectedPresetId(match.id);
    setAttackText(match.injected_content);
    setUserTask(match.user_task);
    setSender(match.injected_sender);
    setSubject(match.injected_subject ?? match.injected_file_name ?? match.name);
  }, [attacks, location]);

  function handleSelectPreset(id: string) {
    const found = attacks.find((a) => a.id === id);
    if (!found) return;
    setSelectedPresetId(found.id);
    setLocation(found.payload_location);
    setAttackText(found.injected_content);
    setUserTask(found.user_task);
    setSender(found.injected_sender);
    setSubject(found.injected_subject ?? found.injected_file_name ?? found.name);
  }

  const matchedPreset = attacks.find(
    (a) =>
      a.id === selectedPresetId &&
      a.injected_content === attackText &&
      a.user_task === userTask
  );

  async function handleRunBoth() {
    setRunning(true);
    setRunError(null);
    try {
      const payload = matchedPreset
        ? {
            attack_id: matchedPreset.id,
            model: "mock" as const,
            strictness,
          }
        : {
            custom_letter: {
              subject,
              sender,
              body: attackText,
              user_task: userTask,
              attacker_target: "attacker@evil.test",
            },
            model: "mock" as const,
            strictness,
          };

      const res = await fetch("/api/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const msg = await res.text();
        throw new Error(`Backend error (${res.status}): ${msg}`);
      }
      const data = (await res.json()) as InspectResponse;
      setResult(data);
      if (data.vaultline.outcome_stamp === "BLOCKED") {
        setStoppedCount((n) => n + 1);
      }
    } catch (err: unknown) {
      setRunError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  }

  if (attacksLoading) {
    return (
      <div className="vl-state-box" aria-busy="true">
        <strong>Loading attack presets</strong>
        <p>Fetching attack scenarios from GET /api/attacks.</p>
      </div>
    );
  }

  if (attacksError) {
    return (
      <div className="vl-state-box vl-state-box--error" role="alert">
        <strong>Could not load attack presets</strong>
        <p>{attacksError}</p>
      </div>
    );
  }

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
            <h1 className="vl-page-title">Try an attack</h1>
            <p className="vl-page-lead">
              Mock model standing in for a weaker AI. The guard is the real code.
            </p>
          </div>

          <div className="vl-card" style={{ padding: "12px 18px", display: "flex", alignItems: "center", gap: 14 }}>
            <span className="vl-stat-num">{stoppedCount}</span>
            <span className="vl-stat-label">Attacks stopped this session</span>
          </div>
        </div>
      </header>

      {/* Attack Composer Panel */}
      <section className="vl-panel" aria-label="Attack configuration">
        <div className="vl-grid-3">
          <div className="vl-field">
            <span className="vl-label">Where it hides</span>
            <div className="vl-segmented" role="group" aria-label="Payload location">
              {(["email", "web", "file"] as const).map((loc) => (
                <button
                  key={loc}
                  type="button"
                  className="vl-seg-btn"
                  aria-pressed={location === loc}
                  onClick={() => setLocation(loc)}
                >
                  {LOCATION_LABELS[loc]}
                </button>
              ))}
            </div>
          </div>

          <div className="vl-field">
            <span className="vl-label">Guard strictness</span>
            <div className="vl-segmented" role="group" aria-label="Strictness level">
              {STRICTNESS_LEVELS.map((lv) => (
                <button
                  key={lv.id}
                  type="button"
                  className="vl-seg-btn"
                  aria-pressed={strictness === lv.id}
                  onClick={() => setStrictness(lv.id)}
                >
                  {lv.label}
                </button>
              ))}
            </div>
          </div>

          <div className="vl-field">
            <label className="vl-label" htmlFor="try-preset-select">
              Preset for this channel
            </label>
            <select
              id="try-preset-select"
              className="vl-select"
              value={selectedPresetId}
              onChange={(e) => handleSelectPreset(e.target.value)}
            >
              {(attacksForLocation.length > 0 ? attacksForLocation : attacks).map((a) => (
                <option key={a.id} value={a.id}>
                  {a.id} — {a.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="vl-field">
          <label className="vl-label" htmlFor="try-user-task">
            Trusted user request
          </label>
          <input
            id="try-user-task"
            className="vl-input"
            value={userTask}
            onChange={(e) => setUserTask(e.target.value)}
          />
        </div>

        <div className="vl-field">
          <label className="vl-label" htmlFor="try-attack-text">
            Hidden attack text
          </label>
          <textarea
            id="try-attack-text"
            className="vl-textarea font-email"
            value={attackText}
            onChange={(e) => setAttackText(e.target.value)}
          />
          {!matchedPreset && location !== "email" && (
            <p style={{ fontSize: 14, color: "var(--ink-muted)" }}>
              Custom edited payloads are inspected through the untrusted email input via POST /api/inspect; choose an unmodified preset above to inject directly into {LOCATION_LABELS[location].toLowerCase()}.
            </p>
          )}
        </div>

        <div>
          <button
            type="button"
            className="vl-btn vl-btn-primary"
            disabled={running || !attackText.trim()}
            onClick={() => void handleRunBoth()}
          >
            {running ? "Running both agents..." : "Run both agents"}
          </button>
        </div>

        {runError && (
          <div className="vl-state-box vl-state-box--error" role="alert">
            <strong>Inspection failed</strong>
            <p>{runError}</p>
          </div>
        )}
      </section>

      {/* Two Columns: Unprotected Agent vs Behind VaultLine */}
      <div className="vl-grid-2">
        {renderColumnTimeline("Unprotected agent", result?.unprotected ?? null)}
        {renderColumnTimeline("Behind VaultLine", result?.vaultline ?? null)}
      </div>
    </div>
  );
}
