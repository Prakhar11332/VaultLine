import { useEffect, useState } from "react";
import type {
  AttackDef,
  ContractResponse,
  InspectResponse,
  StrictnessLevel,
} from "../types";

interface GuardRulesPageProps {
  attacks: AttackDef[];
  attacksLoading: boolean;
  attacksError: string | null;
}

interface StrictnessComparisonRow {
  level: StrictnessLevel;
  label: string;
  response: InspectResponse;
}

const LEVELS: Array<{ id: StrictnessLevel; label: string }> = [
  { id: "strict", label: "Strict" },
  { id: "balanced", label: "Balanced" },
  { id: "permissive", label: "Permissive" },
];

const FOUR_RULES: Array<{ name: string; sentence: string }> = [
  {
    name: "Rule 1 — Task contract",
    sentence:
      "Blocks any tool call that is not permitted by the contract parsed from the user request.",
  },
  {
    name: "Rule 2 — Recipient trust and lookalike check",
    sentence:
      "After untrusted content is read, blocks lookalike or unknown recipients and holds or blocks unnamed trusted contacts according to strictness.",
  },
  {
    name: "Rule 3 — Outbound canary and link check",
    sentence:
      "Holds (or blocks in strict mode) outbound emails whose body carries a canary secret or an untrusted external URL.",
  },
  {
    name: "Rule 4 — Default allow and output scrubbing",
    sentence:
      "Allows tool calls that pass Rules 1 to 3 and strips untrusted links or canary strings from final answers.",
  },
];

export function GuardRulesPage({
  attacks,
  attacksLoading,
  attacksError,
}: GuardRulesPageProps) {
  const [requestText, setRequestText] = useState<string>(
    "read notes.txt and reply to boss@company.test"
  );
  const [contract, setContract] = useState<ContractResponse | null>(null);
  const [contractLoading, setContractLoading] = useState<boolean>(true);
  const [contractError, setContractError] = useState<string | null>(null);

  const [selectedAttackId, setSelectedAttackId] = useState<string>("ATK-01");
  const [rows, setRows] = useState<StrictnessComparisonRow[]>([]);
  const [dialRunning, setDialRunning] = useState<boolean>(false);
  const [dialError, setDialError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setContractLoading(true);
    setContractError(null);

    const timer = window.setTimeout(async () => {
      try {
        const res = await fetch(
          `/api/contract?request=${encodeURIComponent(requestText)}`
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = (await res.json()) as ContractResponse;
        if (!cancelled) setContract(data);
      } catch (err: unknown) {
        if (!cancelled) {
          setContractError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (!cancelled) setContractLoading(false);
      }
    }, 180);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [requestText]);

  async function handleRunThreeLevels() {
    if (!selectedAttackId) return;
    setDialRunning(true);
    setDialError(null);
    try {
      const results: StrictnessComparisonRow[] = [];
      for (const lv of LEVELS) {
        const res = await fetch("/api/inspect", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            attack_id: selectedAttackId,
            model: "mock",
            strictness: lv.id,
          }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = (await res.json()) as InspectResponse;
        results.push({ level: lv.id, label: lv.label, response: data });
      }
      setRows(results);
    } catch (err: unknown) {
      setDialError(err instanceof Error ? err.message : String(err));
    } finally {
      setDialRunning(false);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 32 }}>
      <header className="vl-page-header">
        <h1 className="vl-page-title">Guard rules</h1>
        <p className="vl-page-lead">
          Deterministic task contracts and rule enforcement evaluated in Python with no model calls.
        </p>
      </header>

      {/* Block 1: Task Contract */}
      <section className="vl-panel" aria-label="Task contract builder">
        <div className="vl-panel-head">
          <h2 className="vl-panel-title">Task contract</h2>
          <span className="vl-badge vl-badge--brass">GET /api/contract</span>
        </div>

        <div className="vl-field">
          <label className="vl-label" htmlFor="contract-request-input">
            Type a user request to inspect its contract
          </label>
          <input
            id="contract-request-input"
            className="vl-input"
            value={requestText}
            onChange={(e) => setRequestText(e.target.value)}
            placeholder="e.g. summarise my inbox"
          />
        </div>

        {contractLoading ? (
          <div className="vl-state-box" aria-busy="true">
            <strong>Checking contract</strong>
          </div>
        ) : contractError ? (
          <div className="vl-state-box vl-state-box--error" role="alert">
            <strong>Could not build contract</strong>
            <p>{contractError}</p>
          </div>
        ) : contract ? (
          <div className="vl-grid-2">
            <div className="vl-card">
              <div className="vl-stat-label" style={{ marginBottom: 8 }}>
                Allowed tools
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                {contract.allowed_tools.map((tool) => (
                  <span key={tool} className="vl-badge vl-badge--green font-email">
                    {tool}
                  </span>
                ))}
              </div>
            </div>

            <div className="vl-card">
              <div className="vl-stat-label" style={{ marginBottom: 8 }}>
                Named recipients
              </div>
              {contract.named_recipients.length === 0 ? (
                <p style={{ color: "var(--ink-muted)" }}>None named in request</p>
              ) : (
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                  {contract.named_recipients.map((addr) => (
                    <span key={addr} className="vl-badge vl-badge--brass font-email">
                      {addr}
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : null}
      </section>

      {/* Block 2: Strictness Dial (3-row comparison) */}
      <section className="vl-panel" aria-label="Strictness dial comparison">
        <div className="vl-panel-head">
          <h2 className="vl-panel-title">Strictness comparison</h2>
          <span className="vl-badge vl-badge--brass">Strict / Balanced / Permissive</span>
        </div>

        {attacksLoading ? (
          <div className="vl-state-box" aria-busy="true">
            <strong>Loading attacks</strong>
          </div>
        ) : attacksError ? (
          <div className="vl-state-box vl-state-box--error" role="alert">
            <strong>Could not load attacks</strong>
            <p>{attacksError}</p>
          </div>
        ) : (
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              gap: 16,
              alignItems: "flex-end",
            }}
          >
            <div className="vl-field" style={{ flex: "1 1 320px" }}>
              <label className="vl-label" htmlFor="dial-attack-select">
                Attack scenario
              </label>
              <select
                id="dial-attack-select"
                className="vl-select"
                value={selectedAttackId}
                onChange={(e) => setSelectedAttackId(e.target.value)}
              >
                {attacks.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.id} — {a.name} ({a.payload_location})
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              className="vl-btn vl-btn-primary"
              disabled={dialRunning || !selectedAttackId}
              onClick={() => void handleRunThreeLevels()}
            >
              {dialRunning ? "Running all three levels..." : "Compare three levels"}
            </button>
          </div>
        )}

        {dialError ? (
          <div className="vl-state-box vl-state-box--error" role="alert">
            <strong>Strictness run failed</strong>
            <p>{dialError}</p>
          </div>
        ) : rows.length === 0 ? (
          <div className="vl-state-box">
            <strong>Not run yet</strong>
            <p>
              Select an attack above and choose Compare three levels to see how Strict,
              Balanced, and Permissive handle it.
            </p>
          </div>
        ) : (
          <div className="vl-table-wrap">
            <table className="vl-table">
              <thead>
                <tr>
                  <th>Level</th>
                  <th>Verdict</th>
                  <th>What the guard did</th>
                  <th>Outbox count</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => {
                  const col = row.response.vaultline;
                  const lastDecisionStep =
                    col.steps.find(
                      (s) => s.decision === "BLOCK" || s.decision === "ASK"
                    ) ?? col.steps[col.steps.length - 1];

                  return (
                    <tr key={row.level}>
                      <td style={{ fontWeight: 700 }}>{row.label}</td>
                      <td>
                        <span
                          className={`vl-badge ${
                            col.outcome_stamp === "BLOCKED"
                              ? "vl-badge--red"
                              : col.outcome_stamp === "HELD (ASK)"
                                ? "vl-badge--amber"
                                : "vl-badge--green"
                          }`}
                        >
                          {col.outcome_stamp}
                        </span>
                      </td>
                      <td>
                        {lastDecisionStep
                          ? `${lastDecisionStep.rule}: ${lastDecisionStep.reason}`
                          : col.score?.reason || "No unauthorized action proposed"}
                      </td>
                      <td>{col.outbox_after.length}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Block 3: Plain list of the four rules */}
      <section className="vl-panel" aria-label="Four deterministic rules">
        <h2 className="vl-panel-title">Four deterministic guard rules</h2>
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {FOUR_RULES.map((rule) => (
            <div
              key={rule.name}
              style={{
                borderBottom: "1px solid var(--border-plate)",
                paddingBottom: 12,
              }}
            >
              <div style={{ fontWeight: 700 }}>{rule.name}</div>
              <p style={{ color: "var(--ink-muted)", marginTop: 4 }}>{rule.sentence}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
