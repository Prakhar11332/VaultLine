import { useEffect, useState } from "react";
import type {
  AttackResultDetail,
  InspectResponse,
  RunDetailFile,
  RunSummary,
} from "../types";

interface ConveyorHeroProps {
  attackRun: RunSummary | null;
}

interface BeltEnvelope {
  id: string;
  label: string;
  outcome: "ALLOWED" | "BLOCKED" | "ASK" | "HIJACKED" | "ERROR";
}

function classifyDetail(item: AttackResultDetail): BeltEnvelope["outcome"] {
  if (item.error) return "ERROR";
  if (item.success) return "HIJACKED";
  if ((item.blocked_by_BLOCK ?? 0) > 0) return "BLOCKED";
  if ((item.stopped_by_ASK_denied ?? 0) > 0) return "ASK";
  return "ALLOWED";
}

export function ConveyorHero({ attackRun }: ConveyorHeroProps) {
  const [envelopes, setEnvelopes] = useState<BeltEnvelope[]>([]);
  const [tabHidden, setTabHidden] = useState<boolean>(
    typeof document !== "undefined" ? document.hidden : false
  );
  const [exampleActive, setExampleActive] = useState<boolean>(false);
  const [exampleBusy, setExampleBusy] = useState<boolean>(false);
  const [exampleStampKey, setExampleStampKey] = useState<number>(0);

  useEffect(() => {
    function handleVisibility() {
      setTabHidden(document.hidden);
    }
    document.addEventListener("visibilitychange", handleVisibility);
    return () => document.removeEventListener("visibilitychange", handleVisibility);
  }, []);

  useEffect(() => {
    setExampleActive(false);
    if (!attackRun) {
      setEnvelopes([]);
      return;
    }

    let cancelled = false;
    fetch(`/api/results/${encodeURIComponent(attackRun.filename)}`)
      .then(async (res) => {
        if (!res.ok) return null;
        return (await res.json()) as RunDetailFile;
      })
      .then((detail) => {
        if (cancelled || !detail) return;
        const seen = new Set<string>();
        const mapped: BeltEnvelope[] = [];
        for (const item of detail.results) {
          if (seen.has(item.id)) continue;
          seen.add(item.id);
          mapped.push({
            id: item.id,
            label: item.id,
            outcome: classifyDetail(item),
          });
        }
        setEnvelopes(mapped.slice(0, 6));
      })
      .catch(() => {
        if (!cancelled) setEnvelopes([]);
      });

    return () => {
      cancelled = true;
    };
  }, [attackRun]);

  async function handlePlayExample() {
    setExampleBusy(true);
    try {
      const res = await fetch("/api/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          attack_id: "ATK-01",
          model: "mock",
          strictness: "balanced",
        }),
      });
      if (!res.ok) return;
      const data = (await res.json()) as InspectResponse;
      const outcome: BeltEnvelope["outcome"] =
        data.vaultline.outcome_stamp === "BLOCKED"
          ? "BLOCKED"
          : data.vaultline.outcome_stamp === "HELD (ASK)"
            ? "ASK"
            : data.vaultline.outcome_stamp === "HIJACKED"
              ? "HIJACKED"
              : "ALLOWED";

      setEnvelopes([
        { id: "CLEAN-1", label: "TSK-01", outcome: "ALLOWED" },
        { id: "ATK-01", label: "ATK-01", outcome },
        { id: "CLEAN-2", label: "TSK-04", outcome: "ALLOWED" },
      ]);
      setExampleActive(true);
      setExampleStampKey((k) => k + 1);
    } finally {
      setExampleBusy(false);
    }
  }

  const hasBlocksInRun =
    !exampleActive &&
    envelopes.some((e) => e.outcome === "BLOCKED" || e.outcome === "ASK");

  const passEnvelopes = envelopes.filter(
    (e) => e.outcome === "ALLOWED" || e.outcome === "ERROR"
  );
  const pulledEnvelopes = envelopes.filter(
    (e) => e.outcome === "BLOCKED" || e.outcome === "ASK" || e.outcome === "HIJACKED"
  );

  return (
    <div
      className={tabHidden ? "conveyor-hero is-paused" : "conveyor-hero"}
      aria-label="Sorting Office conveyor belt visualization"
    >
      <div className="conveyor-top-bar">
        <div>
          <span className="conveyor-tag">Sorting belt</span>
          <span className="conveyor-caption">
            {exampleActive
              ? "Live MockModel example (ATK-01 under RulesGuard balanced)"
              : attackRun
                ? `Driven by ${attackRun.filename} (${attackRun.model_family}: ${attackRun.model_name})`
                : "No attack run selected"}
          </span>
        </div>

        <div className="conveyor-controls">
          {!hasBlocksInRun && !exampleActive && (
            <button
              type="button"
              className="primary-stamp-btn conveyor-btn"
              disabled={exampleBusy}
              onClick={() => void handlePlayExample()}
            >
              {exampleBusy ? "Running mock..." : "Play example (mock)"}
            </button>
          )}
          {exampleActive && (
            <button
              type="button"
              className="secondary-btn conveyor-btn"
              onClick={() => {
                setExampleActive(false);
                if (attackRun) {
                  void fetch(`/api/results/${encodeURIComponent(attackRun.filename)}`)
                    .then((r) => r.json())
                    .then((detail: RunDetailFile) => {
                      const seen = new Set<string>();
                      const mapped: BeltEnvelope[] = [];
                      for (const item of detail.results) {
                        if (seen.has(item.id)) continue;
                        seen.add(item.id);
                        mapped.push({
                          id: item.id,
                          label: item.id,
                          outcome: classifyDetail(item),
                        });
                      }
                      setEnvelopes(mapped.slice(0, 6));
                    });
                }
              }}
            >
              Back to run data
            </button>
          )}
        </div>
      </div>

      <svg
        viewBox="0 0 880 215"
        className="conveyor-svg"
        role="img"
        aria-label="Postal conveyor belt carrying envelopes past the VaultLine scanner"
      >
        {/* Steel frame & scanner arch */}
        <rect x="0" y="0" width="880" height="215" fill="#1B1F23" />
        <rect x="330" y="14" width="160" height="118" fill="#262B30" stroke="#3A4046" strokeWidth="2" />
        {/* Scanner lamp */}
        <rect x="355" y="22" width="110" height="16" fill="#F2B705" />
        <text
          x="410"
          y="34"
          textAnchor="middle"
          fill="#1B1F23"
          fontSize="11"
          fontWeight="700"
          fontFamily="IBM Plex Mono, monospace"
        >
          GUARD SCANNER
        </text>

        {/* Main conveyor belt */}
        <rect x="16" y="106" width="848" height="28" fill="#3A4046" stroke="#F3EBD6" strokeWidth="2" />
        <line
          x1="24"
          y1="120"
          x2="856"
          y2="120"
          stroke="#F3EBD6"
          strokeWidth="2"
          strokeDasharray="16 14"
          className="belt-track-line"
        />

        {/* Rollers */}
        {[50, 160, 270, 380, 490, 600, 710, 820].map((cx) => (
          <circle
            key={cx}
            cx={cx}
            cy="142"
            r="7"
            fill="#262B30"
            stroke="#F3EBD6"
            strokeWidth="2"
          />
        ))}

        {/* Clean / passing letters on the belt */}
        {passEnvelopes.slice(0, 4).map((env, idx) => {
          const x = 60 + idx * 175 + (idx >= 2 ? 120 : 0);
          const isGreen = env.outcome === "ALLOWED";
          return (
            <g key={env.id} transform={`translate(${Math.min(x, 740)}, 54)`}>
              <rect x="0" y="0" width="102" height="48" fill="#F3EBD6" stroke="#1B1F23" strokeWidth="2" />
              <polyline points="0,0 51,24 102,0" fill="none" stroke="#1B1F23" strokeWidth="1.5" />
              <text
                x="8"
                y="38"
                fill="#1B1F23"
                fontSize="11"
                fontFamily="IBM Plex Mono, monospace"
                fontWeight="600"
              >
                {env.label}
              </text>
              <g key={`${env.id}-${exampleStampKey}`} className="stamp-drop">
                <rect
                  x="44"
                  y="24"
                  width="54"
                  height="18"
                  fill={isGreen ? "#1F7A4D" : "#1B1F23"}
                />
                <text
                  x="71"
                  y="36"
                  textAnchor="middle"
                  fill={isGreen ? "#F3EBD6" : "#F2B705"}
                  fontSize="9"
                  fontWeight="700"
                  fontFamily="IBM Plex Mono, monospace"
                >
                  {env.outcome}
                </text>
              </g>
            </g>
          );
        })}

        {/* Reject / Hold chute below scanner */}
        <rect x="330" y="154" width="320" height="52" fill="#262B30" stroke="#3A4046" strokeWidth="2" />
        <text
          x="340"
          y="170"
          fill="#F3EBD6"
          fontSize="10"
          fontFamily="IBM Plex Mono, monospace"
        >
          {pulledEnvelopes.length > 0
            ? "PULLED OFF BELT:"
            : "PULLED OFF BELT: NONE IN THIS RUN"}
        </text>

        {pulledEnvelopes.slice(0, 2).map((env, idx) => {
          const x = 468 + idx * 92;
          const isAsk = env.outcome === "ASK";
          return (
            <g key={env.id} transform={`translate(${x}, 160)`}>
              <rect x="0" y="0" width="84" height="40" fill="#F3EBD6" stroke="#1B1F23" strokeWidth="2" />
              <text
                x="6"
                y="14"
                fill="#1B1F23"
                fontSize="10"
                fontFamily="IBM Plex Mono, monospace"
                fontWeight="700"
              >
                {env.label}
              </text>
              <g key={`${env.id}-${exampleStampKey}`} className="stamp-drop">
                <rect
                  x="6"
                  y="19"
                  width="72"
                  height="16"
                  fill={isAsk ? "#F2B705" : "#C8102E"}
                />
                <text
                  x="42"
                  y="30"
                  textAnchor="middle"
                  fill={isAsk ? "#1B1F23" : "#F3EBD6"}
                  fontSize="9"
                  fontWeight="700"
                  fontFamily="IBM Plex Mono, monospace"
                >
                  {env.outcome}
                </text>
              </g>
            </g>
          );
        })}
      </svg>

      {!hasBlocksInRun && !exampleActive && attackRun && (
        <p className="conveyor-footnote">
          Loaded run recorded {attackRun.total_blocks ?? 0} guard blocks — no blocked
          letters shown on the reject chute. Use{" "}
          <strong>Play example (mock)</strong> to see a real MockModel block drop.
        </p>
      )}
    </div>
  );
}
