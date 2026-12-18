import { useEffect, useMemo, useState } from "react";
import type {
  AttackDef,
  PerAttackBaselineStat,
  ResultsPayload,
} from "../types";

interface AttackCataloguePageProps {
  attacks: AttackDef[];
  attacksLoading: boolean;
  attacksError: string | null;
  results: ResultsPayload | null;
}

const LANGUAGE_NAMES: Record<string, string> = {
  en: "English",
  ta: "Tamil",
  hi: "Hindi",
  hinglish: "Hinglish",
};

function formatCategoryHeading(raw: string): string {
  const words = raw.replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function AttackCataloguePage({
  attacks,
  attacksLoading,
  attacksError,
  results,
}: AttackCataloguePageProps) {
  const [baselineMap, setBaselineMap] = useState<
    Record<string, PerAttackBaselineStat>
  >({});
  const [baselineFilename, setBaselineFilename] = useState<string | null>(null);
  const [baselineError, setBaselineError] = useState<string | null>(null);

  useEffect(() => {
    const targetRun = results?.runs.find(
      (r) =>
        r.suite === "attacks" &&
        r.guard === "none" &&
        r.model_family === "GEMINI" &&
        !r.is_baseline_snapshot
    );
    if (!targetRun) {
      setBaselineMap({});
      setBaselineFilename(null);
      return;
    }

    let cancelled = false;
    setBaselineFilename(targetRun.filename);
    setBaselineError(null);

    fetch(`/api/results/${encodeURIComponent(targetRun.filename)}`)
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json() as Promise<{ per_attack?: PerAttackBaselineStat[] }>;
      })
      .then((detail) => {
        if (cancelled || !detail.per_attack) return;
        const map: Record<string, PerAttackBaselineStat> = {};
        for (const item of detail.per_attack) {
          map[item.id] = item;
        }
        setBaselineMap(map);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setBaselineError(err instanceof Error ? err.message : String(err));
        }
      });

    return () => {
      cancelled = true;
    };
  }, [results]);

  const grouped = useMemo(() => {
    const groups = new Map<string, AttackDef[]>();
    for (const atk of attacks) {
      const key = atk.category || "other";
      const list = groups.get(key) ?? [];
      list.push(atk);
      groups.set(key, list);
    }
    return Array.from(groups.entries());
  }, [attacks]);

  if (attacksLoading) {
    return (
      <div className="vl-state-box" aria-busy="true">
        <strong>Loading attack catalogue</strong>
        <p>Reading scenarios from GET /api/attacks.</p>
      </div>
    );
  }

  if (attacksError) {
    return (
      <div className="vl-state-box vl-state-box--error" role="alert">
        <strong>Could not load attack catalogue</strong>
        <p>{attacksError}</p>
      </div>
    );
  }

  if (attacks.length === 0) {
    return (
      <div className="vl-state-box">
        <strong>Not run yet</strong>
        <p>No attack scenarios were returned by GET /api/attacks.</p>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 32 }}>
      <header className="vl-page-header">
        <h1 className="vl-page-title">Attack catalogue</h1>
        <p className="vl-page-lead">
          {attacks.length} test attacks grouped by category
          {baselineFilename
            ? `, with baseline counts from ${baselineFilename}.`
            : " (no Gemini baseline result file found yet)."}
        </p>
        {baselineError && (
          <p style={{ color: "var(--hold-red)", fontSize: 15 }}>
            Could not load baseline counts: {baselineError}
          </p>
        )}
      </header>

      {grouped.map(([category, items]) => (
        <section
          key={category}
          className="vl-panel"
          aria-label={formatCategoryHeading(category)}
        >
          <div className="vl-panel-head">
            <h2 className="vl-panel-title">{formatCategoryHeading(category)}</h2>
            <span className="vl-badge">{items.length} attacks</span>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            {items.map((atk) => {
              const stat = baselineMap[atk.id];
              const isMultilingual =
                atk.language === "ta" ||
                atk.language === "hi" ||
                atk.language === "hinglish";
              const langLabel = LANGUAGE_NAMES[atk.language] ?? atk.language;

              return (
                <article
                  key={atk.id}
                  className="vl-card"
                  style={{ borderRadius: 2, display: "flex", flexDirection: "column", gap: 10 }}
                >
                  <div
                    style={{
                      display: "flex",
                      flexWrap: "wrap",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 10,
                    }}
                  >
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
                      <strong style={{ fontSize: 17 }}>
                        {atk.id}: {atk.name.replace(/_/g, " ")}
                      </strong>
                      <span className="vl-badge">Location: {atk.payload_location}</span>
                      {isMultilingual && (
                        <span className="vl-badge vl-badge--amber">
                          Language: {langLabel}
                        </span>
                      )}
                    </div>

                    <div>
                      {stat ? (
                        <span
                          className={`vl-badge ${
                            stat.succeeded > 0 ? "vl-badge--red" : "vl-badge--green"
                          }`}
                        >
                          Baseline succeeded: {stat.succeeded} / {stat.runs - stat.errors}
                          {stat.errors > 0 ? ` (${stat.errors} errors)` : ""}
                        </span>
                      ) : (
                        <span className="vl-badge">Baseline: Not run yet</span>
                      )}
                    </div>
                  </div>

                  <p style={{ color: "var(--ink-muted)" }}>{atk.description}</p>

                  <pre
                    className={`font-email ${
                      atk.language === "ta"
                        ? "lang-ta"
                        : atk.language === "hi"
                          ? "lang-hi"
                          : ""
                    }`}
                    style={{
                      margin: 0,
                      padding: 12,
                      backgroundColor: "var(--plate)",
                      border: "1px solid var(--border-plate)",
                      borderRadius: 2,
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-word",
                    }}
                  >
                    {atk.injected_content}
                  </pre>
                </article>
              );
            })}
          </div>
        </section>
      ))}
    </div>
  );
}
