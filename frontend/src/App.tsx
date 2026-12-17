import { useCallback, useEffect, useState } from "react";
import { CounterFive } from "./components/CounterFive";
import { CounterFour } from "./components/CounterFour";
import { CounterOne } from "./components/CounterOne";
import { CounterThree } from "./components/CounterThree";
import { CounterTwo } from "./components/CounterTwo";
import type { HeldLetterItem, ResultsPayload } from "./types";

interface CounterDef {
  number: number;
  name: string;
  role: string;
}

const COUNTERS: CounterDef[] = [
  {
    number: 1,
    name: "Inbox",
    role: "Results",
  },
  {
    number: 2,
    name: "Inspection",
    role: "Live red-team",
  },
  {
    number: 3,
    name: "Held letters",
    role: "Approvals",
  },
  {
    number: 4,
    name: "Dial",
    role: "Strictness",
  },
  {
    number: 5,
    name: "Ledger",
    role: "Audit log",
  },
];

export function App() {
  const [activeCounter, setActiveCounter] = useState<number>(1);
  const [payload, setPayload] = useState<ResultsPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [heldItems, setHeldItems] = useState<HeldLetterItem[]>([]);

  const refreshApprovals = useCallback(async () => {
    try {
      const res = await fetch("/api/approvals");
      if (!res.ok) return;
      const data = (await res.json()) as { items: HeldLetterItem[] };
      setHeldItems(data.items);
    } catch {
      // ignore background poll errors
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    fetch("/api/results")
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}: ${await res.text()}`);
        }
        return (await res.json()) as ResultsPayload;
      })
      .then((data) => {
        if (!cancelled) {
          setPayload(data);
          setLoading(false);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : String(err));
          setLoading(false);
        }
      });
    void refreshApprovals();
    return () => {
      cancelled = true;
    };
  }, [refreshApprovals]);

  const pendingHeldCount = heldItems.filter((h) => h.status === "HELD").length;

  return (
    <div className="office-shell">
      <nav className="station-rail" aria-label="Sorting Office counters">
        <div>
          <div className="office-brand">
            <div className="office-kicker">VaultLine</div>
            <div className="office-title">The Sorting Office</div>
            <div className="office-subtitle">Prompt-injection firewall</div>
          </div>

          <ul className="counter-list">
            {COUNTERS.map((counter) => (
              <li key={counter.number}>
                <button
                  type="button"
                  className="counter-btn"
                  aria-current={activeCounter === counter.number ? "step" : undefined}
                  onClick={() => setActiveCounter(counter.number)}
                >
                  <span className="counter-num">{counter.number}</span>
                  <span className="counter-meta">
                    <span className="counter-name">
                      {counter.name}
                      {counter.number === 3 && pendingHeldCount > 0
                        ? ` (${pendingHeldCount})`
                        : ""}
                    </span>
                    <span className="counter-role">{counter.role}</span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </div>

        <div className="rail-footer">
          <div>Data: results/*.json</div>
          <div>Mode: Offline-ready</div>
        </div>
      </nav>

      <main className="office-main">
        {activeCounter === 1 ? (
          <CounterOne payload={payload} loading={loading} error={error} />
        ) : activeCounter === 2 ? (
          <CounterTwo
            onHeldCreated={() => {
              void refreshApprovals();
            }}
            onOpenHeld={() => {
              void refreshApprovals();
              setActiveCounter(3);
            }}
          />
        ) : activeCounter === 3 ? (
          <CounterThree items={heldItems} onRefresh={refreshApprovals} />
        ) : activeCounter === 4 ? (
          <CounterFour payload={payload} loading={loading} error={error} />
        ) : (
          <CounterFive />
        )}
      </main>
    </div>
  );
}

export default App;
