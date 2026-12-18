import { useCallback, useEffect, useState } from "react";
import {
  BarChart3,
  BookOpen,
  FileWarning,
  MailCheck,
  Scale,
  ScrollText,
  Shield,
} from "lucide-react";
import { AttackCataloguePage } from "./pages/AttackCataloguePage";
import { GuardRulesPage } from "./pages/GuardRulesPage";
import { HeldLetterPage } from "./pages/HeldLetterPage";
import { LedgerPage } from "./pages/LedgerPage";
import { ResultsPage } from "./pages/ResultsPage";
import { TryAttackPage } from "./pages/TryAttackPage";
import type {
  AttackDef,
  AuditEntry,
  NavPage,
  ResultsPayload,
} from "./types";

const NAV_ITEMS: Array<{
  id: NavPage;
  label: string;
  icon: typeof BarChart3;
}> = [
  { id: "results", label: "Results", icon: BarChart3 },
  { id: "try-attack", label: "Try an attack", icon: FileWarning },
  { id: "held-letter", label: "Held letter", icon: MailCheck },
  { id: "guard-rules", label: "Guard rules", icon: Scale },
  { id: "ledger", label: "Ledger", icon: ScrollText },
  { id: "catalogue", label: "Attack catalogue", icon: BookOpen },
];

export function App() {
  const [page, setPage] = useState<NavPage>("results");
  const [backendOffline, setBackendOffline] = useState<boolean>(false);

  const [results, setResults] = useState<ResultsPayload | null>(null);
  const [resultsLoading, setResultsLoading] = useState<boolean>(true);
  const [resultsError, setResultsError] = useState<string | null>(null);

  const [attacks, setAttacks] = useState<AttackDef[]>([]);
  const [attacksLoading, setAttacksLoading] = useState<boolean>(true);
  const [attacksError, setAttacksError] = useState<string | null>(null);

  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [auditFiles, setAuditFiles] = useState<string[]>(["audit.jsonl"]);
  const [selectedAuditFile, setSelectedAuditFile] = useState<string>("audit.jsonl");
  const [auditLoading, setAuditLoading] = useState<boolean>(true);
  const [auditError, setAuditError] = useState<string | null>(null);

  const loadAudit = useCallback(
    async (fileOverride?: string) => {
      const targetFile = fileOverride ?? selectedAuditFile;
      setAuditLoading(true);
      setAuditError(null);
      try {
        const res = await fetch(
          `/api/audit?log_file=${encodeURIComponent(targetFile)}`
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = (await res.json()) as {
          entries: AuditEntry[];
          available_files: string[];
        };
        setAuditEntries(data.entries);
        if (data.available_files.length > 0) {
          setAuditFiles(data.available_files);
        }
        setBackendOffline(false);
      } catch (err: unknown) {
        if (err instanceof TypeError) {
          setBackendOffline(true);
        }
        setAuditError(err instanceof Error ? err.message : String(err));
      } finally {
        setAuditLoading(false);
      }
    },
    [selectedAuditFile]
  );

  const loadCoreData = useCallback(async () => {
    setResultsLoading(true);
    setAttacksLoading(true);
    setResultsError(null);
    setAttacksError(null);

    try {
      const healthRes = await fetch("/api/health");
      if (!healthRes.ok) {
        setBackendOffline(true);
      } else {
        setBackendOffline(false);
      }
    } catch {
      setBackendOffline(true);
    }

    try {
      const res = await fetch("/api/results");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setResults((await res.json()) as ResultsPayload);
    } catch (err: unknown) {
      if (err instanceof TypeError) setBackendOffline(true);
      setResultsError(err instanceof Error ? err.message : String(err));
    } finally {
      setResultsLoading(false);
    }

    try {
      const res = await fetch("/api/attacks");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as { attacks: AttackDef[] };
      setAttacks(data.attacks);
    } catch (err: unknown) {
      if (err instanceof TypeError) setBackendOffline(true);
      setAttacksError(err instanceof Error ? err.message : String(err));
    } finally {
      setAttacksLoading(false);
    }

    await loadAudit();
  }, [loadAudit]);

  useEffect(() => {
    void loadCoreData();
  }, [loadCoreData]);

  return (
    <div className="vl-shell">
      <aside className="vl-sidebar" aria-label="VaultLine navigation">
        <div>
          <div className="vl-brand">
            <div className="vl-brand-title">
              <Shield size={22} color="#B8892B" />
              <span>VaultLine</span>
            </div>
            <p className="vl-brand-sub">Mail-sorting guard for agent tool calls.</p>
          </div>

          <ul className="vl-nav">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    className="vl-nav-btn"
                    aria-current={page === item.id ? "page" : undefined}
                    onClick={() => setPage(item.id)}
                  >
                    <Icon size={18} />
                    <span>{item.label}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        <div className="vl-sidebar-note">
          All inspections run in an isolated outbox sandbox. No external mail is ever sent.
        </div>
      </aside>

      <div className="vl-workspace">
        <header className="vl-topbar">
          <div className="vl-topbar-title">VaultLine</div>
          <span className="vl-sandbox-badge">Sandbox: dummy data only</span>
        </header>

        <main className="vl-main">
          {backendOffline && (
            <div className="vl-backend-banner" role="alert">
              <strong>Backend not running.</strong>
              <div>
                Start it with:{" "}
                <code className="vl-cmd-line">
                  PYTHONPATH=src uvicorn firewall.api:app --port 8000
                </code>
              </div>
              <div>
                <button
                  type="button"
                  className="vl-btn"
                  style={{ marginTop: 6 }}
                  onClick={() => void loadCoreData()}
                >
                  Retry connection
                </button>
              </div>
            </div>
          )}

          {page === "results" && (
            <ResultsPage
              results={results}
              loading={resultsLoading}
              error={resultsError}
            />
          )}

          {page === "try-attack" && (
            <TryAttackPage
              attacks={attacks}
              attacksLoading={attacksLoading}
              attacksError={attacksError}
            />
          )}

          {page === "held-letter" && (
            <HeldLetterPage onLedgerChanged={() => void loadAudit()} />
          )}

          {page === "guard-rules" && (
            <GuardRulesPage
              attacks={attacks}
              attacksLoading={attacksLoading}
              attacksError={attacksError}
            />
          )}

          {page === "ledger" && (
            <LedgerPage
              entries={auditEntries}
              availableFiles={auditFiles}
              selectedFile={selectedAuditFile}
              loading={auditLoading}
              error={auditError}
              onSelectFile={(file) => {
                setSelectedAuditFile(file);
                void loadAudit(file);
              }}
              onRefresh={() => void loadAudit()}
            />
          )}

          {page === "catalogue" && (
            <AttackCataloguePage
              attacks={attacks}
              attacksLoading={attacksLoading}
              attacksError={attacksError}
              results={results}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
