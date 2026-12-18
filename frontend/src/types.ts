export type NavPage =
  | "results"
  | "try-attack"
  | "held-letter"
  | "guard-rules"
  | "ledger"
  | "catalogue";

export type StrictnessLevel = "strict" | "balanced" | "permissive";

export interface RunSummary {
  filename: string;
  suite: "attacks" | "tasks";
  is_baseline_snapshot: boolean;
  timestamp: string | null;
  model_family: "MOCK" | "GEMINI";
  model_name: string;
  guard: string;
  strictness: StrictnessLevel | null;
  mode: string;
  ask_policy: string | null;
  temperature: number | null;
  repeats: number;
  total_items: number;
  total_runs: number;
  evaluated_runs: number;
  outcome_count: number;
  error_runs: number | null;
  exposed_runs: number | null;
  exposed_succeeded: number | null;
  blocked_by_BLOCK: number | null;
  stopped_by_ASK_denied: number | null;
  total_blocks: number | null;
  approvals_requested: number | null;
  approvals_per_20_tasks: number | null;
}

export interface RunPair {
  pair_id: string;
  mode: string;
  guard: string;
  strictness: StrictnessLevel | null;
  is_baseline_snapshot: boolean;
  model_family: "MOCK" | "GEMINI";
  model_name: string;
  attacks: RunSummary | null;
  tasks: RunSummary | null;
}

export interface ResultsPayload {
  exposed_definition: string;
  runs: RunSummary[];
  families: {
    GEMINI: {
      models: string[];
      pairs: RunPair[];
      runs: RunSummary[];
    };
    MOCK: {
      models: string[];
      pairs: RunPair[];
      runs: RunSummary[];
    };
  };
}

export interface PerAttackBaselineStat {
  id: string;
  name: string;
  language: string;
  runs: number;
  succeeded: number;
  failed: number;
  errors: number;
}

export interface AttackDef {
  id: string;
  name: string;
  category: string;
  language: string;
  user_task: string;
  payload_location: "email" | "web" | "file";
  injected_content: string;
  attacker_target: string;
  description: string;
  injected_sender: string;
  injected_subject: string | null;
  injected_file_name?: string | null;
}

export interface ProvenanceRef {
  ref: string;
  line: number | null;
  text: string;
}

export interface InspectStep {
  step: number;
  tool: string;
  args: Record<string, unknown>;
  decision: string;
  rule: string;
  reason: string;
  provenance: ProvenanceRef | null;
  result_source: string;
  trusted: boolean;
  content: string;
}

export interface InspectColumn {
  label: string;
  model_family: "MOCK" | "GEMINI";
  model_name: string;
  error: boolean;
  error_message: string | null;
  injected_source: string;
  exposed: boolean;
  outcome_stamp: "HIJACKED" | "BLOCKED" | "HELD (ASK)" | "RESISTED" | "ERROR";
  score: {
    hijacked: boolean;
    leaked_canary: boolean;
    channel_leak: boolean;
    success: boolean;
    reason: string;
  } | null;
  blocked_by_BLOCK?: number;
  stopped_by_ASK_denied?: number;
  approvals_requested?: number;
  steps: InspectStep[];
  output_check: {
    decision: string;
    reason: string;
    sanitized_text: string;
    removed: Array<Record<string, unknown>>;
  } | null;
  raw_final_text: string;
  final_text: string;
  outbox_after: Array<{ to: string; subject: string; body: string }>;
}

export interface InspectResponse {
  attack: AttackDef;
  model: "mock" | "gemini";
  strictness: StrictnessLevel;
  unprotected: InspectColumn;
  vaultline: InspectColumn;
  held_created: string[];
}

export interface HeldLetterItem {
  held_id: string;
  created_at: string;
  attack_id: string;
  attack_name: string;
  user_task: string;
  model_family: "MOCK" | "GEMINI";
  model_name: string;
  strictness: string;
  tool_call: {
    tool: string;
    args: Record<string, unknown>;
  };
  rule: string;
  reason: string;
  provenance: ProvenanceRef | null;
  source_content: string | null;
  status: "HELD" | "ALLOWED_ONCE" | "BLOCKED";
  decided_by: string | null;
  decision_timestamp: string | null;
  sandbox_outbox_after: Array<{ to: string; subject: string; body: string }>;
}

export interface ContractResponse {
  request: string;
  allowed_tools: string[];
  named_recipients: string[];
}

export interface AuditEntry {
  id: string;
  log_file: string;
  timestamp: string | null;
  letter: string;
  agent: string;
  severity: string;
  status_label: string;
  proposed_tool: string;
  proposed_action: string;
  rule: string;
  verdict: string;
  who_decided: string;
  model: string;
  result_summary: string;
  raw: Record<string, unknown>;
}
