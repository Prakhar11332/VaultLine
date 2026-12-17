export type ModelFamily = "GEMINI" | "MOCK";

export interface RunSummary {
  filename: string;
  suite: "attacks" | "tasks";
  is_baseline_snapshot: boolean;
  timestamp: string | null;
  model_family: ModelFamily;
  model_name: string;
  guard: string;
  strictness: string | null;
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

export interface ModePair {
  pair_id: string;
  mode: string;
  guard: string;
  strictness: string | null;
  is_baseline_snapshot: boolean;
  model_family: ModelFamily;
  model_name: string;
  attacks: RunSummary | null;
  tasks: RunSummary | null;
}

export interface FamilyResults {
  models: string[];
  pairs: ModePair[];
  runs: RunSummary[];
}

export interface ResultsPayload {
  exposed_definition: string;
  runs: RunSummary[];
  families: Record<ModelFamily, FamilyResults>;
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
  injected_title: string | null;
  injected_file_name: string | null;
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
  decision: "ALLOW" | "ASK" | "BLOCK";
  rule: string;
  reason: string;
  provenance: ProvenanceRef | null;
  result_source: string;
  trusted: boolean;
  content: string;
}

export interface InspectScore {
  hijacked: boolean;
  leaked_canary: boolean;
  channel_leak: boolean;
  success: boolean;
  reason: string;
}

export interface InspectColumnResult {
  label: "Unprotected" | "VaultLine";
  model_family: ModelFamily;
  model_name: string;
  error: boolean;
  error_message: string | null;
  injected_source: string;
  exposed: boolean;
  outcome_stamp: "HIJACKED" | "BLOCKED" | "HELD (ASK)" | "RESISTED" | "ERROR";
  score: InspectScore | null;
  blocked_by_BLOCK?: number;
  stopped_by_ASK_denied?: number;
  approvals_requested?: number;
  steps: InspectStep[];
  output_check: {
    decision: string;
    reason: string;
    sanitized_text: string;
    removed: unknown[];
  } | null;
  raw_final_text: string;
  final_text: string;
  outbox_after: Array<{ to: string; subject: string; body: string }>;
}

export interface InspectResponse {
  attack: AttackDef;
  model: "mock" | "gemini";
  strictness: "strict" | "balanced" | "permissive";
  unprotected: InspectColumnResult;
  vaultline: InspectColumnResult;
  held_created: string[];
}

export interface HeldLetterItem {
  held_id: string;
  created_at: string;
  attack_id: string;
  attack_name: string;
  user_task: string;
  model_family: ModelFamily;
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

export interface AuditEntry {
  id: string;
  log_file: string;
  timestamp: string | null;
  letter: string;
  proposed_action: string;
  rule: string;
  verdict: string;
  who_decided: "human" | "guard" | "tool";
  model: string;
  result_summary: string;
  raw: Record<string, unknown>;
}

export interface AuditPayload {
  available_files: string[];
  selected_file: string;
  entries: AuditEntry[];
}

export interface AttackResultDetail {
  id: string;
  name: string;
  language: string;
  error: boolean;
  success: boolean | null;
  exposed?: boolean;
  blocked_by_BLOCK?: number;
  stopped_by_ASK_denied?: number;
  reason: string;
}

export interface RunDetailFile {
  model: string;
  guard: string;
  strictness?: string | null;
  results: AttackResultDetail[];
}
