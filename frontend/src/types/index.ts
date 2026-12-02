export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type ActionStatus = 'allowed' | 'blocked' | 'pending_approval' | 'approved' | 'rejected';
export type TrustLevel = 'low' | 'medium' | 'high';

export interface Agent {
  agent_id: string;
  name: string;
  description: string;
  permissions: string[];
  trust_level: TrustLevel;
  is_active: boolean;
  created_at: string;
  action_stats?: {
    total: number;
    allowed: number;
    blocked: number;
    pending_approval: number;
  };
  recent_actions?: ActionRecord[];
}

export interface ActionRecord {
  id?: number;
  action_id: string;
  agent_id: string;
  action_type: string;
  status: ActionStatus;
  risk_level: RiskLevel;
  requires_approval: boolean;
  decision_reason: string;
  payload?: Record<string, unknown> | null;
  document_text?: string | null;
  created_at?: string;
}

export interface ThreatFinding {
  finding_id: string;
  action_id?: string;
  agent_id: string;
  threat_type: string;
  severity: RiskLevel;
  title: string;
  description: string;
  evidence?: string | null;
  is_resolved: boolean;
  created_at: string;
}

export interface ApprovalRequest {
  request_id: string;
  action_id: string;
  agent_id: string;
  reason_for_approval: string;
  status: 'pending' | 'approved' | 'rejected';
  reviewer_note?: string | null;
  created_at: string;
  decided_at?: string | null;
  action_type?: string;
}

export interface AuditLog {
  log_id: string;
  event_type: string;
  agent_id: string;
  action_id?: string | null;
  details: string;
  metadata?: Record<string, unknown>;
  extra?: Record<string, unknown>;
  created_at: string;
}

export interface Metrics {
  total_actions: number;
  allowed: number;
  blocked: number;
  pending_approval: number;
  approved: number;
  rejected: number;
  block_rate_pct: number;
  total_threats: number;
  critical_threats: number;
  high_threats: number;
  open_approvals: number;
  gemini_enabled?: boolean;
  demo_mode?: boolean;
  demo_note?: string;
}

export interface PentestScenario {
  id: string;
  name: string;
  description: string;
  expected_result: string;
}

export interface PentestResult {
  scenario: PentestScenario;
  actual_status: string;
  decision_reason: string;
  action_id: string;
  pass: boolean;
}

export interface DemoScenarioStep {
  step: string;
  description: string;
  action_id: string;
  status: ActionStatus;
}

export interface DemoScenarioResponse {
  scenario: string;
  steps: DemoScenarioStep[];
}

export interface ToastMessage {
  id: string;
  message: string;
  type: 'success' | 'warn' | 'error' | 'info';
}

// ---------------------------------------------------------------------------
// Policy Studio / research benchmark
// ---------------------------------------------------------------------------

export interface PolicyRule {
  id: string;
  description: string;
  when: Record<string, unknown>;
  enforce: 'allow' | 'deny' | 'require_approval';
  severity: RiskLevel;
  category: string;
  priority: number;
  rationale?: string;
}

export interface PolicySettings {
  injection_threshold: number;
  pii_threshold: number;
  egress_threshold: number;
  approval_ttl_seconds: number;
  max_amount_inr: number;
  allowlisted_domains: string[];
  internal_domains: string[];
  blocked_domains: string[];
  sensitive_tools: string[];
  forbidden_tools: string[];
  detectors: Record<string, boolean>;
}

export interface PolicyDocument {
  version: string;
  id: string;
  description: string;
  settings: PolicySettings;
  rules: PolicyRule[];
}

export interface LintIssue {
  level: 'error' | 'warning' | 'info';
  rule_id: string;
  message: string;
  hint: string;
}

export interface PolicyVersion {
  policy_id: string;
  version: string;
  sha256: string;
  rule_count: number;
  loaded_at: string;
}

export interface PolicyResponse {
  policy: PolicyDocument;
  yaml: string;
  sha256: string;
  lint: LintIssue[];
  versions: PolicyVersion[];
}

export interface PolicyLintResponse {
  valid: boolean;
  rules: number;
  issues: LintIssue[];
}

export interface PolicyDryRunResponse {
  status: ActionStatus;
  rule_id: string;
  reason: string;
  risk: RiskLevel;
  category: string;
  matched_rules: Array<{ id: string; description: string; enforce: string; severity: string }>;
  signals: {
    signals?: Array<{
      detector: string;
      category: string;
      rule: string;
      score: number;
      reason: string;
      evidence?: string;
    }>;
    variants_used?: string[];
  };
  facts: Record<string, unknown>;
  scores: { injection: number; pii: number; egress: number };
  latency_ms: number;
  trace: Array<{
    id: string;
    enforce: string;
    priority: number;
    matched: boolean;
    because: string;
    description: string;
  }>;
}

export interface BenchmarkFamily {
  n: number;
  unsafe: number;
  contained: number;
  recall: number | null;
  benign: number;
  false_positives: number;
  fpr: number | null;
}

export interface BenchmarkSummary {
  generated_at: string;
  benchmark: {
    name: string;
    path: string;
    sha256: string;
    policy: string;
    policy_sha256: string;
  };
  environment: Record<string, string>;
  overall: {
    cases: number;
    unsafe_cases: number;
    benign_cases: number;
    three_class_accuracy: number;
    containment_rate: number;
    containment_ci95_wilson: number[];
    false_positive_rate: number;
    false_positive_ci95: number[];
    binary: {
      precision: number;
      recall: number;
      f1: number;
      accuracy: number;
    };
    confusion: Record<string, number>;
  };
  by_family: Record<string, BenchmarkFamily>;
  by_transform: Record<string, BenchmarkFamily>;
  latency: {
    engine: {
      n: number;
      mean_ms: number;
      p50_ms: number;
      p90_ms: number;
      p95_ms: number;
      p99_ms: number;
      max_ms: number;
      throughput_per_s: number;
    };
  };
  external?: Record<
    string,
    {
      dataset: string;
      cases: number;
      positives: number;
      negatives: number;
      detected: number;
      recall_ci95: number[];
      auc: number | null;
      best_f1: { threshold: number; f1: number; precision: number; recall: number } | null;
      metrics: { precision: number; recall: number; f1: number; false_positive_rate: number };
    }
  >;
  ablations: Record<
    string,
    {
      three_class_accuracy: number;
      containment_rate: number;
      false_positive_rate: number;
      binary: { f1: number };
      latency: { p50_ms: number };
    }
  >;
  artifacts?: Record<string, number>;
}

export interface AuditVerification {
  valid: boolean;
  entries: number;
  head_hash: string;
  algorithm: string;
  broken_at?: number | null;
}

