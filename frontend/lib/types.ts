export type Finding = {
  pii_type: string;
  field_path: string;
  last4: string;
  sha256: string;
  valid: boolean;
  display: string;
  token: string;
};

export type Violation = {
  code: string;
  title: string;
  detail: string;
  dpdpa_section: string;
  dpdpa_title: string;
  severity: string;
};

export type Risk = {
  score: number;
  tier: string;
  color: string;
  exposure_inr: number;
  factors: Record<string, number>;
  action: string;
};

export type Incident = {
  id: string;
  ts: string;
  service_id: string;
  service_name: string;
  endpoint: string;
  method: string;
  destination: string;
  findings: Finding[];
  violations: Violation[];
  risk: Risk | null;
  autohealed: boolean;
  latency_us: number;
  latency_budget: { step: string; us: number }[];
  status: string;
  stage: string;
  lineage_path: string[];
  payload_redacted: unknown;
  payload_healed: unknown;
  declared_purpose: string;
  observed_purpose: string;
  explanation: string;
  dpdpa: { code: string; section: string; title: string; blurb: string; violation: string }[];
  principal_id: string;
  github_pr: Record<string, unknown> | null;
  erasure_proof: Record<string, unknown> | null;
  verify_probe: Record<string, unknown> | null;
  scenario: string | null;
  kind: string;
};

export type Posture = {
  score: number;
  open_risk: number;
  tier: string;
  exposure_inr: number;
  exposure_cr: number;
  autoheal: boolean;
  open_incidents: number;
  healed_incidents: number;
  counts: Record<string, number>;
  avg_latency_us: number;
  started_at: string;
  tenant: string;
  region: string;
  dpdpa: string;
  history: { ts: string; posture: number; exposure_inr: number; risk: number }[];
  sweep?: SweepSummary;
};

export type Lineage = {
  nodes: {
    id: string;
    label: string;
    kind: string;
    x: number;
    y: number;
    heat: number;
    hot: boolean;
  }[];
  edges: {
    id: string;
    source: string;
    target: string;
    heat: number;
    count: number;
    hot: boolean;
  }[];
  hot: string[];
};

export type Service = {
  id: string;
  name: string;
  role: string;
  purpose: string;
  region: string;
  status: string;
  open: number;
  last_latency_us: number | null;
};

export type Scenario = {
  id: string;
  title: string;
  subtitle: string;
  severity: string;
  icon: string;
  blurb: string;
  demo_script: boolean;
};

export type Principal = {
  id: string;
  name: string;
  city: string;
  consent: Record<string, boolean>;
  kms: { status?: string; key_id?: string };
  decrypt_aadhaar: { ok: boolean; status: string };
};

export type Holding = {
  id: string;
  principal_id: string;
  principal_name: string;
  service_id: string;
  site: string;
  endpoint: string;
  pii_type: string;
  field_path: string;
  last4: string;
  sha256: string;
  display: string;
  needed: boolean;
  status: string;
  token: string;
  incident_id: string;
  ts: string;
  user_alert: string;
  soc_alert: string;
  source?: string;
};

export type AccessLog = {
  ts: string;
  incident_id: string;
  live: boolean;
  service: string;
  endpoint: string;
  principal_id: string;
  kind: string;
  status: string;
  healed: boolean;
  pii: string[];
  display: string[];
  payload: unknown;
  message: string;
};

export type SweepSummary = {
  total: number;
  needless: number;
  pending_mask: number;
  masked: number;
  needed_ok: number;
  sites_with_needless: string[];
  plaintext_remaining: number;
};

export type PrincipalAlert = {
  id: string;
  ts: string;
  principal_id: string;
  principal_name: string;
  site: string;
  pii_type: string;
  user_alert: string;
  kind: string;
  incident_id?: string;
};

export type GateSite = {
  id: string;
  name: string;
  kind: string;
  purpose: string;
  form_fields: string[];
};
