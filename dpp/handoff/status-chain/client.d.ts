/* Types for client.mjs (status management and on-chain anchoring API, openapi.json). */

export type State = "active" | "suspended" | "revoked";
export type Action = "suspend" | "reinstate" | "revoke";
export type AnchorKind = "status-lists" | "audit-head";
export type JobState = "queued" | "submitted" | "confirmed" | "failed";

export interface ApiErrorBody { error: string; error_description: string }

export interface CredentialSummary {
  id: string; kind: string; issued: boolean; status: State | "chain"; type: string;
}
export interface AnchorRef {
  state: "never" | "current" | "behind"; uid: string | null; tx_hash: string | null; block: number | null; at: string | null;
}
export interface StatusEntry {
  purpose: "revocation" | "suspension"; list_url: string; index: number; set: boolean; list_digest: string | null; anchor: AnchorRef;
}
export interface CredentialStatus {
  credential_id: string; type: string; issuer: string;
  method: "status-list" | "chain"; state: State | null; entries: StatusEntry[]; note?: string;
}
export interface TransitionRequest { credential_id: string; action: Action; anchor?: boolean }
export interface TransitionResponse extends CredentialStatus {
  previous_state: State;
  anchor: AnchorJob | ApiErrorBody | null;
}
export interface ChainAccount {
  address: string; chain_id: 11155111; network: "sepolia"; balance_wei: string | null;
  anchoring_account: string | null; published_account: string | null;
  usable: boolean; problem: string | null; daily_limit: number;
}
export interface AnchorJob {
  id: string; kind: AnchorKind; state: JobState; tenant: string; created_at: string; updated_at: string;
  chain_id: 11155111; account: string;
  lists: Array<{ url: string; purpose: string; digest: string }> | null; audit_seq: number | null;
  schema_tx: string | null; tx_hash: string | null; block: number | null; attestation_uids: string[];
  explorer: string | null; attestations: string[]; note: string | null; error: string | null;
}

export declare class DppApiError extends Error {
  readonly status: number;            // 0 = no HTTP response
  readonly code: string;
  readonly retryAfter: number | null; // seconds
  readonly body: ApiErrorBody | null;
  readonly retryable: boolean;
}
export declare function newKey(): string;
export declare function withRetry<T>(fn: () => Promise<T>, opts?: { attempts?: number; baseMs?: number; maxMs?: number; sleep?: (ms: number) => Promise<void> }): Promise<T>;

export declare class DppStatusChainClient {
  constructor(origin: string, token: string | (() => string | Promise<string>), opts?: { fetch?: typeof fetch });
  readonly origin: string;
  last: { status: number; replayed: boolean; retryAfter: number | null } | null;
  credentials(): Promise<CredentialSummary[]>;
  credentialStatus(credentialId: string): Promise<CredentialStatus>;
  transition(request: TransitionRequest, idempotencyKey: string): Promise<TransitionResponse>;
  chainAccount(): Promise<ChainAccount>;
  requestAnchor(kind: AnchorKind, idempotencyKey: string): Promise<AnchorJob>;
  anchors(): Promise<{ jobs: AnchorJob[] }>;
  anchor(id: string): Promise<AnchorJob>;
  waitForAnchor(id: string, opts?: { intervalMs?: number; timeoutMs?: number; signal?: AbortSignal; onUpdate?: (job: AnchorJob) => void }): Promise<AnchorJob>;
}
