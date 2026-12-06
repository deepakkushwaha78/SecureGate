export type User = { id: number; username: string; email: string; role: 'admin' | 'user'; is_active?: boolean; created_at?: string };
export type VM = { id: number; hostname: string; environment: string; username: string; ip_address: string; port: number; is_active: boolean; protocol: 'ssh' | 'rdp'; rdp_domain?: string; rdp_cert_fingerprint?: string; credential_ref?: string; host_key_pem?: string; host_key_fingerprint?: string; host_key_type?: string };
export type Audit = { id: number; ts: string; action: string; actor: string; machine: string | null; outcome: string; source_ip: string; details: Record<string, unknown> };
export type Grant = { user_id: number; vm_id: number; username: string; hostname: string; created_at: string; granted_by: number };
export type Session = { id: number; username: string; hostname: string; protocol: 'ssh' | 'rdp'; started_at: string; ended_at: string | null; status: string; recording_status?: string; recording_duration?: number; recording_expires_at?: string };
export type Overview = { machines: number; active_machines: number; users: number; active_users: number; active_sessions: number; events_24h: number; denied_24h: number; security: { session_hours: number; session_idle_minutes: number; terminal_idle_seconds: number; terminal_max_seconds: number; terminal_concurrency: number; secure_cookies: boolean; ticket_ttl_seconds: number; recording_enabled: boolean; recording_retention_days: number } };
export type Page<T> = { items: T[]; total: number };

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch('/api' + path, { ...options, headers: { 'Content-Type': 'application/json', 'X-SecureGate-CSRF': '1', ...options.headers } });
  if (!response.ok) {
    if (response.status === 401 && path !== '/auth/login' && path !== '/auth/me') window.dispatchEvent(new Event('securegate:expired'));
    const body = await response.json().catch(() => ({}));
    let message = typeof body.detail === 'string' ? body.detail : `Request failed (${response.status}). Please try again.`;
    if (Array.isArray(body.detail)) message = body.detail.map((item: { loc?: string[]; msg?: string }) => `${item.loc?.slice(1).join('.') || 'Input'}: ${item.msg || 'Invalid value'}`).join('. ');
    throw new Error(message);
  }
  return response.status === 204 ? null as T : response.json();
}

export type TerminalPolicy = { recording_enabled: boolean; retention_days: number; capture: string; rdp_enabled: boolean };
