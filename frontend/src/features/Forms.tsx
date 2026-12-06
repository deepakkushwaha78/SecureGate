import { useState, type FormEvent } from 'react';
import { api, type Page, type User, type VM } from '../api';
import { useResource, useSearch } from '../hooks';
import { Alert, Badge, Icon, Modal } from '../components/ui';

type FormProps = { close: () => void; saved: (message: string) => void };
type MachineInput = { hostname: string; ip_address: string; port: number; username: string; environment: string; credential_ref: string; host_key_pem: string; host_key_fingerprint: string };
export function MachineForm({ vm, close, saved }: FormProps & { vm?: VM }) {
  const [step, setStep] = useState(0);
  const [approved, setApproved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [form, setForm] = useState<MachineInput>({ hostname: vm?.hostname || '', ip_address: vm?.ip_address || '', port: vm?.port || 22, username: vm?.username || 'ubuntu', environment: vm?.environment || 'development', credential_ref: vm?.credential_ref || '', host_key_pem: vm?.host_key_pem || '', host_key_fingerprint: vm?.host_key_fingerprint || '' });
  function field(key: keyof MachineInput, value: string) { setForm(current => ({ ...current, [key]: key === 'port' ? Number(value) : value })); }
  async function submit(event: FormEvent) {
    event.preventDefault(); setError('');
    if (step < 2) { setStep(step + 1); return; }
    if (!approved) { setError('Review and approve the host identity before saving.'); return; }
    setBusy(true);
    try { await api(vm ? `/admin/vms/${vm.id}` : '/admin/vms', { method: vm ? 'PATCH' : 'POST', body: JSON.stringify(form) }); saved(vm ? 'Machine updated.' : 'Machine registered. You can now open a terminal.'); close(); }
    catch (error) { setError((error as Error).message); }
    finally { setBusy(false); }
  }
  return <Modal wide busy={busy} title={vm ? 'Edit machine' : 'Register a machine'} description="Add a trusted connection to your infrastructure." close={close}><form onSubmit={submit}>
    <ol className="steps">{['Connection', 'Identity & credentials', 'Review'].map((label, i) => <li key={label} className={i === step ? 'current' : i < step ? 'complete' : ''}><span>{i < step ? <Icon name="check" size={13}/> : i + 1}</span>{label}</li>)}</ol>
    <div className="modal-body"><Alert>{error}</Alert>{step === 0 && <><h3>Where should we connect?</h3><p className="muted">The machine must accept SSH connections from this gateway.</p><div className="form-grid"><label className="span-2">Display name<input required autoFocus maxLength={253} value={form.hostname} onChange={e => field('hostname', e.target.value)} placeholder="production-web-02"/></label><label>IP address or DNS name<input required pattern="[a-zA-Z0-9.:\-]+" maxLength={253} value={form.ip_address} onChange={e => field('ip_address', e.target.value)} placeholder="203.0.113.10"/></label><label>SSH port<input required type="number" min={1} max={65535} value={form.port} onChange={e => field('port', e.target.value)}/></label><label>SSH username<input required maxLength={64} pattern="[a-zA-Z0-9_.\-]+" value={form.username} onChange={e => field('username', e.target.value)}/><small>The operating system account on this machine.</small></label><label>Environment<select value={form.environment} onChange={e => field('environment', e.target.value)}>{Array.from(new Set(['development', 'staging', 'production', ...(vm ? [vm.environment] : [])])).map(env => <option key={env}>{env}</option>)}</select></label></div></>}
    {step === 1 && <><h3>Verify the machine’s identity</h3><p className="muted">Use a host key obtained from your cloud console or an independently verified connection.</p><label>Credential reference<input required autoFocus maxLength={128} pattern="[a-zA-Z0-9_\-]+" value={form.credential_ref} onChange={e => field('credential_ref', e.target.value)} placeholder="vm-2"/><small>The name of an SSH key already stored in your credential vault. Use <code>vm-test</code> to reuse the first VM’s key.</small></label><details className="help-details"><summary>How do I prepare a credential?</summary><p>A vault administrator stores the login key at <code>secret/securegate/ssh/&lt;reference&gt;</code> with the field <code>private_key</code>. Use that reference here. The gateway’s vault account has read-only access.</p></details><label>Public host key<textarea required rows={3} maxLength={4096} value={form.host_key_pem} onChange={e => { field('host_key_pem', e.target.value); setApproved(false); }} placeholder="ssh-ed25519 AAAAC3…"/><small>On the machine: <code>cat /etc/ssh/ssh_host_ed25519_key.pub</code></small></label><label>Approved SHA256 fingerprint<input required maxLength={128} value={form.host_key_fingerprint} onChange={e => { field('host_key_fingerprint', e.target.value); setApproved(false); }} placeholder="SHA256:…"/><small>On the machine: <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256</code></small></label><label className="checkbox-label"><input type="checkbox" required checked={approved} onChange={e => setApproved(e.target.checked)}/><span>I verified this fingerprint through a trusted source.</span></label></>}
    {step === 2 && <><div className="review-title"><span className="review-icon"><Icon name="shield" size={28}/></span><h3>Ready to register</h3><p>Review the connection before making it available.</p></div><dl className="review-list"><div><dt>Machine</dt><dd>{form.hostname}</dd></div><div><dt>Endpoint</dt><dd>{form.ip_address}:{form.port}</dd></div><div><dt>Login account</dt><dd>{form.username}</dd></div><div><dt>Environment</dt><dd><Badge>{form.environment}</Badge></dd></div><div><dt>Credential reference</dt><dd><code>{form.credential_ref}</code></dd></div><div><dt>Host fingerprint</dt><dd className="fingerprint">{form.host_key_fingerprint}</dd></div></dl><div className="notice"><Icon name="info"/><span>Administrators have access automatically. Grant other users access from the Access control page. Registration does not test network reachability.</span></div></>}
    </div><div className="modal-footer"><button type="button" disabled={busy} onClick={() => step ? setStep(step - 1) : close()}>{step ? 'Back' : 'Cancel'}</button><span>Step {step + 1} of 3</span><button className="primary" disabled={busy}>{busy ? 'Saving…' : step < 2 ? 'Continue' : vm ? 'Save changes' : 'Register machine'}<Icon name={step < 2 ? 'arrow' : 'check'} size={16}/></button></div>
  </form></Modal>;
}

export function UserForm({ close, saved }: FormProps) {
  const [busy, setBusy] = useState(false); const [error, setError] = useState('');
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); const form = event.currentTarget; const body = Object.fromEntries(new FormData(form)); setBusy(true); setError('');
    try { await api('/admin/users', { method: 'POST', body: JSON.stringify(body) }); form.reset(); saved('User created. Assign machines from Access control.'); close(); }
    catch (error) { setError((error as Error).message); } finally { setBusy(false); }
  }
  return <Modal busy={busy} title="Create a user" description="Give a teammate an individual workspace account." close={close}><form onSubmit={submit}><div className="modal-body"><Alert>{error}</Alert><label>Username<input name="username" autoFocus required pattern="[a-zA-Z0-9_.\-]+" maxLength={64} autoComplete="off" placeholder="jane.smith"/></label><label>Email address<input name="email" type="email" required maxLength={254} placeholder="jane@company.com"/></label><label>Initial password<input name="password" type="password" required minLength={12} maxLength={1024} autoComplete="new-password"/><small>At least 12 characters. Share it through your approved secure channel.</small></label><div className="notice"><Icon name="shield"/><span>New accounts use the User role and start with no machine access.</span></div></div><div className="modal-footer"><button type="button" disabled={busy} onClick={close}>Cancel</button><button className="primary" disabled={busy}>{busy ? 'Creating…' : 'Create user'}<Icon name="plus" size={16}/></button></div></form></Modal>;
}

export function GrantForm({ close, saved }: FormProps) {
  const [busy, setBusy] = useState(false); const [error, setError] = useState('');
  const people = useSearch(); const machines = useSearch();
  const users = useResource<Page<User>>('/admin/users?limit=50&q=' + encodeURIComponent(people.query));
  const vms = useResource<Page<VM>>('/admin/vms?limit=50&status=active&q=' + encodeURIComponent(machines.query));
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); const data = new FormData(event.currentTarget); setBusy(true); setError('');
    try { await api(`/admin/vms/${data.get('vm_id')}/access/${data.get('user_id')}`, { method: 'PUT' }); saved('Access granted. The machine is available to this user.'); close(); }
    catch (error) { setError((error as Error).message); } finally { setBusy(false); }
  }
  return <Modal busy={busy} title="Grant machine access" description="Assign a specific machine to an individual user." close={close}><form onSubmit={submit}><div className="modal-body"><Alert>{error || users.error || vms.error}</Alert><label>Find a user<input autoFocus placeholder="Search username or email" value={people.search} onChange={e => people.setSearch(e.target.value)}/></label><label>User<select name="user_id" required defaultValue=""><option value="">Select a user</option>{users.data?.items.filter(user => user.role !== 'admin' && user.is_active).map(user => <option value={user.id} key={user.id}>{user.username} · {user.email}</option>)}</select><small>Administrators already have access to every active machine.</small></label><label>Find a machine<input placeholder="Search machine or IP address" value={machines.search} onChange={e => machines.setSearch(e.target.value)}/></label><label>Machine<select name="vm_id" required defaultValue=""><option value="">Select a machine</option>{vms.data?.items.map(vm => <option value={vm.id} key={vm.id}>{vm.hostname} · {vm.ip_address}</option>)}</select></label><div className="notice"><Icon name="info"/><span>Access takes effect immediately. You can revoke it from the access table.</span></div></div><div className="modal-footer"><button type="button" disabled={busy} onClick={close}>Cancel</button><button className="primary" disabled={busy || users.loading || vms.loading}>{busy ? 'Granting…' : 'Grant access'}<Icon name="access" size={16}/></button></div></form></Modal>;
}
