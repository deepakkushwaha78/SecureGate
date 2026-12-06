import { useState, lazy, Suspense, type ReactNode } from "react";
import {
  type Audit,
  type Grant,
  type Overview,
  type Page,
  type Session,
  type User,
  type VM,
} from "../api";
import { useResource, useSearch } from "../hooks";
import {
  Alert,
  Badge,
  Empty,
  Icon,
  Loading,
  Pager,
  Search,
  actionName,
  time,
} from "../components/ui";

const RecordingPlayer = lazy(() =>
  import("./RecordingPlayer").then((module) => ({
    default: module.RecordingPlayer,
  })),
);

export type ConsolePage =
  | "overview"
  | "machines"
  | "users"
  | "access"
  | "sessions"
  | "audit"
  | "settings"
  | "terminal"
  | "groups"
  | "account";
export type Confirm = {
  title: string;
  description: string;
  label: string;
  path: string;
  method: string;
  body?: unknown;
  message: string;
};
export type ConsoleProps = {
  revision: number;
  connect: (vm: VM) => void;
  addMachine: () => void;
  editMachine: (vm: VM) => void;
  addUser: () => void;
  grant: () => void;
  confirm: (action: Confirm) => void;
  go: (page: ConsolePage) => void;
  user: User;
};
type Props = ConsoleProps;
export { OverviewPage } from "./OverviewPage";

export function Heading({
  title,
  description,
  children,
}: {
  title: string;
  description: string;
  children?: ReactNode;
}) {
  return (
    <div className="page-heading">
      <div>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      <div className="heading-actions">{children}</div>
    </div>
  );
}
function PanelTitle({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="panel-heading">
      <div>
        <h2>{title}</h2>
        {description && <p>{description}</p>}
      </div>
      {action}
    </div>
  );
}
export function MachinesPage(props: Props) {
  const { revision, user, addMachine, editMachine, connect, confirm } = props;
  const [page, setPage] = useState(0);
  const [status, setStatus] = useState("all");
  const search = useSearch();
  const admin = user.role === "admin";
  const resource = useResource<Page<VM> | VM[]>(
    admin
      ? `/admin/vms?limit=15&offset=${page * 15}&q=${encodeURIComponent(search.query)}&status=${status}`
      : "/vms",
    revision,
  );
  const all = Array.isArray(resource.data)
    ? resource.data.filter((vm) =>
        `${vm.hostname} ${vm.ip_address} ${vm.environment}`
          .toLowerCase()
          .includes(search.search.toLowerCase()),
      )
    : null;
  const rows = all
    ? all.slice(page * 15, page * 15 + 15)
    : (resource.data as Page<VM> | undefined)?.items;
  const total =
    all?.length ?? (resource.data as Page<VM> | undefined)?.total ?? 0;
  return (
    <>
      <Heading
        title="Machines"
        description={
          admin
            ? "Register, secure, and manage access to your infrastructure."
            : "Your assigned machines, ready for secure browser access."
        }
      >
        {admin && (
          <button className="primary" onClick={addMachine}>
            <Icon name="plus" size={16} />
            Register machine
          </button>
        )}
      </Heading>
      <section className="panel">
        <div className="table-toolbar">
          <Search
            value={search.search}
            onChange={(value) => {
              search.setSearch(value);
              setPage(0);
            }}
            placeholder="Search machines, IPs, environments…"
          />
          {admin && (
            <select
              aria-label="Machine status"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value);
                setPage(0);
              }}
            >
              <option value="all">All statuses</option>
              <option value="active">Enabled</option>
              <option value="disabled">Disabled</option>
            </select>
          )}
          <span className="toolbar-count">{total} machines</span>
        </div>
        <Alert>{resource.error}</Alert>
        {resource.loading && !resource.data ? (
          <Loading />
        ) : rows?.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Machine</th>
                  <th>Environment</th>
                  <th>Connection</th>
                  <th>Access status</th>
                  <th className="right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((vm) => (
                  <tr key={vm.id}>
                    <td>
                      <div className="entity">
                        <span className="machine-icon">
                          <Icon name={vm.protocol === "rdp" ? "desktop" : "machines"} />
                        </span>
                        <div>
                          <strong>{vm.hostname}</strong>
                          <small>{vm.ip_address}</small>
                        </div>
                      </div>
                    </td>
                    <td>
                      <span className={`environment env-${vm.environment}`}>
                        {vm.environment}
                      </span>
                    </td>
                    <td>
                      <code>{vm.username}</code>
                      <small className="subline">{vm.protocol === "rdp" ? "Windows · RDP" : "SSH"} · Port {vm.port}</small>
                    </td>
                    <td>
                      <Badge tone={vm.is_active ? "green" : "neutral"}>
                        {vm.is_active ? "Enabled" : "Disabled"}
                      </Badge>
                    </td>
                    <td>
                      <div className="row-actions">
                        {admin && (
                          <>
                            <button
                              className="icon-button"
                              aria-label={`Edit ${vm.hostname}`}
                              title="Edit machine"
                              onClick={() => editMachine(vm)}
                            >
                              <Icon name="edit" size={16} />
                            </button>
                            <button
                              className="text-button"
                              onClick={() =>
                                confirm({
                                  title: `${vm.is_active ? "Disable" : "Enable"} ${vm.hostname}?`,
                                  description: vm.is_active
                                    ? "This blocks new connections. Existing connections close at the next access check, within about five seconds."
                                    : "Assigned users will be able to connect again.",
                                  label: vm.is_active
                                    ? "Disable machine"
                                    : "Enable machine",
                                  path: `/admin/vms/${vm.id}`,
                                  method: "PATCH",
                                  body: { is_active: !vm.is_active },
                                  message: vm.is_active
                                    ? "Machine disabled."
                                    : "Machine enabled.",
                                })
                              }
                            >
                              {vm.is_active ? "Disable" : "Enable"}
                            </button>
                          </>
                        )}
                        <button
                          className="connect-button"
                          disabled={!vm.is_active}
                          onClick={() => connect(vm)}
                        >
                          <Icon name="sessions" size={15} />
                          Connect
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty
            title={
              search.search || status !== "all"
                ? "No matching machines"
                : "No machines yet"
            }
            action={
              admin ? (
                <button onClick={addMachine}>Register machine</button>
              ) : undefined
            }
          >
            {search.search || status !== "all"
              ? "Try a different search or status filter."
              : admin
                ? "Register your first machine to get started."
                : "Ask your administrator to assign you a machine."}
          </Empty>
        )}
        <Pager total={total} page={page} setPage={setPage} />
      </section>
      <div className="page-footnote">
        <Icon name="info" size={15} />
        Enabled means connections are permitted. Network reachability is checked
        when you connect.
      </div>
    </>
  );
}

export function UsersPage({ revision, addUser, confirm, user }: Props) {
  const [page, setPage] = useState(0);
  const search = useSearch();
  const { data, error, loading } = useResource<Page<User>>(
    `/admin/users?offset=${page * 15}&q=${encodeURIComponent(search.query)}`,
    revision,
  );
  return (
    <>
      <Heading
        title="People"
        description="Manage individual identities and workspace access."
      >
        <button className="primary" onClick={addUser}>
          <Icon name="plus" size={16} />
          Create user
        </button>
      </Heading>
      <section className="panel">
        <div className="table-toolbar">
          <Search
            value={search.search}
            onChange={(value) => {
              search.setSearch(value);
              setPage(0);
            }}
            placeholder="Search people by username or email…"
          />
          <span className="toolbar-count">{data?.total ?? 0} people</span>
        </div>
        <Alert>{error}</Alert>
        {loading && !data ? (
          <Loading />
        ) : data?.items.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Person</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Joined</th>
                  <th className="right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((person) => (
                  <tr key={person.id}>
                    <td>
                      <div className="entity">
                        <span className="avatar">
                          {person.username.slice(0, 2).toUpperCase()}
                        </span>
                        <div>
                          <strong>
                            {person.username}
                            {person.id === user.id && (
                              <span className="you-label">You</span>
                            )}
                          </strong>
                          <small>{person.email}</small>
                        </div>
                      </div>
                    </td>
                    <td>
                      <span className="role-pill">
                        <Icon
                          name={person.role === "admin" ? "shield" : "users"}
                          size={13}
                        />
                        {person.role === "admin" ? "Administrator" : "User"}
                      </span>
                    </td>
                    <td>
                      <Badge tone={person.is_active ? "green" : "neutral"}>
                        {person.is_active ? "Active" : "Disabled"}
                      </Badge>
                    </td>
                    <td className="muted">{time(person.created_at)}</td>
                    <td className="right">
                      {person.role === "admin" ? (
                        <span className="muted protected">
                          <Icon name="lock" size={13} />
                          Protected account
                        </span>
                      ) : (
                        <button
                          onClick={() =>
                            confirm({
                              title: `${person.is_active ? "Disable" : "Enable"} ${person.username}?`,
                              description: person.is_active
                                ? "All browser sessions will be revoked. Active remote connections will close within about five seconds."
                                : "This user can sign in again. Existing machine assignments will apply.",
                              label: person.is_active
                                ? "Disable user"
                                : "Enable user",
                              path: `/admin/users/${person.id}`,
                              method: "PATCH",
                              body: { is_active: !person.is_active },
                              message: person.is_active
                                ? "User disabled and sessions revoked."
                                : "User enabled.",
                            })
                          }
                        >
                          {person.is_active ? "Disable user" : "Enable user"}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title="No matching people">
            Try a different username or email address.
          </Empty>
        )}
        <Pager total={data?.total ?? 0} page={page} setPage={setPage} />
      </section>
      <div className="page-footnote">
        <Icon name="shield" size={15} />
        Users start with no machine access. Administrators can access all
        enabled machines.
      </div>
    </>
  );
}

export function AccessPage({ revision, grant, confirm }: Props) {
  const [page, setPage] = useState(0);
  const search = useSearch();
  const { data, error, loading } = useResource<Page<Grant>>(
    `/admin/access?offset=${page * 15}&q=${encodeURIComponent(search.query)}`,
    revision,
  );
  return (
    <>
      <Heading
        title="Access control"
        description="Give each person access to the machines they need."
      >
        <button className="primary" onClick={grant}>
          <Icon name="plus" size={16} />
          Grant access
        </button>
      </Heading>
      <div className="notice page-notice">
        <Icon name="shield" />
        <span>
          Assignments apply to individual users. Administrators have
          workspace-wide access automatically.
        </span>
      </div>
      <section className="panel">
        <div className="table-toolbar">
          <Search
            value={search.search}
            onChange={(value) => {
              search.setSearch(value);
              setPage(0);
            }}
            placeholder="Search users or machines…"
          />
          <span className="toolbar-count">{data?.total ?? 0} assignments</span>
        </div>
        <Alert>{error}</Alert>
        {loading && !data ? (
          <Loading />
        ) : data?.items.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>User</th>
                  <th>Machine</th>
                  <th>Granted</th>
                  <th className="right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((row) => (
                  <tr key={`${row.user_id}-${row.vm_id}`}>
                    <td>
                      <div className="entity">
                        <span className="avatar small-avatar">
                          {row.username.slice(0, 2).toUpperCase()}
                        </span>
                        <strong>{row.username}</strong>
                      </div>
                    </td>
                    <td>
                      <span className="event-name">
                        <Icon name="machines" size={16} />
                        {row.hostname}
                      </span>
                    </td>
                    <td className="muted">{time(row.created_at)}</td>
                    <td className="right">
                      <button
                        className="danger-text"
                        onClick={() =>
                          confirm({
                            title: "Revoke machine access?",
                            description: `${row.username} will lose access to ${row.hostname}. Active connections close within about five seconds.`,
                            label: "Revoke access",
                            path: `/admin/vms/${row.vm_id}/access/${row.user_id}`,
                            method: "DELETE",
                            message: "Access revoked.",
                          })
                        }
                      >
                        Revoke access
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty
            title="No access assignments"
            action={<button onClick={grant}>Grant access</button>}
          >
            Create an assignment to give a user access to a specific machine.
          </Empty>
        )}
        <Pager total={data?.total ?? 0} page={page} setPage={setPage} />
      </section>
    </>
  );
}

export function SessionsPage({ revision, confirm }: Props) {
  const [page, setPage] = useState(0);
  const [recording, setRecording] = useState<number | null>(null);
  const { data, error, loading } = useResource<Page<Session>>(
    `/admin/sessions?offset=${page * 15}`,
    revision,
  );
  return (
    <>
      <Heading
        title="Remote sessions"
        description="Monitor connections and end active access when needed."
      />
      <section className="panel">
        <PanelTitle
          title="Connection history"
          description="Session status refreshes every 30 seconds."
        />
        <Alert>{error}</Alert>
        {loading && !data ? (
          <Loading />
        ) : data?.items.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Session</th>
                  <th>User</th>
                  <th>Machine</th>
                  <th>Started</th>
                  <th>Status</th>
                  <th>Recording</th>
                  <th className="right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <span className="event-name">
                        <Icon name="sessions" size={16} />
                        <code>#{row.id.toString().padStart(4, "0")}</code>
                      </span>
                    </td>
                    <td>{row.username}</td>
                    <td>{row.hostname}<small className="subline">{row.protocol === "rdp" ? "Windows · RDP" : "SSH"}</small></td>
                    <td className="muted">{time(row.started_at)}</td>
                    <td>
                      <Badge
                        tone={row.status === "active" ? "green" : "neutral"}
                      >
                        {row.status}
                      </Badge>
                    </td>
                    <td>
                      <div className="recording-cell">
                        {["ready", "truncated", "interrupted"].includes(
                          row.recording_status || "",
                        ) ? (
                          <>
                            <button onClick={() => setRecording(row.id)}>
                              Replay
                              {row.recording_status !== "ready"
                                ? " (partial)"
                                : ""}
                            </button>
                            <button
                              className="text-button danger-text"
                              aria-label={`Delete recording ${row.id}`}
                              onClick={() =>
                                confirm({
                                  title: "Delete this recording?",
                                  description:
                                    "This permanently removes the recorded output. Session and audit metadata are retained.",
                                  label: "Delete recording",
                                  path: `/admin/recordings/${row.id}`,
                                  method: "DELETE",
                                  message: "Recording deleted.",
                                })
                              }
                            >
                              Delete
                            </button>
                          </>
                        ) : (
                          <span className="muted">
                            {(
                              row.recording_status || "not_recorded"
                            ).replaceAll("_", " ")}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="right">
                      {row.status === "active" ? (
                        <button
                          className="danger-text"
                          onClick={() =>
                            confirm({
                              title: `End session #${row.id}?`,
                              description: `Remote access for ${row.username} on ${row.hostname} will close within about five seconds.`,
                              label: "End session",
                              path: `/admin/sessions/${row.id}/terminate`,
                              method: "POST",
                              message:
                                "Termination requested. Remote access will close within about five seconds.",
                            })
                          }
                        >
                          End session
                        </button>
                      ) : (
                        <span className="muted">
                          {row.ended_at ? time(row.ended_at) : "Lease expired"}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title="No remote sessions yet">
            Connect to a machine to start an SSH or Windows desktop session.
          </Empty>
        )}
        <Pager total={data?.total ?? 0} page={page} setPage={setPage} />
      </section>
      {recording !== null && (
        <Suspense fallback={<Loading />}>
          <RecordingPlayer
            sessionId={recording}
            close={() => setRecording(null)}
          />
        </Suspense>
      )}
    </>
  );
}

export function AuditPage({ revision }: Props) {
  const [page, setPage] = useState(0);
  const [outcome, setOutcome] = useState("all");
  const search = useSearch();
  const { data, error, loading } = useResource<Page<Audit>>(
    `/admin/audit?offset=${page * 15}&q=${encodeURIComponent(search.query)}&outcome=${outcome}`,
    revision,
  );
  function download() {
    const quote = (input: unknown) => {
      let text = String(input ?? "");
      if (/^[=+@\-\t\r]/.test(text)) text = "'" + text;
      return '"' + text.replaceAll('"', '""') + '"';
    };
    const rows = [
      ["Time", "Event", "Actor", "Machine", "Outcome", "Source IP"],
      ...(data?.items || []).map((row) => [
        row.ts,
        row.action,
        row.actor,
        row.machine,
        row.outcome,
        row.source_ip,
      ]),
    ];
    const url = URL.createObjectURL(
      new Blob([rows.map((row) => row.map(quote).join(",")).join("\r\n")], {
        type: "text/csv;charset=utf-8",
      }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = `securegate-audit-page-${page + 1}.csv`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <>
      <Heading
        title="Audit log"
        description="Trace access decisions and administrative changes."
      >
        <button disabled={!data?.items.length} onClick={download}>
          <Icon name="download" size={16} />
          Export this page
        </button>
      </Heading>
      <section className="panel">
        <div className="table-toolbar">
          <Search
            value={search.search}
            onChange={(value) => {
              search.setSearch(value);
              setPage(0);
            }}
            placeholder="Search events, actors, or machines…"
          />
          <select
            aria-label="Audit outcome"
            value={outcome}
            onChange={(e) => {
              setOutcome(e.target.value);
              setPage(0);
            }}
          >
            <option value="all">All outcomes</option>
            <option value="success">Successful</option>
            <option value="other">Denied / unsuccessful</option>
          </select>
          <span className="toolbar-count">{data?.total ?? 0} events</span>
        </div>
        <Alert>{error}</Alert>
        {loading && !data ? (
          <Loading />
        ) : data?.items.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Actor</th>
                  <th>Machine</th>
                  <th>Outcome</th>
                  <th>Time</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <strong className="event-name">
                        <Icon
                          name={
                            row.action.startsWith("terminal")
                              ? "sessions"
                              : "audit"
                          }
                          size={16}
                        />
                        {actionName(row.action)}
                      </strong>
                      <small className="subline">Event #{row.id}</small>
                    </td>
                    <td>{row.actor}</td>
                    <td>{row.machine || "—"}</td>
                    <td>
                      <Badge
                        tone={row.outcome === "success" ? "green" : "amber"}
                      >
                        {row.outcome.replaceAll("_", " ")}
                      </Badge>
                    </td>
                    <td className="muted nowrap">{time(row.ts)}</td>
                    <td>
                      <details className="event-details">
                        <summary>View details</summary>
                        <span>Source: {row.source_ip || "Not captured"}</span>
                        <pre>{JSON.stringify(row.details, null, 2)}</pre>
                      </details>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title="No matching events">
            Try a different search or outcome filter.
          </Empty>
        )}
        <Pager total={data?.total ?? 0} page={page} setPage={setPage} />
      </section>
    </>
  );
}

export function SettingsPage({ summary }: { summary?: Overview }) {
  const settings = summary?.security;
  return (
    <>
      <Heading
        title="Security policies"
        description="Review the controls currently enforced by your gateway."
      />
      <div className="notice page-notice">
        <Icon name="lock" />
        <span>
          These policies are read-only here. Changes are managed through the
          deployment configuration.
        </span>
      </div>
      <div className="settings-grid">
        <section className="panel">
          <PanelTitle
            title="Authentication & sessions"
            description="Limits for workspace sign-ins and remote connections."
          />
          <dl className="settings-list">
            <div>
              <dt>Absolute sign-in lifetime</dt>
              <dd>{settings ? `${settings.session_hours} hours` : "—"}</dd>
            </div>
            <div>
              <dt>Sign-in idle timeout</dt>
              <dd>
                {settings ? `${settings.session_idle_minutes} minutes` : "—"}
              </dd>
            </div>
            <div>
              <dt>Terminal input idle timeout</dt>
              <dd>
                {settings
                  ? `${settings.terminal_idle_seconds / 60} minutes`
                  : "—"}
              </dd>
            </div>
            <div>
              <dt>Maximum connection duration</dt>
              <dd>
                {settings
                  ? `${settings.terminal_max_seconds / 3600} hours`
                  : "—"}
              </dd>
            </div>
            <div>
              <dt>Concurrent connections per user</dt>
              <dd>{settings?.terminal_concurrency ?? "—"}</dd>
            </div>
            <div>
              <dt>Connection ticket lifetime</dt>
              <dd>
                {settings
                  ? `${settings.ticket_ttl_seconds} seconds · single use`
                  : "—"}
              </dd>
            </div>
          </dl>
        </section>
        <section className="panel">
          <PanelTitle
            title="Trust & credentials"
            description="Controls applied to every remote connection."
          />
          <dl className="settings-list">
            <div>
              <dt>Host verification</dt>
              <dd>
                <Badge tone="green">Pinned public key</Badge>
              </dd>
            </div>
            <div>
              <dt>Credential storage</dt>
              <dd>OpenBao KV v2</dd>
            </div>
            <div>
              <dt>Credential delivery</dt>
              <dd>Server only</dd>
            </div>
            <div>
              <dt>Password hashing</dt>
              <dd>Argon2id</dd>
            </div>
            <div>
              <dt>Secure session cookie</dt>
              <dd>
                <Badge tone={settings?.secure_cookies ? "green" : "amber"}>
                  {settings
                    ? settings.secure_cookies
                      ? "Enabled"
                      : "Disabled"
                    : "Loading"}
                </Badge>
              </dd>
            </div>
            <div>
              <dt>Session recording</dt>
              <dd>
                {settings?.recording_enabled
                  ? `Enabled · ${settings.recording_retention_days} day retention`
                  : "Disabled"}
              </dd>
            </div>
            <div>
              <dt>Cross-origin connections</dt>
              <dd>Blocked</dd>
            </div>
          </dl>
        </section>
      </div>
      <section className="panel settings-note">
        <Icon name="info" size={22} />
        <div>
          <h3>Operational readiness</h3>
          <p>
            This installation uses local accounts and a locally issued TLS
            certificate. MFA is available under My security. SSO, high
            availability require additional implementation. Encrypted session
            recordings can be enabled by deployment configuration. OpenBao must
            be unsealed after a restart, and its AppRole Secret ID needs
            rotation before expiry.
          </p>
        </div>
      </section>
    </>
  );
}
