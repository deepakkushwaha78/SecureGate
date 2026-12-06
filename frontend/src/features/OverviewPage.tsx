import { useState } from "react";
import type { Audit, Overview, Page, VM } from "../api";
import { useResource } from "../hooks";
import {
  Alert,
  Badge,
  Empty,
  Icon,
  Loading,
  actionName,
  time,
} from "../components/ui";
import type { ConsolePage, ConsoleProps } from "./Pages";

const metrics: {
  label: string;
  key: keyof Pick<
    Overview,
    "machines" | "users" | "active_sessions" | "events_24h"
  >;
  icon: string;
  tone: string;
  page: ConsolePage;
}[] = [
  {
    label: "Registered machines",
    key: "machines",
    icon: "machines",
    tone: "teal",
    page: "machines",
  },
  {
    label: "Workspace users",
    key: "users",
    icon: "users",
    tone: "blue",
    page: "users",
  },
  {
    label: "Active sessions",
    key: "active_sessions",
    icon: "sessions",
    tone: "violet",
    page: "sessions",
  },
  {
    label: "Events in 24 hours",
    key: "events_24h",
    icon: "audit",
    tone: "amber",
    page: "audit",
  },
];

export function OverviewPage({
  summary,
  revision,
  go,
  connect,
  addMachine,
  grant,
}: ConsoleProps & { summary?: Overview }) {
  const [environment, setEnvironment] = useState("all");
  const machines = useResource<Page<VM>>(
    "/admin/vms?limit=6&status=active",
    revision,
  );
  const activity = useResource<Page<Audit>>("/admin/audit?limit=5", revision);
  const environments = Array.from(
    new Set(machines.data?.items.map((vm) => vm.environment) || []),
  );
  const displayed =
    machines.data?.items.filter(
      (vm) => environment === "all" || vm.environment === environment,
    ) || [];
  const details = summary
    ? {
        machines: `${summary.active_machines} enabled for access`,
        users: `${summary.active_users} active accounts`,
        active_sessions: "Live gateway connections",
        events_24h: `${summary.denied_24h} denied or unsuccessful`,
      }
    : null;

  return (
    <div className="overview-page">
      <div className="overview-heading">
        <div>
          <span className="section-eyebrow">
            <span />
            ACCESS MANAGEMENT
          </span>
          <h1>Workspace overview</h1>
          <p>
            Your infrastructure, identities, and access activity. One clear
            view.
          </p>
        </div>
        <div className="overview-heading-actions">
          <button onClick={grant}>
            <Icon name="access" size={16} />
            Grant access
          </button>
          <button className="primary" onClick={addMachine}>
            <Icon name="plus" size={17} />
            Register machine
          </button>
        </div>
      </div>

      <div className="overview-context">
        <div>
          <Icon name="shield" size={16} />
          <span>Identity-based infrastructure access</span>
          <span className="context-divider" />
          <span className="context-secondary">
            Credentials stay on your gateway
          </span>
        </div>
        <span className="refresh-caption">
          <Icon name="refresh" size={12} />
          Refreshes every 30 seconds
        </span>
      </div>

      <div className="stats-grid">
        {metrics.map((item) => (
          <button
            className={`stat-card stat-${item.tone}`}
            key={item.key}
            onClick={() => go(item.page)}
          >
            <div className="stat-card-top">
              <span>{item.label}</span>
              <span className="stat-icon">
                <Icon name={item.icon} size={20} />
              </span>
            </div>
            <div className="stat-card-value">
              <strong>{summary?.[item.key] ?? "—"}</strong>
              {item.key === "active_sessions" && (
                <span className="live-label">
                  <span className="status-dot" />
                  LIVE
                </span>
              )}
            </div>
            <div className="stat-card-bottom">
              <small>{details?.[item.key] ?? "Loading workspace data…"}</small>
              <span className="stat-link">
                <Icon name="arrow" size={15} />
              </span>
            </div>
          </button>
        ))}
      </div>

      <div className="overview-columns">
        <section className="panel fleet-panel">
          <div className="panel-heading">
            <div className="panel-title-group">
              <span className="panel-symbol">
                <Icon name="machines" size={19} />
              </span>
              <div>
                <h2>Infrastructure</h2>
                <p>Quick access to your enabled machines</p>
              </div>
            </div>
            <button className="text-button" onClick={() => go("machines")}>
              View inventory
              <Icon name="arrow" size={15} />
            </button>
          </div>
          <div className="fleet-toolbar">
            <div
              className="environment-tabs"
              role="group"
              aria-label="Filter displayed machines by environment"
            >
              <button
                className={environment === "all" ? "selected" : ""}
                aria-pressed={environment === "all"}
                onClick={() => setEnvironment("all")}
              >
                All environments
              </button>
              {environments.map((value) => (
                <button
                  key={value}
                  className={environment === value ? "selected" : ""}
                  aria-pressed={environment === value}
                  onClick={() => setEnvironment(value)}
                >
                  {value}
                </button>
              ))}
            </div>
            <span className="fleet-count">{displayed.length} shown</span>
          </div>
          <Alert>{machines.error}</Alert>
          {machines.loading && !machines.data ? (
            <Loading />
          ) : displayed.length ? (
            <div className="fleet-list">
              {displayed.map((vm) => (
                <div className="fleet-row" key={vm.id}>
                  <div
                    className={`fleet-icon ${vm.environment === "production" ? "fleet-icon-prod" : ""}`}
                  >
                    <Icon name="machines" size={23} />
                  </div>
                  <div className="fleet-machine">
                    <strong>{vm.hostname}</strong>
                    <span>
                      <code>{vm.ip_address}</code>
                      <span className="meta-separator">/</span>
                      {vm.username}
                    </span>
                  </div>
                  <span className={`environment env-${vm.environment}`}>
                    {vm.environment}
                  </span>
                  <button className="fleet-connect" onClick={() => connect(vm)}>
                    <Icon name="sessions" size={15} />
                    Connect
                    <Icon name="arrow" size={14} />
                  </button>
                </div>
              ))}
            </div>
          ) : (
            <Empty
              title={
                environment === "all"
                  ? "No enabled machines yet"
                  : "No machines in this view"
              }
              action={
                <button
                  onClick={
                    environment === "all"
                      ? addMachine
                      : () => setEnvironment("all")
                  }
                >
                  {environment === "all"
                    ? "Register machine"
                    : "Show all environments"}
                </button>
              }
            >
              {environment === "all"
                ? "Register a trusted machine to open your first browser terminal."
                : "Select another environment or open the full inventory."}
            </Empty>
          )}
          <div className="fleet-footnote">
            <Icon name="lock" size={13} />
            <span>Host identity is verified on every connection.</span>
            <span>SSH terminal · Windows desktop</span>
          </div>
        </section>

        <aside className="overview-right">
          <section className="trust-panel">
            <div className="trust-panel-top">
              <span className="trust-emblem">
                <Icon name="shield" size={25} />
              </span>
              <span className="trust-tag">
                <span className="status-dot" />
                GATEWAY POLICIES
              </span>
            </div>
            <h2>Access with accountability.</h2>
            <p>Identity and trust checks apply to every terminal connection.</p>
            <ul>
              <li>
                <span>
                  <Icon name="shield" size={16} />
                  Pinned host identity
                </span>
                <strong>Required</strong>
              </li>
              <li>
                <span>
                  <Icon name="lock" size={16} />
                  Connection credentials
                </span>
                <strong>Server-held</strong>
              </li>
              <li>
                <span>
                  <Icon name="access" size={16} />
                  User assignments
                </span>
                <strong>Enforced</strong>
              </li>
              <li>
                <span>
                  <Icon name="clock" size={16} />
                  Connection tickets
                </span>
                <strong>30 seconds</strong>
              </li>
            </ul>
            <button onClick={() => go("settings")}>
              Review security policies
              <Icon name="arrow" size={16} />
            </button>
          </section>
          <button className="access-shortcut" onClick={grant}>
            <span className="access-shortcut-icon">
              <Icon name="users" size={20} />
            </span>
            <span>
              <strong>The right access, for every teammate</strong>
              <small>Assign a machine to an individual user</small>
            </span>
            <Icon name="arrow" size={17} />
          </button>
        </aside>
      </div>

      <section className="panel activity-panel">
        <div className="panel-heading">
          <div className="panel-title-group">
            <span className="panel-symbol">
              <Icon name="audit" size={19} />
            </span>
            <div>
              <h2>Recent activity</h2>
              <p>Latest access events and administrative changes</p>
            </div>
          </div>
          <button className="text-button" onClick={() => go("audit")}>
            View audit log
            <Icon name="arrow" size={15} />
          </button>
        </div>
        <Alert>{activity.error}</Alert>
        {activity.loading && !activity.data ? (
          <Loading />
        ) : activity.data?.items.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Initiated by</th>
                  <th>Machine</th>
                  <th>Result</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {activity.data.items.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <span className="activity-event">
                        <span
                          className={`activity-symbol ${row.outcome === "success" ? "" : "activity-warning"}`}
                        >
                          <Icon
                            name={
                              row.action.startsWith("terminal")
                                ? "sessions"
                                : row.action.startsWith("auth")
                                  ? "access"
                                  : "audit"
                            }
                            size={16}
                          />
                        </span>
                        <strong>{actionName(row.action)}</strong>
                      </span>
                    </td>
                    <td>
                      <span className="activity-actor">
                        <span className="actor-avatar">
                          {row.actor.slice(0, 2).toUpperCase()}
                        </span>
                        {row.actor}
                      </span>
                    </td>
                    <td>
                      {row.machine ? (
                        <span className="activity-machine">
                          <Icon name="machines" size={14} />
                          {row.machine}
                        </span>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td>
                      <Badge
                        tone={row.outcome === "success" ? "green" : "amber"}
                      >
                        {row.outcome.replaceAll("_", " ")}
                      </Badge>
                    </td>
                    <td className="muted nowrap">{time(row.ts)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title="Your activity starts here">
            Sign-ins, terminal connections, and administrative changes will
            appear here.
          </Empty>
        )}
      </section>
      <div className="overview-bottom-note">
        <Icon name="info" size={14} />
        <span>
          Inventory status indicates permitted access. Machine reachability is
          checked when connecting.
        </span>
      </div>
    </div>
  );
}
