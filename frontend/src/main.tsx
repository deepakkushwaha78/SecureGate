import React, {
  useCallback,
  useEffect,
  useState,
  lazy,
  Suspense,
  type FormEvent,
} from "react";
import { createRoot } from "react-dom/client";
import {
  api,
  type Overview,
  type User,
  type VM,
  type TerminalPolicy,
} from "./api";
import { useResource } from "./hooks";
import { Alert, Badge, Icon, Loading, Modal } from "./components/ui";
import { MachineForm, UserForm, GrantForm } from "./features/Forms";
import {
  AccessPage,
  AuditPage,
  Heading,
  MachinesPage,
  OverviewPage,
  SessionsPage,
  SettingsPage,
  UsersPage,
  type Confirm,
  type ConsolePage,
} from "./features/Pages";
import { GroupsPage } from "./features/GroupsPage";
import { AccountPage } from "./features/AccountPage";
const TerminalView = lazy(() =>
  import("./features/TerminalView").then((module) => ({
    default: module.TerminalView,
  })),
);
const DesktopView = lazy(() => import("./features/DesktopView").then((module) => ({ default: module.DesktopView })));
import "./style.css";

const navigation: {
  id: ConsolePage;
  name: string;
  icon: string;
  admin?: boolean;
}[] = [
  { id: "overview", name: "Overview", icon: "overview", admin: true },
  { id: "machines", name: "Machines", icon: "machines" },
  { id: "users", name: "People", icon: "users", admin: true },
  { id: "groups", name: "Groups", icon: "users", admin: true },
  { id: "account", name: "My security", icon: "lock" },
  { id: "access", name: "Access control", icon: "access", admin: true },
  { id: "sessions", name: "Remote sessions", icon: "sessions", admin: true },
  { id: "audit", name: "Audit log", icon: "audit", admin: true },
  { id: "settings", name: "Security policies", icon: "settings", admin: true },
];
function Logo() {
  return (
    <span className="brand">
      <span className="logo-mark">
        <Icon name="shield" size={23} />
      </span>
      <span>
        SecureGate<span className="brand-dot">.</span>
      </span>
    </span>
  );
}
function Login({
  signedIn,
  notice,
}: {
  signedIn: (user: User) => void;
  notice: string;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [visible, setVisible] = useState(false);
  const [credentials, setCredentials] = useState<{
    username: string;
    password: string;
  } | null>(null);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const body = credentials
      ? { ...credentials, otp: String(data.get("otp") || "") }
      : {
          username: String(data.get("username")),
          password: String(data.get("password")),
        };
    setBusy(true);
    setError("");
    try {
      const result = await api<User | { mfa_required: true }>("/auth/login", {
        method: "POST",
        body: JSON.stringify(body),
      });
      if ("mfa_required" in result) {
        setCredentials({ username: body.username, password: body.password });
      } else {
        setCredentials(null);
        signedIn(result);
      }
    } catch (error) {
      setError((error as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="login-page">
      <section className="login-story">
        <Logo />
        <div className="story-content">
          <span className="eyebrow">IDENTITY-BASED INFRASTRUCTURE ACCESS</span>
          <h1>
            The right access.
            <br />
            For the right people.
          </h1>
          <p>
            A single gateway to your infrastructure. Connect securely, manage
            permissions, and see every access event.
          </p>
          <div className="story-diagram" aria-hidden="true">
            <div>
              <Icon name="users" size={23} />
              <span>Your team</span>
            </div>
            <i />
            <div className="diagram-gate">
              <Icon name="shield" size={30} />
              <span>SecureGate</span>
            </div>
            <i />
            <div>
              <Icon name="machines" size={23} />
              <span>Infrastructure</span>
            </div>
          </div>
          <div className="story-features">
            <span>
              <Icon name="check" size={15} />
              Identity verified
            </span>
            <span>
              <Icon name="check" size={15} />
              Credentials protected
            </span>
            <span>
              <Icon name="check" size={15} />
              Activity audited
            </span>
          </div>
        </div>
        <div className="story-footer">
          <Icon name="lock" size={14} />
          Designed for controlled infrastructure access
        </div>
      </section>
      <section className="login-form-side">
        <div className="login-form-wrap">
          <div className="login-lock">
            <Icon name="lock" size={25} />
          </div>
          <span className="eyebrow">YOUR WORKSPACE AWAITS</span>
          <h2>Welcome back</h2>
          <p>Sign in to access your SecureGate workspace.</p>
          <Alert>{error || notice}</Alert>
          <form onSubmit={submit}>
            {credentials ? (
              <>
                <div className="notice">
                  Enter a code from your authenticator app, or an unused
                  recovery code.
                </div>
                <label>
                  Authentication code
                  <input
                    key="otp"
                    autoFocus
                    required
                    name="otp"
                    autoComplete="one-time-code"
                    maxLength={128}
                    placeholder="Authenticator or recovery code"
                  />
                </label>
              </>
            ) : (
              <>
                <label>
                  Username
                  <input
                    required
                    autoFocus
                    name="username"
                    autoComplete="username"
                    maxLength={64}
                    placeholder="Enter your username"
                  />
                </label>
                <label>
                  Password
                  <div className="password-field">
                    <input
                      required
                      name="password"
                      type={visible ? "text" : "password"}
                      autoComplete="current-password"
                      maxLength={1024}
                      placeholder="Enter your password"
                    />
                    <button
                      type="button"
                      aria-label={visible ? "Hide password" : "Show password"}
                      onClick={() => setVisible(!visible)}
                    >
                      {visible ? "Hide" : "Show"}
                    </button>
                  </div>
                </label>
              </>
            )}
            <button className="primary login-submit" disabled={busy}>
              {busy ? (
                <>
                  <span className="spinner" />
                  Signing in…
                </>
              ) : (
                <>
                  Sign in to workspace
                  <Icon name="arrow" size={17} />
                </>
              )}
            </button>
            {credentials && (
              <button
                type="button"
                className="mfa-back"
                onClick={() => {
                  setCredentials(null);
                  setError("");
                }}
              >
                Use a different account
              </button>
            )}
          </form>
          <div className="login-help">
            Need an account or help signing in?
            <br />
            <strong>Contact your workspace administrator.</strong>
          </div>
        </div>
        <div className="login-copyright">
          SecureGate · Infrastructure access management
        </div>
      </section>
    </div>
  );
}

function Workspace({
  user,
  signedOut,
}: {
  user: User;
  signedOut: (notice?: string) => void;
}) {
  const [view, setView] = useState<ConsolePage>(() => {
    const page = location.hash.replace("#/", "") as ConsolePage;
    return navigation.some(
      (item) => item.id === page && (!item.admin || user.role === "admin"),
    )
      ? page
      : user.role === "admin"
        ? "overview"
        : "machines";
  });
  const [mobile, setMobile] = useState(false);
  const [revision, setRevision] = useState(0);
  const [machine, setMachine] = useState<VM | null>(null);
  const [machineDialog, setMachineDialog] = useState<VM | "new" | null>(null);
  const [userDialog, setUserDialog] = useState(false);
  const [grantDialog, setGrantDialog] = useState(false);
  const [confirmation, setConfirmation] = useState<Confirm | null>(null);
  const [switchTo, setSwitchTo] = useState<VM | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const [toast, setToast] = useState("");
  const [ending, setEnding] = useState(false);
  const summary = useResource<Overview>(
    user.role === "admin" ? "/admin/overview" : null,
    revision,
  );
  const terminalPolicy = useResource<TerminalPolicy>(
    "/terminal/policy",
    revision,
  );
  const health = useResource<{ status: string }>("/health", revision);
  const go = useCallback((page: ConsolePage) => {
    setView(page);
    location.hash = "/" + page;
    setMobile(false);
  }, []);
  useEffect(() => {
    const timer = setInterval(() => setRevision((value) => value + 1), 30000);
    return () => clearInterval(timer);
  }, []);
  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(""), 6500);
    return () => clearTimeout(timer);
  }, [toast]);
  useEffect(() => {
    const change = () => {
      const page = location.hash.replace("#/", "") as ConsolePage;
      if (
        (page === "terminal" && machine) ||
        navigation.some(
          (item) => item.id === page && (!item.admin || user.role === "admin"),
        )
      )
        setView(page);
    };
    window.addEventListener("hashchange", change);
    return () => window.removeEventListener("hashchange", change);
  }, [machine, user.role]);
  const saved = (message: string) => {
    setToast(message);
    setRevision((value) => value + 1);
  };
  function connect(vm: VM) {
    if (!terminalPolicy.data || terminalPolicy.error) {
      setToast(
        "Could not load the terminal recording policy. Refresh and try again.",
      );
      return;
    }
    if (vm.protocol === "rdp" && !terminalPolicy.data.rdp_enabled) {
      setToast("Windows desktop access is disabled on this gateway.");
      return;
    }
    if (machine && machine.id !== vm.id) {
      setSwitchTo(vm);
      return;
    }
    setMachine(vm);
    go("terminal");
  }
  async function logout() {
    setBusy(true);
    try {
      await api("/auth/logout", { method: "POST" });
      signedOut();
    } catch (error) {
      setToast((error as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function confirm() {
    if (!confirmation) return;
    setBusy(true);
    setActionError("");
    try {
      await api(confirmation.path, {
        method: confirmation.method,
        ...(confirmation.body
          ? { body: JSON.stringify(confirmation.body) }
          : {}),
      });
      saved(confirmation.message);
      setConfirmation(null);
    } catch (error) {
      setActionError((error as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const props = {
    revision,
    connect,
    addMachine: () => setMachineDialog("new"),
    editMachine: (vm: VM) => setMachineDialog(vm),
    addUser: () => setUserDialog(true),
    grant: () => setGrantDialog(true),
    confirm: (action: Confirm) => {
      setActionError("");
      setConfirmation(action);
    },
    go,
    user,
  };
  const title =
    view === "terminal"
      ? "Terminal"
      : navigation.find((item) => item.id === view)?.name;
  return (
    <div className="app-shell">
      {mobile && (
        <button
          className="nav-overlay"
          aria-label="Close navigation"
          onClick={() => setMobile(false)}
        />
      )}
      <aside className={`sidebar ${mobile ? "sidebar-open" : ""}`}>
        <button
          className="brand-button"
          onClick={() => go(user.role === "admin" ? "overview" : "machines")}
          aria-label="SecureGate home"
        >
          <Logo />
        </button>
        <div className="workspace-selector">
          <span className="workspace-icon">S</span>
          <div>
            <strong>SecureGate workspace</strong>
            <small>
              {user.role === "admin"
                ? "Administration console"
                : "Infrastructure access"}
            </small>
          </div>
          <Icon name="lock" size={14} />
        </div>
        <span className="nav-section-label">CONTROL CENTER</span>
        <nav aria-label="Main navigation">
          {navigation
            .filter((item) => !item.admin || user.role === "admin")
            .map((item) => (
              <button
                key={item.id}
                className={`nav-item ${view === item.id ? "active" : ""} ${item.id === "users" || item.id === "audit" ? "nav-divider" : ""}`}
                aria-current={view === item.id ? "page" : undefined}
                onClick={() => go(item.id)}
              >
                <Icon name={item.icon} size={19} />
                {item.name}
                {item.id === "machines" && summary.data && (
                  <span className="nav-count">{summary.data.machines}</span>
                )}
              </button>
            ))}
        </nav>
        {machine && (
          <button
            className={`terminal-shortcut ${view === "terminal" ? "selected" : ""}`}
            onClick={() => go("terminal")}
          >
            <Icon name="sessions" />
            <span>
              <strong>{machine.protocol === "rdp" ? "Open desktop" : "Open terminal"}</strong>
              <small>{machine.hostname}</small>
            </span>
            <Icon name="chevron" size={14} />
          </button>
        )}
        <div className="sidebar-bottom">
          <div className="sidebar-trust">
            <Icon name="shield" size={18} />
            <div>
              <strong>Built around trust</strong>
              <small>Identity before infrastructure</small>
            </div>
          </div>
          <div className="sidebar-account">
            <span className="avatar">
              {user.username.slice(0, 2).toUpperCase()}
            </span>
            <div>
              <strong>{user.username}</strong>
              <small>{user.role === "admin" ? "Administrator" : "User"}</small>
            </div>
            <button
              className="icon-button"
              aria-label="Sign out"
              title="Sign out"
              disabled={busy}
              onClick={logout}
            >
              <Icon name="logout" size={18} />
            </button>
          </div>
        </div>
      </aside>
      <div className="workspace-main">
        <header className="topbar">
          <div className="breadcrumbs">
            <button
              className="icon-button mobile-menu"
              aria-label="Open navigation"
              onClick={() => setMobile(true)}
            >
              <Icon name="menu" />
            </button>
            <span>Workspace</span>
            <Icon name="chevron" size={13} />
            <strong>{title}</strong>
          </div>
          <div className="topbar-actions">
            <span className="topbar-date">
              {new Date().toLocaleDateString(undefined, {
                weekday: "short",
                month: "short",
                day: "numeric",
              })}
            </span>
            <span
              className={`gateway-health ${health.data && !health.error ? "" : "unavailable"}`}
            >
              <span className="status-dot" />
              {health.loading && !health.data
                ? "Checking gateway"
                : health.error
                  ? "Gateway unavailable"
                  : "Gateway reachable"}
            </span>
            <button
              className="icon-button"
              aria-label="Refresh workspace"
              title="Refresh workspace"
              onClick={() => setRevision((value) => value + 1)}
            >
              <Icon name="refresh" size={17} />
            </button>
            <span className="topbar-divider" />
            <div className="topbar-profile">
              <span className="avatar top-avatar">
                {user.username.slice(0, 2).toUpperCase()}
              </span>
              <span>
                <strong>{user.username}</strong>
                <small>
                  {user.role === "admin" ? "Administrator" : "Member"}
                </small>
              </span>
            </div>
          </div>
        </header>
        <main className={`content view-${view}`}>
          <Alert>{summary.error}</Alert>
          {terminalPolicy.data?.recording_enabled && (
            <div className="notice recording-notice">
              <Icon name="audit" size={17} />
              <span>
                <strong>Remote sessions are recorded.</strong> Administrators
                can replay terminal output and desktop displays. Recordings are retained for{" "}
                {terminalPolicy.data.retention_days} days. Sensitive information
                visible in the session may be included.
              </span>
            </div>
          )}
          {view === "overview" && (
            <OverviewPage {...props} summary={summary.data} />
          )}
          {view === "machines" && <MachinesPage {...props} />}
          {view === "groups" && user.role === "admin" && (
            <GroupsPage
              revision={revision}
              saved={saved}
              confirm={props.confirm}
            />
          )}
          {view === "account" && (
            <AccountPage
              revision={revision}
              saved={saved}
              confirm={props.confirm}
            />
          )}
          {view === "users" && user.role === "admin" && (
            <UsersPage {...props} />
          )}
          {view === "access" && user.role === "admin" && (
            <AccessPage {...props} />
          )}
          {view === "sessions" && user.role === "admin" && (
            <SessionsPage {...props} />
          )}
          {view === "audit" && user.role === "admin" && (
            <AuditPage {...props} />
          )}
          {view === "settings" && user.role === "admin" && (
            <SettingsPage summary={summary.data} />
          )}
          {machine && (
            <div hidden={view !== "terminal"}>
              <Heading
                title={machine.hostname}
                description={`${machine.protocol === "rdp" ? "Windows desktop · RDP" : "Browser terminal · SSH"} · ${machine.username}@${machine.ip_address}:${machine.port}`}
              >
                <Badge>{machine.protocol === "rdp" ? "Certificate pin required" : "Host key checks required"}</Badge>
              </Heading>
              <Suspense fallback={<Loading />}>
                {machine.protocol === "rdp" ? <DesktopView vm={machine} key={machine.id} recordingEnabled={!!terminalPolicy.data?.recording_enabled} close={() => setEnding(true)} /> : <TerminalView
                  key={machine.id}
                  vm={machine}
                  close={() => setEnding(true)}
                />}
              </Suspense>
              <div className="page-footnote">
                <Icon name="lock" size={15} />
                Your connection credential stays on the gateway. Closing this session disconnects remote access.
              </div>
            </div>
          )}
        </main>
        <footer className="workspace-footer">
          <span>
            SecureGate<span className="footer-divider">/</span>Infrastructure
            access management
          </span>
          <span>
            <Icon name="shield" size={13} />
            Controlled access. Clear accountability.
          </span>
        </footer>
      </div>
      {toast && (
        <div className="toast" role="status">
          <span className="toast-icon">
            <Icon name="check" size={17} />
          </span>
          {toast}
          <button
            className="icon-button"
            aria-label="Dismiss notification"
            onClick={() => setToast("")}
          >
            <Icon name="close" size={15} />
          </button>
        </div>
      )}
      {machineDialog && (
        <MachineForm
          vm={machineDialog === "new" ? undefined : machineDialog}
          close={() => setMachineDialog(null)}
          saved={saved}
        />
      )}
      {userDialog && (
        <UserForm close={() => setUserDialog(false)} saved={saved} />
      )}
      {grantDialog && (
        <GrantForm close={() => setGrantDialog(false)} saved={saved} />
      )}
      {confirmation && (
        <Modal
          busy={busy}
          close={() => setConfirmation(null)}
          title={confirmation.title}
        >
          <div className="modal-body">
            <Alert>{actionError}</Alert>
            <p>{confirmation.description}</p>
          </div>
          <div className="modal-footer">
            <button disabled={busy} onClick={() => setConfirmation(null)}>
              Cancel
            </button>
            <button className="primary" disabled={busy} onClick={confirm}>
              {busy ? "Applying…" : confirmation.label}
            </button>
          </div>
        </Modal>
      )}
      {(ending || switchTo) && (
        <Modal
          title={
            switchTo
              ? "Switch remote connection?"
              : "End this remote session?"
          }
          close={() => {
            setEnding(false);
            setSwitchTo(null);
          }}
        >
          <div className="modal-body">
            <p>
              The connection to <strong>{machine?.hostname}</strong> will close.{" "}
              {switchTo
                ? `A new connection to ${switchTo.hostname} will open.`
                : "You can reconnect from the Machines page."}
            </p>
          </div>
          <div className="modal-footer">
            <button
              onClick={() => {
                setEnding(false);
                setSwitchTo(null);
              }}
            >
              Cancel
            </button>
            <button
              className="primary"
              onClick={() => {
                const next = switchTo;
                setEnding(false);
                setSwitchTo(null);
                setMachine(next);
                go(next ? "terminal" : "machines");
                setRevision((value) => value + 1);
              }}
            >
              {switchTo ? "Switch connection" : "End session"}
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}
function App() {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState("");
  useEffect(() => {
    api<User>("/auth/me")
      .then(setUser)
      .catch((error) => {
        if (!error.message.includes("Authentication required"))
          setNotice(error.message);
      })
      .finally(() => setLoading(false));
    const expired = () => {
      setUser(null);
      setNotice("Your session has expired. Please sign in again.");
    };
    window.addEventListener("securegate:expired", expired);
    return () => window.removeEventListener("securegate:expired", expired);
  }, []);
  if (loading)
    return (
      <div className="app-loading">
        <Logo />
        <Loading />
      </div>
    );
  return user ? (
    <Workspace
      key={user.id}
      user={user}
      signedOut={(message = "") => {
        setUser(null);
        setNotice(message);
        location.hash = "";
      }}
    />
  ) : (
    <Login
      notice={notice}
      signedIn={(user) => {
        setNotice("");
        setUser(user);
      }}
    />
  );
}
createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
