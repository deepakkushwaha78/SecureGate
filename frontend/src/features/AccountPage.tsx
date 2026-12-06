import { useState, type FormEvent } from "react";
import { api, type Page } from "../api";
import { useResource } from "../hooks";
import {
  Alert,
  Badge,
  Icon,
  Loading,
  Modal,
  Pager,
  time,
} from "../components/ui";
import { Heading, type Confirm } from "./Pages";

type Security = {
  mfa_available: boolean;
  mfa_enabled: boolean;
  recovery_codes_remaining: number;
  username: string;
  email: string;
};
type BrowserSession = {
  id: number;
  current: boolean;
  ip: string;
  user_agent: string;
  last_seen_at: string;
  expires_at: string;
};
type Enrollment = { secret: string; qr_data_url: string; expires_in: number };
type Props = {
  revision: number;
  saved: (message: string) => void;
  confirm: (action: Confirm) => void;
};

function RecoveryCodes({
  codes,
  close,
}: {
  codes: string[];
  close: () => void;
}) {
  function download() {
    const url = URL.createObjectURL(
      new Blob(
        [
          "SecureGate recovery codes — keep private. Each code works once.\n\n" +
            codes.join("\n"),
        ],
        { type: "text/plain" },
      ),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = "securegate-recovery-codes.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <>
      <div className="modal-body">
        <div className="notice">
          <Icon name="lock" />
          <span>
            These codes are shown once. Store them somewhere private, separate
            from this device. Each code can replace one authenticator code.
          </span>
        </div>
        <div className="recovery-codes">
          {codes.map((code) => (
            <code key={code}>{code}</code>
          ))}
        </div>
      </div>
      <div className="modal-footer">
        <button onClick={download}>
          <Icon name="download" size={16} />
          Download codes
        </button>
        <button className="primary" onClick={close}>
          Done
        </button>
      </div>
    </>
  );
}

function MFASetup({
  saved,
  close,
}: {
  saved: Props["saved"];
  close: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [enrollment, setEnrollment] = useState<Enrollment>();
  const [codes, setCodes] = useState<string[]>();
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    setBusy(true);
    setError("");
    try {
      if (!enrollment) {
        setEnrollment(
          await api<Enrollment>("/account/mfa/setup", {
            method: "POST",
            body: JSON.stringify({ password: data.get("password") }),
          }),
        );
        form.reset();
      } else {
        const result = await api<{ recovery_codes: string[] }>(
          "/account/mfa/confirm",
          { method: "POST", body: JSON.stringify({ code: data.get("code") }) },
        );
        setCodes(result.recovery_codes);
        saved(
          "Two-factor authentication enabled. Other browser sessions were revoked.",
        );
      }
    } catch (error) {
      setError((error as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal
      wide={!!codes}
      busy={busy}
      title={
        codes ? "Save your recovery codes" : "Set up two-factor authentication"
      }
      description={
        codes
          ? "A backup if you lose access to your authenticator."
          : "Use an authenticator app to protect your sign-in."
      }
      close={close}
    >
      {codes ? (
        <RecoveryCodes codes={codes} close={close} />
      ) : (
        <form onSubmit={submit}>
          <div className="modal-body">
            <Alert>{error}</Alert>
            {!enrollment ? (
              <label>
                Current password
                <input
                  autoFocus
                  name="password"
                  type="password"
                  required
                  autoComplete="current-password"
                  maxLength={1024}
                />
              </label>
            ) : (
              <>
                <p>
                  Scan this QR code with your authenticator app, or add the
                  setup key manually. Setup expires in 10 minutes.
                </p>
                <div className="mfa-qr">
                  <img
                    src={enrollment.qr_data_url}
                    width={220}
                    height={220}
                    alt="SecureGate authenticator setup QR code"
                  />
                </div>
                <label>
                  Manual setup key
                  <code className="setup-secret">{enrollment.secret}</code>
                </label>
                <label>
                  Authenticator code
                  <input
                    autoFocus
                    name="code"
                    required
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    pattern="[0-9]{6}"
                    minLength={6}
                    maxLength={6}
                    placeholder="Six-digit code"
                  />
                </label>
              </>
            )}
          </div>
          <div className="modal-footer">
            <button type="button" disabled={busy} onClick={close}>
              Cancel
            </button>
            <button className="primary" disabled={busy}>
              {busy ? "Verifying…" : enrollment ? "Enable MFA" : "Continue"}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

function SecurityAction({
  action,
  enabled,
  saved,
  close,
}: {
  action: "password" | "disable" | "recovery";
  enabled: boolean;
  saved: Props["saved"];
  close: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [codes, setCodes] = useState<string[]>();
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    setError("");
    if (
      action === "password" &&
      data.get("new_password") !== data.get("confirm_password")
    ) {
      setError("New passwords must match.");
      return;
    }
    setBusy(true);
    const body = {
      password: data.get("password"),
      code: data.get("code") || "",
      ...(action === "password"
        ? { new_password: data.get("new_password") }
        : {}),
    };
    try {
      const path =
        action === "password"
          ? "/account/password"
          : action === "disable"
            ? "/account/mfa/disable"
            : "/account/mfa/recovery-codes";
      const result = await api<{ recovery_codes: string[] } | null>(path, {
        method: "POST",
        body: JSON.stringify(body),
      });
      form.reset();
      saved(
        action === "password"
          ? "Password changed. Other sessions were revoked."
          : action === "disable"
            ? "Two-factor authentication disabled. Other sessions were revoked."
            : "Recovery codes replaced. Old codes no longer work.",
      );
      if (result?.recovery_codes) setCodes(result.recovery_codes);
      else close();
    } catch (error) {
      setError((error as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal
      wide={!!codes}
      busy={busy}
      close={close}
      title={
        codes
          ? "Save your new recovery codes"
          : action === "password"
            ? "Change password"
            : action === "disable"
              ? "Disable two-factor authentication"
              : "Replace recovery codes"
      }
    >
      {codes ? (
        <RecoveryCodes codes={codes} close={close} />
      ) : (
        <form onSubmit={submit}>
          <div className="modal-body">
            <Alert>{error}</Alert>
            <label>
              Current password
              <input
                autoFocus
                name="password"
                type="password"
                required
                maxLength={1024}
                autoComplete="current-password"
              />
            </label>
            {enabled && (
              <label>
                Authenticator or recovery code
                <input
                  name="code"
                  required
                  maxLength={128}
                  autoComplete="one-time-code"
                />
                <small>
                  Use a fresh authenticator code. Each code can be accepted only
                  once.
                </small>
              </label>
            )}
            {action === "password" && (
              <>
                <label>
                  New password
                  <input
                    name="new_password"
                    type="password"
                    required
                    minLength={12}
                    maxLength={1024}
                    autoComplete="new-password"
                  />
                  <small>At least 12 characters.</small>
                </label>
                <label>
                  Confirm new password
                  <input
                    name="confirm_password"
                    type="password"
                    required
                    minLength={12}
                    maxLength={1024}
                    autoComplete="new-password"
                  />
                </label>
              </>
            )}
            {action === "disable" && (
              <div className="notice">
                Future sign-ins will require only your password. Other browser
                sessions will be revoked.
              </div>
            )}
            {action === "recovery" && (
              <div className="notice">
                All previous recovery codes will stop working.
              </div>
            )}
          </div>
          <div className="modal-footer">
            <button type="button" disabled={busy} onClick={close}>
              Cancel
            </button>
            <button className="primary" disabled={busy}>
              {busy
                ? "Applying…"
                : action === "password"
                  ? "Change password"
                  : action === "disable"
                    ? "Disable MFA"
                    : "Replace codes"}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

export function AccountPage({ revision, saved, confirm }: Props) {
  const [page, setPage] = useState(0);
  const [dialog, setDialog] = useState<
    "setup" | "password" | "disable" | "recovery" | null
  >(null);
  const security = useResource<Security>("/account/security", revision);
  const sessions = useResource<Page<BrowserSession>>(
    `/account/sessions?offset=${page * 15}`,
    revision,
  );
  const data = security.data;
  return (
    <>
      <Heading
        title="My security"
        description="Protect your account and manage your browser sessions."
      />
      <Alert>{security.error || sessions.error}</Alert>
      {!data ? (
        <Loading />
      ) : (
        <>
          <div className="settings-grid">
            <section className="panel account-card">
              <div className="panel-heading">
                <div>
                  <h2>Two-factor authentication</h2>
                  <p>Add an authenticator app to your password.</p>
                </div>
                <Badge tone={data.mfa_enabled ? "green" : "neutral"}>
                  {data.mfa_enabled ? "Enabled" : "Not enabled"}
                </Badge>
              </div>
              <div className="account-card-body">
                <p>
                  {data.mfa_enabled
                    ? `${data.recovery_codes_remaining} unused recovery codes remain. Keep them private.`
                    : "When enabled, signing in requires your password and an authenticator or one-use recovery code."}
                </p>
                <div className="account-actions">
                  {data.mfa_enabled ? (
                    <>
                      <button onClick={() => setDialog("recovery")}>
                        Replace recovery codes
                      </button>
                      <button
                        className="danger-text"
                        onClick={() => setDialog("disable")}
                      >
                        Disable MFA
                      </button>
                    </>
                  ) : (
                    <button
                      className="primary"
                      disabled={!data.mfa_available}
                      onClick={() => setDialog("setup")}
                    >
                      <Icon name="shield" size={16} />
                      Set up MFA
                    </button>
                  )}
                </div>
                {!data.mfa_available && (
                  <small>
                    The deployment needs an MFA encryption key before enrollment
                    is available.
                  </small>
                )}
              </div>
            </section>
            <section className="panel account-card">
              <div className="panel-heading">
                <div>
                  <h2>Password & identity</h2>
                  <p>
                    {data.username} · {data.email}
                  </p>
                </div>
                <Icon name="lock" />
              </div>
              <div className="account-card-body">
                <p>
                  Changing your password rotates your current session token and
                  revokes other browser sessions.
                </p>
                <div className="account-actions">
                  <button onClick={() => setDialog("password")}>
                    Change password
                  </button>
                </div>
              </div>
            </section>
          </div>
          <section className="panel account-sessions">
            <div className="panel-heading">
              <div>
                <h2>Your browser sessions</h2>
                <p>
                  Revoked sessions and their terminals lose access within about
                  five seconds.
                </p>
              </div>
              <button
                onClick={() =>
                  confirm({
                    title: "Sign out other browser sessions?",
                    description:
                      "All your other browser sessions will be revoked. This browser stays signed in.",
                    label: "Sign out other sessions",
                    path: "/account/sessions/revoke-others",
                    method: "POST",
                    message: "Other browser sessions revoked.",
                  })
                }
              >
                Sign out other sessions
              </button>
            </div>
            {sessions.loading && !sessions.data ? (
              <Loading />
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Browser</th>
                      <th>Source</th>
                      <th>Last activity</th>
                      <th>Expires</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sessions.data?.items.map((session) => (
                      <tr key={session.id}>
                        <td>
                          <strong>
                            {session.current
                              ? "This browser"
                              : "Browser session"}
                          </strong>
                          <small className="session-agent">
                            {session.user_agent || "Unknown client"}
                          </small>
                        </td>
                        <td>
                          <code>{session.ip}</code>
                        </td>
                        <td>{time(session.last_seen_at)}</td>
                        <td>{time(session.expires_at)}</td>
                        <td>
                          {session.current ? (
                            <Badge tone="green">Current</Badge>
                          ) : (
                            <button
                              className="danger-text"
                              onClick={() =>
                                confirm({
                                  title: "Revoke this session?",
                                  description:
                                    "This browser and its terminals will lose access.",
                                  label: "Revoke session",
                                  path: `/account/sessions/${session.id}`,
                                  method: "DELETE",
                                  message: "Browser session revoked.",
                                })
                              }
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <Pager
              total={sessions.data?.total ?? 0}
              page={page}
              setPage={setPage}
            />
          </section>
        </>
      )}
      {dialog === "setup" && (
        <MFASetup saved={saved} close={() => setDialog(null)} />
      )}
      {dialog && dialog !== "setup" && (
        <SecurityAction
          action={dialog}
          enabled={!!data?.mfa_enabled}
          saved={saved}
          close={() => setDialog(null)}
        />
      )}
    </>
  );
}
