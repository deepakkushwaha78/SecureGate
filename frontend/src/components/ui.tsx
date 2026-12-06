import { useEffect, useId, useRef } from "react";
import type { ReactNode } from "react";

const paths: Record<string, ReactNode> = {
  desktop: <><rect x="2" y="3" width="20" height="14" rx="2" /><path d="M8 21h8M12 17v4" /></>,
  shield: (
    <>
      <path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z" />
      <path d="m8.5 12 2.5 2.5 4.5-5" />
    </>
  ),
  overview: (
    <>
      <rect x="3" y="3" width="7" height="7" rx="1.5" />
      <rect x="14" y="3" width="7" height="7" rx="1.5" />
      <rect x="3" y="14" width="7" height="7" rx="1.5" />
      <rect x="14" y="14" width="7" height="7" rx="1.5" />
    </>
  ),
  machines: (
    <>
      <rect x="3" y="3" width="18" height="7" rx="2" />
      <rect x="3" y="14" width="18" height="7" rx="2" />
      <path d="M7 6.5h.01M7 17.5h.01M12 6.5h5M12 17.5h5" />
    </>
  ),
  users: (
    <>
      <circle cx="9" cy="8" r="3" />
      <path d="M3 21v-2a6 6 0 0 1 12 0v2M16 5a3 3 0 0 1 0 6M21 21v-2a6 6 0 0 0-4-5.65" />
    </>
  ),
  access: (
    <>
      <circle cx="8" cy="8" r="4" />
      <path d="m11 11 10 10M16 16l3-3M19 19l3-3" />
    </>
  ),
  sessions: (
    <>
      <rect x="3" y="4" width="18" height="15" rx="2" />
      <path d="m7 9 3 3-3 3M13 15h4" />
    </>
  ),
  audit: (
    <>
      <path d="M8 3H5a2 2 0 0 0-2 2v15a1 1 0 0 0 1 1h16a1 1 0 0 0 1-1V5a2 2 0 0 0-2-2h-3" />
      <rect x="8" y="2" width="8" height="4" rx="1" />
      <path d="M7 11h10M7 16h7" />
    </>
  ),
  settings: (
    <>
      <path d="m10 3-.7 2.2-2.2 1L5 5.7 3 9l1.6 1.7v2.6L3 15l2 3.3 2.1-.5 2.2 1L10 21h4l.7-2.2 2.2-1 2.1.5 2-3.3-1.6-1.7v-2.6L21 9l-2-3.3-2.1.5-2.2-1L14 3Z" />
      <circle cx="12" cy="12" r="3" />
    </>
  ),
  search: (
    <>
      <circle cx="10.5" cy="10.5" r="6.5" />
      <path d="m16 16 5 5" />
    </>
  ),
  plus: <path d="M12 5v14M5 12h14" />,
  arrow: <path d="M5 12h14m-6-6 6 6-6 6" />,
  chevron: <path d="m9 6 6 6-6 6" />,
  close: <path d="m6 6 12 12M6 18 18 6" />,
  check: <path d="m5 12 4 4L19 6" />,
  refresh: (
    <>
      <path d="M20 7v5h-5M4 17v-5h5" />
      <path d="M6.3 7a7 7 0 0 1 11.5-1L20 9M4 15l2.2 3A7 7 0 0 0 18 17" />
    </>
  ),
  logout: (
    <>
      <path d="M9 4H4v16h5M13 12h8m-4-4 4 4-4 4" />
    </>
  ),
  lock: (
    <>
      <rect x="5" y="10" width="14" height="11" rx="2" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3" />
    </>
  ),
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v6M12 7h.01" />
    </>
  ),
  clock: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </>
  ),
  download: (
    <>
      <path d="M12 3v12m-4-4 4 4 4-4M4 16v5h16v-5" />
    </>
  ),
  edit: (
    <>
      <path d="m15 4 5 5M4 20l5-1L21 7a2 2 0 0 0-5-5L4 14Z" />
    </>
  ),
  menu: <path d="M4 6h16M4 12h16M4 18h16" />,
  help: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M9 9a3 3 0 1 1 4 3c-1 .4-1 1-1 2M12 17h.01" />
    </>
  ),
};
export function Icon({ name, size = 18 }: { name: string; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {paths[name] || paths.machines}
    </svg>
  );
}
export function Badge({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: string;
}) {
  return (
    <span className={`badge badge-${tone}`}>
      <span className="status-dot" />
      {children}
    </span>
  );
}
export function Alert({ children }: { children?: ReactNode }) {
  return children ? (
    <div className="alert" role="alert">
      <Icon name="info" />
      <span>{children}</span>
    </div>
  ) : null;
}
export function Empty({
  title,
  children,
  action,
}: {
  title: string;
  children: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="empty">
      <span className="empty-icon">
        <Icon name="machines" size={26} />
      </span>
      <h3>{title}</h3>
      <p>{children}</p>
      {action}
    </div>
  );
}
export function Loading() {
  return (
    <div className="loading-state" role="status">
      <span className="spinner" />
      Loading workspace…
    </div>
  );
}
export function Pager({
  total,
  page,
  setPage,
  size = 15,
}: {
  total: number;
  page: number;
  setPage: (page: number) => void;
  size?: number;
}) {
  return (
    <div className="pager">
      <span>
        {total
          ? `${page * size + 1}–${Math.min((page + 1) * size, total)} of ${total}`
          : "0 results"}
      </span>
      <div>
        <button disabled={page === 0} onClick={() => setPage(page - 1)}>
          Previous
        </button>
        <button
          disabled={(page + 1) * size >= total}
          onClick={() => setPage(page + 1)}
        >
          Next <Icon name="chevron" size={14} />
        </button>
      </div>
    </div>
  );
}
export function Search({
  value,
  onChange,
  placeholder,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
}) {
  return (
    <div className="search">
      <Icon name="search" />
      <input
        aria-label={placeholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
      />
      {value && (
        <button
          className="icon-button"
          aria-label="Clear search"
          onClick={() => onChange("")}
        >
          <Icon name="close" size={14} />
        </button>
      )}
    </div>
  );
}
export function Modal({
  title,
  description,
  close,
  children,
  wide = false,
  busy = false,
}: {
  title: string;
  description?: string;
  close: () => void;
  children: ReactNode;
  wide?: boolean;
  busy?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const closeRef = useRef(close);
  closeRef.current = close;
  const busyRef = useRef(busy);
  busyRef.current = busy;
  useEffect(() => {
    const dialog = ref.current!;
    const previous = document.activeElement as HTMLElement | null;
    dialog.showModal();
    const cancel = (event: Event) => {
      event.preventDefault();
      if (!busyRef.current) closeRef.current();
    };
    dialog.addEventListener("cancel", cancel);
    return () => {
      dialog.removeEventListener("cancel", cancel);
      dialog.close();
      previous?.focus();
    };
  }, []);
  return (
    <dialog
      ref={ref}
      className={`modal ${wide ? "modal-wide" : ""}`}
      aria-labelledby={titleId}
    >
      <div className="modal-heading">
        <div>
          <h2 id={titleId}>{title}</h2>
          {description && <p>{description}</p>}
        </div>
        <button
          className="icon-button"
          aria-label="Close dialog"
          disabled={busy}
          onClick={close}
        >
          <Icon name="close" />
        </button>
      </div>
      {children}
    </dialog>
  );
}
export function time(value: string | null | undefined) {
  return value
    ? new Date(value).toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      })
    : "—";
}
const eventLabels: Record<string, string> = {
  "recording.start": "Session recording started",
  "recording.finish": "Session recording saved",
  "recording.view": "Session recording viewed",
  "recording.download": "Session recording exported",
  "recording.delete": "Session recording deleted",
  "recording.retention": "Expired recordings removed",

  "group.create": "Group created",
  "group.update": "Group updated",
  "group.member.add": "Group member added",
  "group.member.remove": "Group member removed",
  "group.machine.grant": "Group machine access granted",
  "group.machine.revoke": "Group machine access revoked",
  "group.environment.grant": "Group environment access granted",
  "group.environment.revoke": "Group environment access revoked",
  "mfa.setup": "Authenticator setup started",
  "mfa.enable": "MFA enabled",
  "mfa.disable": "MFA disabled",
  "mfa.confirm": "Authenticator enrollment checked",
  "mfa.recovery.regenerate": "Recovery codes replaced",
  "account.password.change": "Password changed",
  "account.sessions.revoke": "Other browser sessions revoked",
  "account.session.revoke": "Browser session revoked",
  "account.reauth": "Account security verification",

  "auth.login": "Workspace sign-in",
  "auth.logout": "Workspace sign-out",
  "terminal.start": "Terminal session started",
  "terminal.end": "Terminal session ended",
  "terminal.denied": "Terminal access denied",
  "terminal.ticket": "Connection ticket requested",
  "terminal.terminate": "Terminal session terminated",
  "vm.create": "Machine registered",
  "vm.update": "Machine updated",
  "vm.disable": "Machine disabled",
  "user.create": "User account created",
  "user.enable": "User account enabled",
  "user.disable": "User account disabled",
  "access.grant": "Machine access granted",
  "access.revoke": "Machine access revoked",
};
export function actionName(action: string) {
  return (
    eventLabels[action] || action.split(".").join(" · ").replaceAll("_", " ")
  );
}
