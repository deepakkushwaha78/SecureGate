import { useState, type FormEvent } from "react";
import { api, type Page, type User, type VM } from "../api";
import { useResource, useSearch } from "../hooks";
import {
  Alert,
  Badge,
  Empty,
  Icon,
  Loading,
  Modal,
  Pager,
  Search,
} from "../components/ui";
import { Heading, type Confirm } from "./Pages";

type Group = {
  id: number;
  name: string;
  description: string;
  is_active: boolean;
  members: number;
  machines: number;
  environments: number;
};
type Details = Omit<Group, "members" | "machines" | "environments"> & {
  members: User[];
  machines: VM[];
  environments: string[];
};
type Props = {
  revision: number;
  saved: (message: string) => void;
  confirm: (action: Confirm) => void;
};

function GroupForm({
  group,
  close,
  saved,
}: {
  group?: Group;
  close: () => void;
  saved: Props["saved"];
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    try {
      await api(group ? `/admin/groups/${group.id}` : "/admin/groups", {
        method: group ? "PUT" : "POST",
        body: JSON.stringify({
          name: data.get("name"),
          description: data.get("description"),
          is_active: group ? data.get("is_active") === "on" : true,
        }),
      });
      saved(
        group
          ? "Group updated."
          : "Group created. Add members and grant machine or environment access.",
      );
      close();
    } catch (error) {
      setError((error as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal
      busy={busy}
      close={close}
      title={group ? "Edit group" : "Create group"}
      description="Manage a team’s infrastructure access together."
    >
      <form onSubmit={submit}>
        <div className="modal-body">
          <Alert>{error}</Alert>
          <label>
            Group name
            <input
              autoFocus
              name="name"
              required
              maxLength={64}
              defaultValue={group?.name}
              placeholder="Production operations"
            />
          </label>
          <label>
            Description
            <textarea
              name="description"
              rows={3}
              maxLength={512}
              defaultValue={group?.description}
              placeholder="Who belongs to this group and what access do they need?"
            />
          </label>
          {group && (
            <>
              <label className="checkbox-label">
                <input
                  name="is_active"
                  type="checkbox"
                  defaultChecked={group.is_active}
                />
                <span>Group enabled</span>
              </label>
              <div className="notice">
                <Icon name="info" />
                <span>
                  Disabling a group removes its inherited access. Other groups
                  and direct assignments still apply.
                </span>
              </div>
            </>
          )}
        </div>
        <div className="modal-footer">
          <button type="button" disabled={busy} onClick={close}>
            Cancel
          </button>
          <button className="primary" disabled={busy}>
            {busy ? "Saving…" : group ? "Save group" : "Create group"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function GroupDetails({
  group,
  revision,
  close,
  saved,
  confirm,
}: Props & { group: Group; close: () => void }) {
  const [tab, setTab] = useState("members");
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const detail = useResource<Details>(`/admin/groups/${group.id}`, revision);
  const users = useResource<Page<User>>(
    tab === "members"
      ? `/admin/users?limit=50&q=${encodeURIComponent(query)}`
      : null,
    revision,
  );
  const machines = useResource<Page<VM>>(
    tab === "machines"
      ? `/admin/vms?limit=50&status=active&q=${encodeURIComponent(query)}`
      : null,
    revision,
  );
  const environments = useResource<string[]>("/admin/environments", revision);
  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const value = String(new FormData(form).get("target") || "");
    setBusy(true);
    setError("");
    try {
      const path =
        tab === "environments"
          ? `/admin/groups/${group.id}/environments`
          : `/admin/groups/${group.id}/${tab}/${value}`;
      await api(path, {
        method: "PUT",
        ...(tab === "environments"
          ? { body: JSON.stringify({ environment: value }) }
          : {}),
      });
      form.reset();
      saved(tab === "members" ? "Member added." : "Group access granted.");
    } catch (error) {
      setError((error as Error).message);
    } finally {
      setBusy(false);
    }
  }
  function remove(path: string, description: string, body?: unknown) {
    confirm({
      title: "Remove group access?",
      description:
        description + " Other direct or group permissions still apply.",
      label: "Remove",
      path,
      method: "DELETE",
      body,
      message: "Group permissions updated.",
    });
  }
  const data = detail.data;
  return (
    <Modal
      wide
      busy={busy}
      close={close}
      title={group.name}
      description={
        group.description ||
        "Members inherit this group’s machine and environment permissions."
      }
    >
      <div className="modal-body group-details">
        <Alert>{error || detail.error || users.error || machines.error}</Alert>
        {data && !data.is_active && (
          <div className="notice">
            This group is disabled. Its grants are not currently applied.
          </div>
        )}
        <div
          className="environment-tabs group-tabs"
          role="group"
          aria-label="Group settings"
        >
          {["members", "machines", "environments"].map((name) => (
            <button
              key={name}
              className={tab === name ? "selected" : ""}
              onClick={() => {
                setTab(name);
                setQuery("");
              }}
            >
              {name}
            </button>
          ))}
        </div>
        {tab === "environments" && (
          <div className="notice">
            <Icon name="shield" />
            <span>
              An environment grant covers every current and future machine with
              that exact environment label. Revoking it is checked on active
              terminals within about five seconds.
            </span>
          </div>
        )}
        {tab !== "environments" && (
          <label>
            Search available {tab}
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={
                tab === "members" ? "Username or email" : "Machine name or IP"
              }
            />
          </label>
        )}
        <form onSubmit={add} className="group-add">
          <label>
            {tab === "members"
              ? "User"
              : tab === "machines"
                ? "Machine"
                : "Environment"}
            <select required name="target" defaultValue="">
              <option value="">
                Select{" "}
                {tab === "members"
                  ? "a user"
                  : tab === "machines"
                    ? "a machine"
                    : "an environment"}
              </option>
              {tab === "members" &&
                users.data?.items
                  .filter(
                    (user) =>
                      user.is_active &&
                      user.role !== "admin" &&
                      !data?.members.some((member) => member.id === user.id),
                  )
                  .map((user) => (
                    <option key={user.id} value={user.id}>
                      {user.username} · {user.email}
                    </option>
                  ))}
              {tab === "machines" &&
                machines.data?.items
                  .filter(
                    (vm) =>
                      !data?.machines.some((machine) => machine.id === vm.id),
                  )
                  .map((vm) => (
                    <option key={vm.id} value={vm.id}>
                      {vm.hostname} · {vm.environment}
                    </option>
                  ))}
              {tab === "environments" &&
                environments.data
                  ?.filter((env) => !data?.environments.includes(env))
                  .map((env) => <option key={env}>{env}</option>)}
            </select>
          </label>
          <button className="primary" disabled={busy || detail.loading}>
            {busy
              ? "Adding…"
              : tab === "members"
                ? "Add member"
                : "Grant access"}
          </button>
        </form>
        {detail.loading && !data ? (
          <Loading />
        ) : (
          <div className="group-items">
            {tab === "members" &&
              (data?.members.length ? (
                data.members.map((member) => (
                  <div key={member.id}>
                    <span>
                      <strong>{member.username}</strong>
                      <small>
                        {member.email} ·{" "}
                        {member.is_active ? "Active" : "Disabled"}
                      </small>
                    </span>
                    <button
                      className="danger-text"
                      onClick={() =>
                        remove(
                          `/admin/groups/${group.id}/members/${member.id}`,
                          `${member.username} will lose permissions inherited from this group.`,
                        )
                      }
                    >
                      Remove
                    </button>
                  </div>
                ))
              ) : (
                <Empty title="No members yet">
                  Add users to apply this group’s permissions.
                </Empty>
              ))}
            {tab === "machines" &&
              (data?.machines.length ? (
                data.machines.map((vm) => (
                  <div key={vm.id}>
                    <span>
                      <strong>{vm.hostname}</strong>
                      <small>
                        {vm.environment} ·{" "}
                        {vm.is_active ? "Enabled" : "Disabled"}
                      </small>
                    </span>
                    <button
                      className="danger-text"
                      onClick={() =>
                        remove(
                          `/admin/groups/${group.id}/machines/${vm.id}`,
                          `Members will lose this group’s grant to ${vm.hostname}.`,
                        )
                      }
                    >
                      Revoke
                    </button>
                  </div>
                ))
              ) : (
                <Empty title="No machine grants">
                  Grant individual machines, or use an environment grant.
                </Empty>
              ))}
            {tab === "environments" &&
              (data?.environments.length ? (
                data.environments.map((env) => (
                  <div key={env}>
                    <span>
                      <strong>{env}</strong>
                      <small>
                        All current and future machines in this environment
                      </small>
                    </span>
                    <button
                      className="danger-text"
                      onClick={() =>
                        remove(
                          `/admin/groups/${group.id}/environments`,
                          `Members will lose this group’s access to the ${env} environment.`,
                          { environment: env },
                        )
                      }
                    >
                      Revoke
                    </button>
                  </div>
                ))
              ) : (
                <Empty title="No environment grants">
                  An environment grant can cover multiple machines at once.
                </Empty>
              ))}
          </div>
        )}
      </div>
      <div className="modal-footer">
        <span>Access combines direct assignments and all enabled groups.</span>
        <button onClick={close}>Done</button>
      </div>
    </Modal>
  );
}

export function GroupsPage({ revision, saved, confirm }: Props) {
  const search = useSearch();
  const [page, setPage] = useState(0);
  const [form, setForm] = useState<Group | "new" | null>(null);
  const [selected, setSelected] = useState<Group | null>(null);
  const { data, error, loading } = useResource<Page<Group>>(
    `/admin/groups?offset=${page * 15}&q=${encodeURIComponent(search.query)}`,
    revision,
  );
  return (
    <>
      <Heading
        title="Groups"
        description="Manage team membership and shared access across environments."
      >
        <button className="primary" onClick={() => setForm("new")}>
          <Icon name="plus" size={16} />
          Create group
        </button>
      </Heading>
      <div className="notice page-notice">
        <Icon name="access" />
        <span>
          Members inherit machine and environment grants from enabled groups. A
          user keeps access while any direct assignment or enabled group grants
          it.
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
            placeholder="Search groups…"
          />
          <span className="toolbar-count">{data?.total ?? 0} groups</span>
        </div>
        <Alert>{error}</Alert>
        {loading && !data ? (
          <Loading />
        ) : data?.items.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Group</th>
                  <th>Members</th>
                  <th>Machine grants</th>
                  <th>Environments</th>
                  <th>Status</th>
                  <th className="right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((group) => (
                  <tr key={group.id}>
                    <td>
                      <strong>{group.name}</strong>
                      <small className="subline">
                        {group.description || "No description"}
                      </small>
                    </td>
                    <td>{group.members}</td>
                    <td>{group.machines}</td>
                    <td>{group.environments}</td>
                    <td>
                      <Badge tone={group.is_active ? "green" : "neutral"}>
                        {group.is_active ? "Enabled" : "Disabled"}
                      </Badge>
                    </td>
                    <td>
                      <div className="row-actions">
                        <button onClick={() => setForm(group)}>Edit</button>
                        <button
                          className="connect-button"
                          onClick={() => setSelected(group)}
                        >
                          Manage access
                          <Icon name="arrow" size={14} />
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
            title="No groups found"
            action={
              <button onClick={() => setForm("new")}>Create group</button>
            }
          >
            Create a group, add teammates, then grant machines or entire
            environments.
          </Empty>
        )}
        <Pager total={data?.total ?? 0} page={page} setPage={setPage} />
      </section>
      {form && (
        <GroupForm
          group={form === "new" ? undefined : form}
          close={() => setForm(null)}
          saved={saved}
        />
      )}
      {selected && (
        <GroupDetails
          group={selected}
          revision={revision}
          saved={saved}
          confirm={confirm}
          close={() => setSelected(null)}
        />
      )}
    </>
  );
}
