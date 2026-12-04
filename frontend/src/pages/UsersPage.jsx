import React, { useEffect, useState } from "react";
import { apiRequest } from "../api/client";
import ConfirmDialog from "../components/ConfirmDialog";
import Layout from "../components/Layout";
import { useAuth } from "../context/AuthContext";

const ROLES = ["admin", "manager", "staff"];

const EMPTY_FORM = {
  username: "",
  full_name: "",
  email: "",
  role: "staff",
  password: "",
  is_active: true,
  unlock_account: false,
};

export default function UsersPage() {
  const { user: currentUser } = useAuth();
  const [users, setUsers] = useState([]);
  const [total, setTotal] = useState(0);
  const [q, setQ] = useState("");
  const [roleFilter, setRoleFilter] = useState("");
  const [form, setForm] = useState(EMPTY_FORM);
  const [editingId, setEditingId] = useState(null);
  const [showForm, setShowForm] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);

  async function loadUsers(params = { q, roleFilter }) {
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.roleFilter) qs.set("role", params.roleFilter);
    const data = await apiRequest(`/api/v1/users?${qs.toString()}`);
    setUsers(data.items);
    setTotal(data.total);
  }

  useEffect(() => {
    loadUsers().catch((err) => setFeedback({ type: "danger", text: err.message }));
  }, []);

  function startCreate() {
    setEditingId(null);
    setForm(EMPTY_FORM);
    setShowForm(true);
  }

  function startEdit(u) {
    setEditingId(u.id);
    setForm({
      username: u.username,
      full_name: u.full_name,
      email: u.email,
      role: u.role,
      password: "",
      is_active: u.is_active,
      unlock_account: false,
    });
    setShowForm(true);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setFeedback(null);
    try {
      if (editingId) {
        const body = {
          full_name: form.full_name,
          email: form.email,
          role: form.role,
          is_active: form.is_active,
          unlock_account: form.unlock_account,
        };
        if (form.password) body.password = form.password;
        await apiRequest(`/api/v1/users/${editingId}`, { method: "PUT", body });
        setFeedback({ type: "success", text: `User '${form.username}' updated.` });
      } else {
        await apiRequest("/api/v1/users", { method: "POST", body: form });
        setFeedback({ type: "success", text: `User '${form.username}' created.` });
      }
      setShowForm(false);
      setEditingId(null);
      await loadUsers();
    } catch (err) {
      setFeedback({ type: "danger", text: err.message });
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    try {
      await apiRequest(`/api/v1/users/${deleteTarget.id}`, { method: "DELETE" });
      setFeedback({ type: "info", text: `User '${deleteTarget.username}' deleted.` });
      setDeleteTarget(null);
      await loadUsers();
    } catch (err) {
      setFeedback({ type: "danger", text: err.message });
      setDeleteTarget(null);
    }
  }

  return (
    <Layout title="User Management">
      <div className="d-flex justify-content-between align-items-center mb-3">
        <p className="small text-secondary mb-0">Manage portal accounts, roles, and account lockouts (Administrator only).</p>
        <button type="button" className="btn btn-primary btn-sm" onClick={startCreate}>Create User</button>
      </div>

      {feedback && <div className={`alert alert-${feedback.type}`}>{feedback.text}</div>}

      {showForm && (
        <section className="portal-card p-4 mb-4">
          <h2 className="h6 mb-3">{editingId ? `Edit User: ${form.username}` : "Create User"}</h2>
          <form onSubmit={handleSubmit}>
            <div className="row g-3 mb-3">
              <div className="col-md-3">
                <label htmlFor="u-username" className="form-label">Username</label>
                <input
                  id="u-username"
                  type="text"
                  className="form-control"
                  value={form.username}
                  disabled={Boolean(editingId)}
                  onChange={(e) => setForm({ ...form, username: e.target.value })}
                  required={!editingId}
                />
              </div>
              <div className="col-md-4">
                <label htmlFor="u-name" className="form-label">Full Name</label>
                <input
                  id="u-name"
                  type="text"
                  className="form-control"
                  value={form.full_name}
                  onChange={(e) => setForm({ ...form, full_name: e.target.value })}
                  required
                />
              </div>
              <div className="col-md-5">
                <label htmlFor="u-email" className="form-label">Email</label>
                <input
                  id="u-email"
                  type="email"
                  className="form-control"
                  value={form.email}
                  onChange={(e) => setForm({ ...form, email: e.target.value })}
                  required
                />
              </div>
              <div className="col-md-3">
                <label htmlFor="u-role-e" className="form-label">Role</label>
                <select id="u-role-e" className="form-select" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                  {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                </select>
              </div>
              <div className="col-md-4">
                <label htmlFor="u-pw" className="form-label">{editingId ? "Reset Password (optional)" : "Initial Password"}</label>
                <input
                  id="u-pw"
                  type="password"
                  className="form-control"
                  minLength={8}
                  value={form.password}
                  onChange={(e) => setForm({ ...form, password: e.target.value })}
                  required={!editingId}
                />
              </div>
              <div className="col-md-5 d-flex align-items-end gap-4 pb-2">
                <div className="form-check">
                  <input id="u-active" type="checkbox" className="form-check-input" checked={form.is_active} onChange={(e) => setForm({ ...form, is_active: e.target.checked })} />
                  <label htmlFor="u-active" className="form-check-label">Account active</label>
                </div>
                {editingId && (
                  <div className="form-check">
                    <input id="u-unlock" type="checkbox" className="form-check-input" checked={form.unlock_account} onChange={(e) => setForm({ ...form, unlock_account: e.target.checked })} />
                    <label htmlFor="u-unlock" className="form-check-label">Unlock account</label>
                  </div>
                )}
              </div>
            </div>
            <div className="d-flex gap-2">
              <button type="submit" className="btn btn-primary">{editingId ? "Save Changes" : "Create User"}</button>
              <button type="button" className="btn btn-outline-secondary" onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          </form>
        </section>
      )}

      <section className="portal-card p-3 mb-4">
        <search>
          <form onSubmit={(e) => { e.preventDefault(); loadUsers(); }} className="row g-3 align-items-end">
            <div className="col-md-6">
              <label htmlFor="u-q" className="form-label">Search users</label>
              <input id="u-q" type="search" className="form-control" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Username, email, or full name..." />
            </div>
            <div className="col-md-3">
              <label htmlFor="u-role-f" className="form-label">Role</label>
              <select id="u-role-f" className="form-select" value={roleFilter} onChange={(e) => setRoleFilter(e.target.value)}>
                <option value="">All Roles</option>
                {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
            </div>
            <div className="col-md-3 d-flex gap-2">
              <button type="submit" className="btn btn-primary flex-fill">Search</button>
              <button type="button" className="btn btn-outline-secondary" onClick={() => { setQ(""); setRoleFilter(""); loadUsers({ q: "", roleFilter: "" }); }}>Reset</button>
            </div>
          </form>
        </search>
      </section>

      <section className="portal-card">
        <div className="portal-card-header">
          <h2 id="users-table-title" className="h6 mb-0">Portal Users ({total})</h2>
        </div>
        <div tabIndex={0} role="region" aria-labelledby="users-table-title" className="table-wrapper">
          <table className="table table-hover portal-table">
            <thead>
              <tr><th>Username</th><th>Full Name</th><th>Email</th><th>Role</th><th>Status</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {users.length === 0 ? (
                <tr><td colSpan={6} className="text-center text-secondary py-4">No users found.</td></tr>
              ) : (
                users.map((u) => (
                  <tr key={u.id}>
                    <td className="fw-semibold">{u.username}</td>
                    <td>{u.full_name}</td>
                    <td>{u.email}</td>
                    <td><span className="badge text-bg-light border">{u.role}</span></td>
                    <td>
                      {u.is_locked ? (
                        <span className="badge text-bg-danger">Locked</span>
                      ) : u.is_active ? (
                        <span className="badge text-bg-success">Active</span>
                      ) : (
                        <span className="badge text-bg-secondary">Inactive</span>
                      )}
                    </td>
                    <td className="text-nowrap">
                      <button type="button" className="btn btn-outline-primary btn-sm me-1" onClick={() => startEdit(u)}>Edit</button>
                      {u.id !== currentUser?.id && (
                        <button type="button" className="btn btn-outline-danger btn-sm" onClick={() => setDeleteTarget(u)}>Delete</button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete User"
        message={deleteTarget ? `Delete user '${deleteTarget.username}'?` : ""}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
      />
    </Layout>
  );
}
