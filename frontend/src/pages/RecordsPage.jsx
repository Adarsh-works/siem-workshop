import React, { useEffect, useState } from "react";
import { apiRequest } from "../api/client";
import ConfirmDialog from "../components/ConfirmDialog";
import Layout from "../components/Layout";

const CATEGORIES = ["hr", "finance", "it_asset", "procurement", "operations", "compliance"];
const STATUSES = ["draft", "pending", "approved", "archived"];

const EMPTY_FORM = {
  reference_code: "",
  title: "",
  category: "operations",
  status: "pending",
  record_date: "",
  amount: "",
  employee_id: "",
  notes: "",
};

export default function RecordsPage() {
  const [items, setItems] = useState([]);
  const [employees, setEmployees] = useState([]);
  const [total, setTotal] = useState(0);
  const [q, setQ] = useState("");
  const [category, setCategory] = useState("");
  const [status, setStatus] = useState("");
  const [startDate, setStartDate] = useState("");
  const [form, setForm] = useState(EMPTY_FORM);
  const [editingId, setEditingId] = useState(null);
  const [showForm, setShowForm] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);

  async function loadRecords(params = { q, category, status, startDate }) {
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.category) qs.set("category", params.category);
    if (params.status) qs.set("status", params.status);
    if (params.startDate) qs.set("start_date", params.startDate);
    const data = await apiRequest(`/api/v1/records?${qs.toString()}`);
    setItems(data.items);
    setTotal(data.total);
  }

  useEffect(() => {
    loadRecords().catch((err) => setFeedback({ type: "danger", text: err.message }));
    apiRequest("/api/v1/employees?per_page=100")
      .then((d) => setEmployees(d.items))
      .catch(() => {});
  }, []);

  function startCreate() {
    setEditingId(null);
    setForm(EMPTY_FORM);
    setShowForm(true);
  }

  function startEdit(rec) {
    setEditingId(rec.id);
    setForm({
      reference_code: rec.reference_code,
      title: rec.title,
      category: rec.category,
      status: rec.status,
      record_date: rec.record_date || "",
      amount: rec.amount == null ? "" : String(rec.amount),
      employee_id: rec.employee_id == null ? "" : String(rec.employee_id),
      notes: rec.notes,
    });
    setShowForm(true);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setFeedback(null);
    try {
      if (editingId) {
        await apiRequest(`/api/v1/records/${editingId}`, { method: "PUT", body: form });
        setFeedback({ type: "success", text: `Record ${form.reference_code} updated.` });
      } else {
        await apiRequest("/api/v1/records", { method: "POST", body: form });
        setFeedback({ type: "success", text: `Record ${form.reference_code} created.` });
      }
      setShowForm(false);
      setEditingId(null);
      await loadRecords();
    } catch (err) {
      setFeedback({ type: "danger", text: err.message });
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    try {
      await apiRequest(`/api/v1/records/${deleteTarget.id}`, { method: "DELETE" });
      setFeedback({ type: "info", text: `Record ${deleteTarget.reference_code} deleted.` });
      setDeleteTarget(null);
      await loadRecords();
    } catch (err) {
      setFeedback({ type: "danger", text: err.message });
      setDeleteTarget(null);
    }
  }

  return (
    <Layout title="Company Records">
      <div className="d-flex justify-content-between align-items-center mb-3">
        <p className="small text-secondary mb-0">Track operational, HR, finance, procurement, IT asset, and compliance records.</p>
        <button type="button" className="btn btn-primary btn-sm" onClick={startCreate}>
          New Record
        </button>
      </div>

      {feedback && <div className={`alert alert-${feedback.type}`}>{feedback.text}</div>}

      {showForm && (
        <section className="portal-card p-4 mb-4">
          <h2 className="h6 mb-3">{editingId ? "Edit Record" : "Create Record"}</h2>
          <form onSubmit={handleSubmit}>
            <div className="row g-3 mb-3">
              <div className="col-md-3">
                <label htmlFor="rec-code" className="form-label">Reference Code</label>
                <input
                  id="rec-code"
                  type="text"
                  className="form-control"
                  value={form.reference_code}
                  onChange={(e) => setForm({ ...form, reference_code: e.target.value })}
                  placeholder="REC-2026-001"
                  required
                />
              </div>
              <div className="col-md-5">
                <label htmlFor="rec-title" className="form-label">Title</label>
                <input
                  id="rec-title"
                  type="text"
                  className="form-control"
                  value={form.title}
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                  required
                />
              </div>
              <div className="col-md-2">
                <label htmlFor="rec-cat-e" className="form-label">Category</label>
                <select
                  id="rec-cat-e"
                  className="form-select"
                  value={form.category}
                  onChange={(e) => setForm({ ...form, category: e.target.value })}
                >
                  {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
                </select>
              </div>
              <div className="col-md-2">
                <label htmlFor="rec-st-e" className="form-label">Status</label>
                <select
                  id="rec-st-e"
                  className="form-select"
                  value={form.status}
                  onChange={(e) => setForm({ ...form, status: e.target.value })}
                >
                  {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
              <div className="col-md-3">
                <label htmlFor="rec-date-e" className="form-label">Record Date</label>
                <input
                  id="rec-date-e"
                  type="date"
                  className="form-control"
                  value={form.record_date}
                  onChange={(e) => setForm({ ...form, record_date: e.target.value })}
                />
              </div>
              <div className="col-md-3">
                <label htmlFor="rec-amt-e" className="form-label">Amount (optional)</label>
                <input
                  id="rec-amt-e"
                  type="number"
                  step="0.01"
                  className="form-control"
                  value={form.amount}
                  onChange={(e) => setForm({ ...form, amount: e.target.value })}
                />
              </div>
              <div className="col-md-6">
                <label htmlFor="rec-emp-e" className="form-label">Employee (optional)</label>
                <select
                  id="rec-emp-e"
                  className="form-select"
                  value={form.employee_id}
                  onChange={(e) => setForm({ ...form, employee_id: e.target.value })}
                >
                  <option value="">None</option>
                  {employees.map((emp) => (
                    <option key={emp.id} value={emp.id}>{emp.employee_code} — {emp.full_name}</option>
                  ))}
                </select>
              </div>
              <div className="col-12">
                <label htmlFor="rec-notes-e" className="form-label">Notes</label>
                <textarea
                  id="rec-notes-e"
                  className="form-control"
                  rows={3}
                  value={form.notes}
                  onChange={(e) => setForm({ ...form, notes: e.target.value })}
                  required
                />
              </div>
            </div>
            <div className="d-flex gap-2">
              <button type="submit" className="btn btn-primary">{editingId ? "Save Changes" : "Create Record"}</button>
              <button type="button" className="btn btn-outline-secondary" onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          </form>
        </section>
      )}

      <section className="portal-card p-3 mb-4">
        <search>
          <form onSubmit={(e) => { e.preventDefault(); loadRecords(); }} className="row g-3 align-items-end">
            <div className="col-md-4">
              <label htmlFor="rec-q" className="form-label">Search</label>
              <input id="rec-q" type="search" className="form-control" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Ref code, title, or notes..." />
            </div>
            <div className="col-md-2">
              <label htmlFor="rec-cat" className="form-label">Category</label>
              <select id="rec-cat" className="form-select" value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="">All</option>
                {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </div>
            <div className="col-md-2">
              <label htmlFor="rec-st" className="form-label">Status</label>
              <select id="rec-st" className="form-select" value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">All</option>
                {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </div>
            <div className="col-md-2">
              <label htmlFor="rec-sd" className="form-label">From Date</label>
              <input id="rec-sd" type="date" className="form-control" value={startDate} onChange={(e) => setStartDate(e.target.value)} />
            </div>
            <div className="col-md-2 d-flex gap-2">
              <button type="submit" className="btn btn-primary flex-fill">Filter</button>
              <button
                type="button"
                className="btn btn-outline-secondary"
                onClick={() => {
                  setQ(""); setCategory(""); setStatus(""); setStartDate("");
                  loadRecords({ q: "", category: "", status: "", startDate: "" });
                }}
              >
                Reset
              </button>
            </div>
          </form>
        </search>
      </section>

      <section className="portal-card">
        <div className="portal-card-header">
          <h2 id="rec-table-title" className="h6 mb-0">Operational Records ({total})</h2>
        </div>
        <div tabIndex={0} role="region" aria-labelledby="rec-table-title" className="table-wrapper">
          <table className="table table-hover portal-table">
            <thead>
              <tr><th>Ref Code</th><th>Title</th><th>Category</th><th>Status</th><th>Date</th><th>Owner</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr><td colSpan={7} className="text-center text-secondary py-4">No records found.</td></tr>
              ) : (
                items.map((r) => (
                  <tr key={r.id}>
                    <td className="fw-semibold">{r.reference_code}</td>
                    <td>{r.title}<div className="small text-secondary">{r.notes}</div></td>
                    <td>{r.category}</td>
                    <td><span className="badge text-bg-light border">{r.status}</span></td>
                    <td>{r.record_date || "-"}</td>
                    <td>{r.owner_username || "-"}</td>
                    <td className="text-nowrap">
                      <button type="button" className="btn btn-outline-primary btn-sm me-1" onClick={() => startEdit(r)}>Edit</button>
                      <button type="button" className="btn btn-outline-danger btn-sm" onClick={() => setDeleteTarget(r)}>Delete</button>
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
        title="Delete Record"
        message={deleteTarget ? `Delete record '${deleteTarget.reference_code}'?` : ""}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
      />
    </Layout>
  );
}
