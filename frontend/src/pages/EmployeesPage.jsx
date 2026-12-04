import React, { useEffect, useState } from "react";
import { apiRequest } from "../api/client";
import ConfirmDialog from "../components/ConfirmDialog";
import Layout from "../components/Layout";

const DEPARTMENTS = ["Engineering", "Operations", "Finance", "Human Resources", "IT", "Sales", "Legal"];
const STATUSES = ["active", "on_leave", "terminated"];

const EMPTY_FORM = {
  employee_code: "",
  full_name: "",
  email: "",
  department: "Engineering",
  job_title: "",
  employment_status: "active",
  phone: "",
  hire_date: "",
};

export default function EmployeesPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [q, setQ] = useState("");
  const [department, setDepartment] = useState("");
  const [status, setStatus] = useState("");
  const [form, setForm] = useState(EMPTY_FORM);
  const [editingId, setEditingId] = useState(null);
  const [showForm, setShowForm] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);

  async function loadEmployees(params = { q, department, status }) {
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.department) qs.set("department", params.department);
    if (params.status) qs.set("status", params.status);
    const data = await apiRequest(`/api/v1/employees?${qs.toString()}`);
    setItems(data.items);
    setTotal(data.total);
  }

  useEffect(() => {
    loadEmployees().catch((err) => setFeedback({ type: "danger", text: err.message }));
  }, []);

  async function handleSearch(e) {
    e.preventDefault();
    try {
      await loadEmployees();
    } catch (err) {
      setFeedback({ type: "danger", text: err.message });
    }
  }

  async function handleReset() {
    setQ("");
    setDepartment("");
    setStatus("");
    await loadEmployees({ q: "", department: "", status: "" });
  }

  function startCreate() {
    setEditingId(null);
    setForm(EMPTY_FORM);
    setShowForm(true);
  }

  function startEdit(emp) {
    setEditingId(emp.id);
    setForm({
      employee_code: emp.employee_code,
      full_name: emp.full_name,
      email: emp.email,
      department: emp.department,
      job_title: emp.job_title,
      employment_status: emp.employment_status,
      phone: emp.phone || "",
      hire_date: emp.hire_date || "",
    });
    setShowForm(true);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setFeedback(null);
    try {
      if (editingId) {
        await apiRequest(`/api/v1/employees/${editingId}`, { method: "PUT", body: form });
        setFeedback({ type: "success", text: `Employee ${form.employee_code} updated.` });
      } else {
        await apiRequest("/api/v1/employees", { method: "POST", body: form });
        setFeedback({ type: "success", text: `Employee ${form.employee_code} added.` });
      }
      setShowForm(false);
      setEditingId(null);
      await loadEmployees();
    } catch (err) {
      setFeedback({ type: "danger", text: err.message });
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    try {
      await apiRequest(`/api/v1/employees/${deleteTarget.id}`, { method: "DELETE" });
      setFeedback({ type: "info", text: `Employee ${deleteTarget.employee_code} deleted.` });
      setDeleteTarget(null);
      await loadEmployees();
    } catch (err) {
      setFeedback({ type: "danger", text: err.message });
      setDeleteTarget(null);
    }
  }

  return (
    <Layout title="Employee Directory">
      <div className="d-flex justify-content-between align-items-center mb-3">
        <p className="small text-secondary mb-0">Add, search, update, and manage company employee profiles.</p>
        <button type="button" className="btn btn-primary btn-sm" onClick={startCreate}>
          Add Employee
        </button>
      </div>

      {feedback && <div className={`alert alert-${feedback.type}`}>{feedback.text}</div>}

      {showForm && (
        <section className="portal-card p-4 mb-4">
          <h2 className="h6 mb-3">{editingId ? "Edit Employee" : "New Employee"}</h2>
          <form onSubmit={handleSubmit}>
            <div className="row g-3 mb-3">
              <div className="col-md-3">
                <label htmlFor="emp-code" className="form-label">Employee Code</label>
                <input
                  id="emp-code"
                  type="text"
                  className="form-control"
                  value={form.employee_code}
                  onChange={(e) => setForm({ ...form, employee_code: e.target.value })}
                  placeholder="EMP-1001"
                  required
                />
              </div>
              <div className="col-md-5">
                <label htmlFor="emp-name" className="form-label">Full Name</label>
                <input
                  id="emp-name"
                  type="text"
                  className="form-control"
                  value={form.full_name}
                  onChange={(e) => setForm({ ...form, full_name: e.target.value })}
                  required
                />
              </div>
              <div className="col-md-4">
                <label htmlFor="emp-email" className="form-label">Work Email</label>
                <input
                  id="emp-email"
                  type="email"
                  className="form-control"
                  value={form.email}
                  onChange={(e) => setForm({ ...form, email: e.target.value })}
                  required
                />
              </div>
              <div className="col-md-3">
                <label htmlFor="emp-dept-edit" className="form-label">Department</label>
                <select
                  id="emp-dept-edit"
                  className="form-select"
                  value={form.department}
                  onChange={(e) => setForm({ ...form, department: e.target.value })}
                >
                  {DEPARTMENTS.map((d) => <option key={d} value={d}>{d}</option>)}
                </select>
              </div>
              <div className="col-md-3">
                <label htmlFor="emp-title" className="form-label">Job Title</label>
                <input
                  id="emp-title"
                  type="text"
                  className="form-control"
                  value={form.job_title}
                  onChange={(e) => setForm({ ...form, job_title: e.target.value })}
                  required
                />
              </div>
              <div className="col-md-2">
                <label htmlFor="emp-st-edit" className="form-label">Status</label>
                <select
                  id="emp-st-edit"
                  className="form-select"
                  value={form.employment_status}
                  onChange={(e) => setForm({ ...form, employment_status: e.target.value })}
                >
                  {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
              <div className="col-md-2">
                <label htmlFor="emp-phone" className="form-label">Phone</label>
                <input
                  id="emp-phone"
                  type="tel"
                  className="form-control"
                  value={form.phone}
                  onChange={(e) => setForm({ ...form, phone: e.target.value })}
                />
              </div>
              <div className="col-md-2">
                <label htmlFor="emp-hire" className="form-label">Hire Date</label>
                <input
                  id="emp-hire"
                  type="date"
                  className="form-control"
                  value={form.hire_date}
                  onChange={(e) => setForm({ ...form, hire_date: e.target.value })}
                />
              </div>
            </div>
            <div className="d-flex gap-2">
              <button type="submit" className="btn btn-primary">{editingId ? "Save Changes" : "Add Employee"}</button>
              <button type="button" className="btn btn-outline-secondary" onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          </form>
        </section>
      )}

      <section className="portal-card p-3 mb-4">
        <search>
          <form onSubmit={handleSearch} className="row g-3 align-items-end">
            <div className="col-md-5">
              <label htmlFor="emp-q" className="form-label">Search employees</label>
              <input
                id="emp-q"
                type="search"
                className="form-control"
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="Code, name, email, or job title..."
                spellCheck={false}
              />
            </div>
            <div className="col-md-3">
              <label htmlFor="emp-dept" className="form-label">Department</label>
              <select id="emp-dept" className="form-select" value={department} onChange={(e) => setDepartment(e.target.value)}>
                <option value="">All Departments</option>
                {DEPARTMENTS.map((d) => <option key={d} value={d}>{d}</option>)}
              </select>
            </div>
            <div className="col-md-2">
              <label htmlFor="emp-status" className="form-label">Status</label>
              <select id="emp-status" className="form-select" value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">All</option>
                {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </div>
            <div className="col-md-2 d-flex gap-2">
              <button type="submit" className="btn btn-primary flex-fill">Filter</button>
              <button type="button" className="btn btn-outline-secondary" onClick={handleReset}>Reset</button>
            </div>
          </form>
        </search>
      </section>

      <section className="portal-card">
        <div className="portal-card-header">
          <h2 id="emp-table-title" className="h6 mb-0">Employees ({total})</h2>
        </div>
        <div tabIndex={0} role="region" aria-labelledby="emp-table-title" className="table-wrapper">
          <table className="table table-hover portal-table">
            <thead>
              <tr>
                <th>Code</th><th>Name</th><th>Department</th><th>Job Title</th><th>Status</th><th>Hire Date</th><th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr><td colSpan={7} className="text-center text-secondary py-4">No employees matched your filters.</td></tr>
              ) : (
                items.map((e) => (
                  <tr key={e.id}>
                    <td className="fw-semibold">{e.employee_code}</td>
                    <td>{e.full_name}<div className="small text-secondary">{e.email}</div></td>
                    <td>{e.department}</td>
                    <td>{e.job_title}</td>
                    <td><span className="badge text-bg-light border">{e.employment_status}</span></td>
                    <td>{e.hire_date || "-"}</td>
                    <td className="text-nowrap">
                      <button type="button" className="btn btn-outline-primary btn-sm me-1" onClick={() => startEdit(e)}>Edit</button>
                      <button type="button" className="btn btn-outline-danger btn-sm" onClick={() => setDeleteTarget(e)}>Delete</button>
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
        title="Delete Employee"
        message={deleteTarget ? `Delete employee '${deleteTarget.employee_code} (${deleteTarget.full_name})'?` : ""}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
      />
    </Layout>
  );
}
