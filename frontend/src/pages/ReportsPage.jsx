import React, { useEffect, useState } from "react";
import { apiRequest } from "../api/client";
import Layout from "../components/Layout";

const CATEGORIES = ["hr", "finance", "it_asset", "procurement", "operations", "compliance"];
const STATUSES = ["draft", "pending", "approved", "archived"];

export default function ReportsPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [q, setQ] = useState("");
  const [category, setCategory] = useState("");
  const [status, setStatus] = useState("");
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [error, setError] = useState("");

  function buildQuery() {
    const qs = new URLSearchParams();
    if (q) qs.set("q", q);
    if (category) qs.set("category", category);
    if (status) qs.set("status", status);
    if (startDate) qs.set("start_date", startDate);
    if (endDate) qs.set("end_date", endDate);
    return qs.toString();
  }

  async function runReport() {
    setError("");
    try {
      const data = await apiRequest(`/api/v1/reports?${buildQuery()}`);
      setItems(data.items);
      setTotal(data.total);
    } catch (err) {
      setError(err.message);
    }
  }

  useEffect(() => {
    runReport();
  }, []);

  const exportCsvUrl = `/api/v1/reports/export?format=csv&${buildQuery()}`;
  const exportJsonUrl = `/api/v1/reports/export?format=json&${buildQuery()}`;

  return (
    <Layout title="Search & Reports">
      {error && <div className="alert alert-danger">{error}</div>}
      <section className="portal-card p-3 mb-4">
        <search>
          <form onSubmit={(e) => { e.preventDefault(); runReport(); }} className="row g-3 align-items-end">
            <div className="col-md-3">
              <label htmlFor="rep-q" className="form-label">Keyword</label>
              <input id="rep-q" type="search" className="form-control" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Reference, title, notes..." />
            </div>
            <div className="col-md-2">
              <label htmlFor="rep-cat" className="form-label">Category</label>
              <select id="rep-cat" className="form-select" value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="">All</option>
                {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </div>
            <div className="col-md-2">
              <label htmlFor="rep-status" className="form-label">Status</label>
              <select id="rep-status" className="form-select" value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">All</option>
                {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </div>
            <div className="col-md-2">
              <label htmlFor="rep-sd" className="form-label">Start Date</label>
              <input id="rep-sd" type="date" className="form-control" value={startDate} onChange={(e) => setStartDate(e.target.value)} />
            </div>
            <div className="col-md-2">
              <label htmlFor="rep-ed" className="form-label">End Date</label>
              <input id="rep-ed" type="date" className="form-control" value={endDate} onChange={(e) => setEndDate(e.target.value)} />
            </div>
            <div className="col-md-1 d-grid">
              <button type="submit" className="btn btn-primary">Run</button>
            </div>
          </form>
        </search>
      </section>

      <section className="portal-card">
        <div className="portal-card-header">
          <h2 id="rep-table-title" className="h6 mb-0">Matching Records ({total})</h2>
          <div className="d-flex gap-2">
            <a href={exportCsvUrl} className="btn btn-outline-secondary btn-sm">Export CSV</a>
            <a href={exportJsonUrl} className="btn btn-outline-secondary btn-sm">Export JSON</a>
          </div>
        </div>
        <div tabIndex={0} role="region" aria-labelledby="rep-table-title" className="table-wrapper">
          <table className="table table-hover portal-table">
            <thead>
              <tr><th>Ref Code</th><th>Title</th><th>Category</th><th>Status</th><th>Date</th><th>Amount</th><th>Employee</th></tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr><td colSpan={7} className="text-center text-secondary py-4">No records match the selected criteria.</td></tr>
              ) : (
                items.map((r) => (
                  <tr key={r.id}>
                    <td className="fw-semibold">{r.reference_code}</td>
                    <td>{r.title}</td>
                    <td>{r.category}</td>
                    <td><span className="badge text-bg-light border">{r.status}</span></td>
                    <td>{r.record_date || "-"}</td>
                    <td>{r.amount == null ? "-" : r.amount}</td>
                    <td>{r.employee_name || "-"}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </Layout>
  );
}
