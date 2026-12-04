import React, { useEffect, useState } from "react";
import { apiRequest } from "../api/client";
import ConfirmDialog from "../components/ConfirmDialog";
import Layout from "../components/Layout";

const CATEGORIES = ["general", "policy", "invoice", "report", "hr_doc"];

export default function FilesPage() {
  const [files, setFiles] = useState([]);
  const [meta, setMeta] = useState({ allowed_extensions: [], max_size_mb: 10, total: 0 });
  const [q, setQ] = useState("");
  const [catFilter, setCatFilter] = useState("");
  const [selectedFile, setSelectedFile] = useState(null);
  const [category, setCategory] = useState("general");
  const [description, setDescription] = useState("");
  const [feedback, setFeedback] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);

  async function loadFiles(params = { q, catFilter }) {
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.catFilter) qs.set("category", params.catFilter);
    const data = await apiRequest(`/api/v1/files?${qs.toString()}`);
    setFiles(data.items);
    setMeta({
      allowed_extensions: data.allowed_extensions || [],
      max_size_mb: data.max_size_mb || 10,
      total: data.total || 0,
    });
  }

  useEffect(() => {
    loadFiles().catch((err) => setFeedback({ type: "danger", text: err.message }));
  }, []);

  async function handleUpload(e) {
    e.preventDefault();
    setFeedback(null);
    if (!selectedFile) {
      setFeedback({ type: "danger", text: "Please select a file." });
      return;
    }
    const fd = new FormData();
    fd.append("file", selectedFile);
    fd.append("category", category);
    fd.append("description", description);

    try {
      const rec = await apiRequest("/api/v1/files/upload", { method: "POST", body: fd });
      setFeedback({ type: "success", text: `Uploaded '${rec.original_filename}'.` });
      setSelectedFile(null);
      setDescription("");
      e.target.reset();
      await loadFiles();
    } catch (err) {
      setFeedback({ type: "danger", text: err.message });
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    try {
      await apiRequest(`/api/v1/files/${deleteTarget.id}`, { method: "DELETE" });
      setFeedback({ type: "info", text: `Deleted '${deleteTarget.original_filename}'.` });
      setDeleteTarget(null);
      await loadFiles();
    } catch (err) {
      setFeedback({ type: "danger", text: err.message });
      setDeleteTarget(null);
    }
  }

  return (
    <Layout title="Document & File Management">
      {feedback && <div className={`alert alert-${feedback.type}`}>{feedback.text}</div>}
      <div className="row g-4">
        <div className="col-lg-4">
          <section className="portal-card p-4">
            <h2 className="h6 mb-3">Upload Document</h2>
            <form onSubmit={handleUpload}>
              <div className="mb-3">
                <label htmlFor="file-input" className="form-label">Select file</label>
                <input
                  id="file-input"
                  type="file"
                  className="form-control"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                  required
                />
                <div className="form-text">
                  Max {meta.max_size_mb} MB. Allowed: {meta.allowed_extensions.join(", ")}
                </div>
              </div>
              <div className="mb-3">
                <label htmlFor="file-cat-up" className="form-label">Category</label>
                <select id="file-cat-up" className="form-select" value={category} onChange={(e) => setCategory(e.target.value)}>
                  {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
                </select>
              </div>
              <div className="mb-4">
                <label htmlFor="file-desc" className="form-label">Description (optional)</label>
                <input
                  id="file-desc"
                  type="text"
                  className="form-control"
                  maxLength={255}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary w-100">Upload File</button>
            </form>
          </section>
        </div>

        <div className="col-lg-8">
          <section className="portal-card p-3 mb-3">
            <search>
              <form onSubmit={(e) => { e.preventDefault(); loadFiles(); }} className="row g-2 align-items-end">
                <div className="col-md-6">
                  <label htmlFor="file-q" className="form-label">Search files</label>
                  <input id="file-q" type="search" className="form-control" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filename or description..." />
                </div>
                <div className="col-md-3">
                  <label htmlFor="file-cat" className="form-label">Category</label>
                  <select id="file-cat" className="form-select" value={catFilter} onChange={(e) => setCatFilter(e.target.value)}>
                    <option value="">All</option>
                    {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
                  </select>
                </div>
                <div className="col-md-3 d-flex gap-2">
                  <button type="submit" className="btn btn-primary flex-fill">Search</button>
                  <button
                    type="button"
                    className="btn btn-outline-secondary"
                    onClick={() => { setQ(""); setCatFilter(""); loadFiles({ q: "", catFilter: "" }); }}
                  >
                    Reset
                  </button>
                </div>
              </form>
            </search>
          </section>

          <section className="portal-card">
            <div className="portal-card-header">
              <h2 id="files-table-title" className="h6 mb-0">Uploaded Files ({meta.total})</h2>
            </div>
            <div tabIndex={0} role="region" aria-labelledby="files-table-title" className="table-wrapper">
              <table className="table table-hover portal-table">
                <thead>
                  <tr><th>Filename</th><th>Category</th><th>Size</th><th>Uploaded By</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {files.length === 0 ? (
                    <tr><td colSpan={5} className="text-center text-secondary py-4">No files uploaded yet.</td></tr>
                  ) : (
                    files.map((f) => (
                      <tr key={f.id}>
                        <td>
                          <div className="fw-semibold">{f.original_filename}</div>
                          {f.description && <div className="small text-secondary">{f.description}</div>}
                        </td>
                        <td>{f.category}</td>
                        <td>{f.size_bytes} B</td>
                        <td>{f.uploader_username || "-"}</td>
                        <td className="text-nowrap">
                          <a href={`/api/v1/files/${f.id}/download`} className="btn btn-outline-primary btn-sm me-1">Download</a>
                          <button type="button" className="btn btn-outline-danger btn-sm" onClick={() => setDeleteTarget(f)}>Delete</button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete File"
        message={deleteTarget ? `Delete '${deleteTarget.original_filename}' permanently?` : ""}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
      />
    </Layout>
  );
}
