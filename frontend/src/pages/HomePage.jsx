import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { apiRequest } from "../api/client";
import Layout from "../components/Layout";

export default function HomePage() {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    apiRequest("/api/v1/overview")
      .then(setData)
      .catch((err) => setError(err.message));
  }, []);

  return (
    <Layout title="Company Operations Overview">
      {error && <div className="alert alert-danger">{error}</div>}
      {data && (
        <>
          <div className="row g-3 mb-4">
            <div className="col-6 col-md-3">
              <div className="portal-card p-3">
                <div className="small text-secondary">Active Employees</div>
                <div className="fs-3 fw-bold">{data.summary.active_employees}</div>
                <Link to="/employees" className="small text-decoration-none">
                  Open directory &rarr;
                </Link>
              </div>
            </div>
            <div className="col-6 col-md-3">
              <div className="portal-card p-3">
                <div className="small text-secondary">Company Records</div>
                <div className="fs-3 fw-bold">{data.summary.total_records}</div>
                <span className="small text-secondary">Pending: {data.summary.pending_records}</span>
              </div>
            </div>
            <div className="col-6 col-md-3">
              <div className="portal-card p-3">
                <div className="small text-secondary">Uploaded Documents</div>
                <div className="fs-3 fw-bold">{data.summary.total_files}</div>
                <Link to="/files" className="small text-decoration-none">
                  Manage files &rarr;
                </Link>
              </div>
            </div>
            <div className="col-6 col-md-3">
              <div className="portal-card p-3">
                <div className="small text-secondary">Quick Actions</div>
                <div className="d-flex flex-wrap gap-2 mt-2">
                  <Link to="/employees" className="btn btn-sm btn-outline-primary">
                    Employees
                  </Link>
                  <Link to="/records" className="btn btn-sm btn-primary">
                    Records
                  </Link>
                </div>
              </div>
            </div>
          </div>

          <div className="row g-4">
            <div className="col-lg-6">
              <section className="portal-card">
                <div className="portal-card-header">
                  <h2 id="home-emp-title" className="h6 mb-0">
                    Recent Employees
                  </h2>
                  <Link to="/employees" className="btn btn-outline-secondary btn-sm">
                    View all
                  </Link>
                </div>
                <div tabIndex={0} role="region" aria-labelledby="home-emp-title" className="table-wrapper">
                  <table className="table table-hover portal-table">
                    <thead>
                      <tr>
                        <th>Code</th>
                        <th>Name</th>
                        <th>Department</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent_employees.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="text-center text-secondary py-4">
                            No employees added yet.
                          </td>
                        </tr>
                      ) : (
                        data.recent_employees.map((e) => (
                          <tr key={e.id}>
                            <td>{e.employee_code}</td>
                            <td>{e.full_name}</td>
                            <td>{e.department}</td>
                            <td>
                              <span className="badge text-bg-light border">{e.employment_status}</span>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>

            <div className="col-lg-6">
              <section className="portal-card">
                <div className="portal-card-header">
                  <h2 id="home-rec-title" className="h6 mb-0">
                    Recent Operational Records
                  </h2>
                  <Link to="/records" className="btn btn-outline-secondary btn-sm">
                    View all
                  </Link>
                </div>
                <div tabIndex={0} role="region" aria-labelledby="home-rec-title" className="table-wrapper">
                  <table className="table table-hover portal-table">
                    <thead>
                      <tr>
                        <th>Ref</th>
                        <th>Title</th>
                        <th>Category</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent_records.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="text-center text-secondary py-4">
                            No records created yet.
                          </td>
                        </tr>
                      ) : (
                        data.recent_records.map((r) => (
                          <tr key={r.id}>
                            <td>{r.reference_code}</td>
                            <td>{r.title}</td>
                            <td>{r.category}</td>
                            <td>
                              <span className="badge text-bg-light border">{r.status}</span>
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
        </>
      )}
    </Layout>
  );
}
