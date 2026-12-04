import React from "react";
import { NavLink, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

export default function Layout({ title, children }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  async function handleLogout(e) {
    e.preventDefault();
    await logout();
    navigate("/login");
  }

  return (
    <>
      <header>
        <nav className="navbar navbar-expand-lg navbar-dark portal-navbar shadow-sm" aria-label="Primary Navigation">
          <div className="container-fluid px-4">
            <NavLink className="navbar-brand fw-semibold" to="/home">
              Company Management Portal
            </NavLink>
            <button
              className="navbar-toggler"
              type="button"
              data-bs-toggle="collapse"
              data-bs-target="#portalNav"
              aria-controls="portalNav"
              aria-expanded="false"
              aria-label="Toggle navigation"
            >
              <span className="navbar-toggler-icon" />
            </button>

            <div className="collapse navbar-collapse" id="portalNav">
              <ul className="navbar-nav me-auto mb-2 mb-lg-0">
                <li className="nav-item">
                  <NavLink className="nav-link" to="/home">
                    Home
                  </NavLink>
                </li>
                <li className="nav-item">
                  <NavLink className="nav-link" to="/employees">
                    Employees
                  </NavLink>
                </li>
                <li className="nav-item">
                  <NavLink className="nav-link" to="/records">
                    Records
                  </NavLink>
                </li>
                <li className="nav-item">
                  <NavLink className="nav-link" to="/files">
                    Files
                  </NavLink>
                </li>
                <li className="nav-item">
                  <NavLink className="nav-link" to="/reports">
                    Search &amp; Reports
                  </NavLink>
                </li>
                {user?.role === "admin" && (
                  <li className="nav-item">
                    <NavLink className="nav-link" to="/users">
                      Users
                    </NavLink>
                  </li>
                )}
              </ul>

              <div className="d-flex align-items-center gap-3 text-light small">
                <NavLink to="/profile" className="text-light text-decoration-none">
                  {user?.full_name} <span className="badge text-bg-secondary ms-1">{user?.role}</span>
                </NavLink>
                <form onSubmit={handleLogout} className="d-inline">
                  <button type="submit" className="btn btn-outline-light btn-sm">
                    Sign out
                  </button>
                </form>
              </div>
            </div>
          </div>
        </nav>
      </header>

      <main className="container-fluid px-4 py-4">
        <div className="d-flex justify-content-between align-items-center mb-3">
          <h1 className="h4 mb-0">{title}</h1>
        </div>
        {children}
      </main>
    </>
  );
}
