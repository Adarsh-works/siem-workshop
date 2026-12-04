import React, { useState } from "react";
import { apiRequest } from "../api/client";
import Layout from "../components/Layout";
import { useAuth } from "../context/AuthContext";

export default function ProfilePage() {
  const { user, setUser } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || "");
  const [email, setEmail] = useState(user?.email || "");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [statusMsg, setStatusMsg] = useState(null);

  async function handleSubmit(e) {
    e.preventDefault();
    setStatusMsg(null);
    try {
      const data = await apiRequest("/api/v1/auth/profile", {
        method: "PUT",
        body: {
          full_name: fullName,
          email,
          current_password: currentPassword,
          new_password: newPassword,
        },
      });
      setUser(data.user);
      setCurrentPassword("");
      setNewPassword("");
      setStatusMsg({ type: "success", text: data.message });
    } catch (err) {
      setStatusMsg({ type: "danger", text: err.message });
    }
  }

  return (
    <Layout title="My Profile">
      <div className="row g-4">
        <div className="col-lg-7">
          <section className="portal-card">
            <div className="portal-card-header">
              <h2 className="h6 mb-0">Account Information</h2>
            </div>
            <div className="p-4">
              {statusMsg && <div className={`alert alert-${statusMsg.type}`}>{statusMsg.text}</div>}
              <form onSubmit={handleSubmit}>
                <div className="mb-3">
                  <label htmlFor="prof-username" className="form-label">
                    Username
                  </label>
                  <input id="prof-username" type="text" className="form-control" value={user?.username || ""} disabled />
                </div>
                <div className="mb-3">
                  <label htmlFor="prof-name" className="form-label">
                    Full name
                  </label>
                  <input
                    id="prof-name"
                    type="text"
                    className="form-control"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    autoComplete="name"
                    required
                  />
                </div>
                <div className="mb-3">
                  <label htmlFor="prof-email" className="form-label">
                    Email address
                  </label>
                  <input
                    id="prof-email"
                    type="email"
                    className="form-control"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    autoComplete="email"
                    required
                  />
                </div>

                <hr className="my-4" />
                <h3 className="h6 mb-3">Change Password (Optional)</h3>
                <div className="mb-3">
                  <label htmlFor="curr-pw" className="form-label">
                    Current password
                  </label>
                  <input
                    id="curr-pw"
                    type="password"
                    className="form-control"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    autoComplete="current-password"
                  />
                </div>
                <div className="mb-4">
                  <label htmlFor="new-pw" className="form-label">
                    New password
                  </label>
                  <input
                    id="new-pw"
                    type="password"
                    className="form-control"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    autoComplete="new-password"
                    minLength={8}
                  />
                </div>
                <button type="submit" className="btn btn-primary">
                  Save Changes
                </button>
              </form>
            </div>
          </section>
        </div>

        <div className="col-lg-5">
          <section className="portal-card">
            <div className="portal-card-header">
              <h2 className="h6 mb-0">Session Details</h2>
            </div>
            <div className="p-4 small">
              <dl className="row mb-0">
                <dt className="col-5 text-secondary">Role</dt>
                <dd className="col-7">{user?.role}</dd>
                <dt className="col-5 text-secondary">Last Login IP</dt>
                <dd className="col-7">{user?.last_login_ip || "N/A"}</dd>
                <dt className="col-5 text-secondary">Last Login (UTC)</dt>
                <dd className="col-7">{user?.last_login_at || "Current session"}</dd>
              </dl>
            </div>
          </section>
        </div>
      </div>
    </Layout>
  );
}
