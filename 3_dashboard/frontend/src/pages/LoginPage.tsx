import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { Icon } from "../components/Icons";
import { PasswordInput } from "../components/PasswordInput";

export const LoginPage: React.FC = () => {
  const { user, org, theme, toggleTheme, login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    document.title = "Sign In · ASUNA";
  }, []);

  useEffect(() => {
    if (user) {
      navigate(user.wajib_ganti_sandi ? "/profile" : "/", { replace: true });
    }
  }, [user, navigate]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const u = await login(username.trim(), password);
      navigate(u.wajib_ganti_sandi ? "/profile" : "/", { replace: true });
    } catch (err: any) {
      setError(err?.message || "Invalid username or password.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="isi-login">
      <div className="login-sudut">
        <button
          type="button"
          className="tema-tombol"
          onClick={toggleTheme}
          title={theme === "dark" ? "Switch to Light mode" : "Switch to Dark mode"}
          aria-label="Toggle color theme"
        >
          <Icon name={theme === "dark" ? "matahari" : "bulan"} />
          <span>{theme === "dark" ? "Light" : "Dark"}</span>
        </button>
      </div>

      <main className="wz-login-center">
        <form className="login" onSubmit={handleSubmit}>
          <div className="login-merek">
            <span className="asuna-mark-stage login-pixel" aria-hidden="true">
              <img className="asuna-mark-sprite" src="/asuna-idle-sprite.png" alt="ASUNA" />
            </span>
            <span className="asuna-wordmark besar">
              <span className="asuna-mark-teks">ASUNA</span>
            </span>
            {org.nama_organisasi && <span className="login-org">{org.nama_organisasi}</span>}
          </div>

          <h1>Sign in</h1>

          {error && (
            <p className="galat" role="alert">
              {error}
            </p>
          )}

          <label htmlFor="login-username">Username</label>
          <div className="wz-field">
            <Icon name="user" className="wz-field-ikon" />
            <input
              id="login-username"
              name="username"
              type="text"
              autoComplete="username"
              autoFocus
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Enter username"
            />
          </div>

          <label htmlFor="login-password">Password</label>
          <PasswordInput
            id="login-password"
            name="password"
            leadingIcon="lock"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Enter password"
          />

          <button type="submit" className="utama" disabled={submitting}>
            {submitting ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </main>
    </div>
  );
};
