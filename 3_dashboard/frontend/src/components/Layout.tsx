import React, { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { Icon } from "./Icons";
import { BrandMark } from "./BrandMark";
import { BrandSplash } from "./BrandSplash";

export const UserAvatar: React.FC<{
  user: { id: number; nama?: string; username: string; avatar_warna?: string; avatar_url?: string | null };
  size?: "sm" | "md" | "lg";
  active?: boolean;
}> = ({ user, size = "md", active = false }) => {
  const initial = (user.nama || user.username || "U").slice(0, 1).toUpperCase();
  const colorCls = `avatar-${user.avatar_warna || "emas"}`;
  const baseCls =
    size === "lg"
      ? `profil-avatar ${colorCls}`
      : `wz-avatar ${colorCls}${size === "sm" ? " kecil" : ""}${active ? " aktif" : ""}`;
  return (
    <span className={baseCls}>
      {user.avatar_url ? <img className="wz-avatar-img" src={user.avatar_url} alt={initial} /> : initial}
    </span>
  );
};

export const Layout: React.FC<{
  title: string;
  subtitle?: string;
  toolbar?: React.ReactNode;
  children: React.ReactNode;
}> = ({ title, subtitle, toolbar, children }) => {
  const { user, org, sensor, theme, toggleTheme, logout, showSplash, dismissSplash } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [sidebarState, setSidebarState] = useState<"default" | "ciut" | "buka">(() => {
    try {
      if (window.innerWidth > 960 && localStorage.getItem("nids-sisi") === "ciut") return "ciut";
    } catch {
      /* ignore */
    }
    return "default";
  });

  useEffect(() => {
    document.title = `${title} · ASUNA`;
  }, [title]);

  useEffect(() => {
    if (sidebarState === "default") {
      document.documentElement.removeAttribute("data-sisi");
    } else {
      document.documentElement.setAttribute("data-sisi", sidebarState);
    }
  }, [sidebarState]);

  useEffect(() => {
    if (window.innerWidth <= 960) {
      setSidebarState("default");
    }
  }, [location.pathname, location.search]);

  const toggleSidebar = () => {
    if (window.innerWidth <= 960) {
      setSidebarState((prev) => (prev === "buka" ? "default" : "buka"));
    } else {
      setSidebarState((prev) => {
        const next = prev === "ciut" ? "default" : "ciut";
        try {
          localStorage.setItem("nids-sisi", next === "ciut" ? "ciut" : "buka");
        } catch {
          /* ignore */
        }
        return next;
      });
    }
  };

  if (!user) return null;

  const path = location.pathname;
  const searchParams = new URLSearchParams(location.search);
  const currentTab = searchParams.get("tab") || "";
  const serverLabel = org.nama_organisasi || sensor?.nama_server || "VPS";
  const statusCls = sensor ? (sensor.aktif ? "ok" : "mati") : "";
  const statusText = sensor
    ? `${serverLabel} · ${sensor.aktif ? "Active" : "Offline"}`
    : `${serverLabel} · Starting`;

  const isAnomaliesGroup =
    path === "/anomalies" || path === "/near-threshold" || path === "/observed-ips" || path.startsWith("/ip/");
  const isModelsGroup = path === "/models";
  const isAiGroup = path === "/ai";
  const isSettingsGroup = path === "/settings";

  const handleLogout = async () => {
    await logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="wz-shell">
      {showSplash && <BrandSplash onDone={dismissSplash} />}

      <aside className="wz-sidebar" aria-label="Main navigation">
        <div className="wz-sidebar-head">
          <Link className="wz-brand" to="/">
            <span className="wz-brand-lockup">
              <BrandMark size="sm" mode="idle" />
              <span className="wz-brand-teks">
                <span className="asuna-wordmark">
                  <span className="asuna-mark-teks">ASUNA</span>
                </span>
                <span className="wz-brand-sub">Anomaly Surveillance &amp; Network Alerts</span>
              </span>
            </span>
          </Link>
          <button
            type="button"
            className="sb-close-btn"
            aria-label="Close navigation menu"
            onClick={() => setSidebarState("default")}
          >
            <Icon name="x" />
          </button>
        </div>

        <nav className="wz-sidebar-nav">
          <Link className={`nav-item${path === "/" ? " aktif" : ""}`} to="/">
            <Icon name="overview" />
            <span>Overview</span>
          </Link>

          {user.hak.lapor ? (
            <details className={`nav-group${isAnomaliesGroup ? " aktif-grup" : ""}`} open={isAnomaliesGroup}>
              <summary className="nav-group-toggle">
                <span className="nav-group-kiri">
                  <Icon name="anomali" />
                  <span>Anomalies</span>
                </span>
              </summary>
              <div className="nav-sub">
                <Link
                  className={path === "/anomalies" || path.startsWith("/ip/") ? "aktif" : ""}
                  to="/anomalies"
                >
                  All Anomalies
                </Link>
                <Link className={path === "/near-threshold" ? "aktif" : ""} to="/near-threshold">
                  Near-Threshold
                </Link>
                <Link className={path === "/observed-ips" ? "aktif" : ""} to="/observed-ips">
                  Observed IPs
                </Link>
              </div>
            </details>
          ) : (
            <Link
              className={`nav-item${path === "/anomalies" || path.startsWith("/ip/") ? " aktif" : ""}`}
              to="/anomalies"
            >
              <Icon name="anomali" />
              <span>Anomalies</span>
            </Link>
          )}

          {user.hak.kelola_model ? (
            <details className={`nav-group${isModelsGroup ? " aktif-grup" : ""}`} open={isModelsGroup}>
              <summary className="nav-group-toggle">
                <span className="nav-group-kiri">
                  <Icon name="model" />
                  <span>Models</span>
                </span>
              </summary>
              <div className="nav-sub">
                <Link
                  className={isModelsGroup && (!currentTab || currentTab === "ringkas") ? "aktif" : ""}
                  to="/models?tab=ringkas"
                >
                  Overview &amp; Mode
                </Link>
                <Link className={isModelsGroup && currentTab === "katalog" ? "aktif" : ""} to="/models?tab=katalog">
                  Catalog &amp; Upload
                </Link>
                <Link className={isModelsGroup && currentTab === "ambang" ? "aktif" : ""} to="/models?tab=ambang">
                  Thresholds &amp; Rules
                </Link>
              </div>
            </details>
          ) : (
            <Link className={`nav-item${isModelsGroup ? " aktif" : ""}`} to="/models">
              <Icon name="model" />
              <span>Models</span>
            </Link>
          )}

          {user.hak.lapor && (
            <Link className={`nav-item${path.startsWith("/reviews") ? " aktif" : ""}`} to="/reviews">
              <Icon name="review" />
              <span>Review</span>
            </Link>
          )}

          {user.hak.pakai_ai && (
            <details className={`nav-group${isAiGroup ? " aktif-grup" : ""}`} open={isAiGroup}>
              <summary className="nav-group-toggle">
                <span className="nav-group-kiri">
                  <Icon name="ai" />
                  <span>AI Assistant</span>
                </span>
              </summary>
              <div className="nav-sub">
                <Link
                  className={isAiGroup && (!currentTab || currentTab === "chat") ? "aktif" : ""}
                  to="/ai?tab=chat"
                >
                  AI Chat
                </Link>
                <Link className={isAiGroup && currentTab === "usage" ? "aktif" : ""} to="/ai?tab=usage">
                  Token Usage
                </Link>
                {user.hak.kelola_ai && (
                  <Link className={isAiGroup && currentTab === "koneksi" ? "aktif" : ""} to="/ai?tab=koneksi">
                    API Connections
                  </Link>
                )}
              </div>
            </details>
          )}

          <Link className={`nav-item${path === "/blocks" ? " aktif" : ""}`} to="/blocks">
            <Icon name="blokir" />
            <span>Blocked IPs</span>
          </Link>

          <Link className={`nav-item${path === "/traffic" ? " aktif" : ""}`} to="/traffic">
            <Icon name="rekaman" />
            <span>Traffic Logs</span>
          </Link>

          {user.hak.lihat_audit && (
            <Link className={`nav-item${path === "/audit" ? " aktif" : ""}`} to="/audit">
              <Icon name="audit" />
              <span>Audit Log</span>
            </Link>
          )}

          {user.hak.kelola_pengguna && (
            <details className={`nav-group${isSettingsGroup ? " aktif-grup" : ""}`} open={isSettingsGroup}>
              <summary className="nav-group-toggle">
                <span className="nav-group-kiri">
                  <Icon name="pengaturan" />
                  <span>Settings</span>
                </span>
              </summary>
              <div className="nav-sub">
                <Link
                  className={isSettingsGroup && (!currentTab || currentTab === "org") ? "aktif" : ""}
                  to="/settings?tab=org"
                >
                  Organization &amp; Server
                </Link>
                <Link className={isSettingsGroup && currentTab === "notif" ? "aktif" : ""} to="/settings?tab=notif">
                  Notifications
                </Link>
                <Link className={isSettingsGroup && currentTab === "users" ? "aktif" : ""} to="/settings?tab=users">
                  Users &amp; Roles
                </Link>
                <Link className={isSettingsGroup && currentTab === "profil" ? "aktif" : ""} to="/settings?tab=profil">
                  Profile &amp; Security
                </Link>
                <a href="/docs" target="_blank" rel="noopener noreferrer">
                  API Docs ↗
                </a>
              </div>
            </details>
          )}
        </nav>

        <div className="wz-sidebar-foot">
          <div className={`status-modul sb-status ${statusCls}`} title={statusText}>
            <span className="titik" aria-hidden="true" />
            <span className="sb-status-teks">{statusText}</span>
          </div>

          <button type="button" className="sb-tema-btn" onClick={toggleTheme}>
            <span className={theme === "dark" ? "saat-gelap" : "saat-terang"}>
              <Icon name={theme === "dark" ? "matahari" : "bulan"} />
              <span>{theme === "dark" ? "Light mode" : "Dark mode"}</span>
            </span>
          </button>

          <div className="sb-account">
            <Link
              className={`sb-profile${path === "/profile" ? " aktif" : ""}`}
              to={user.hak.kelola_pengguna ? "/settings?tab=profil" : "/profile"}
            >
              <UserAvatar user={user} />
              <span className="sb-profile-info">
                <span className="sb-profile-nama">{user.nama || user.username}</span>
                <span className="sb-profile-peran">{user.peran_label}</span>
              </span>
            </Link>
            <button
              type="button"
              className="wz-ikon-btn"
              title="Sign out"
              aria-label="Sign out"
              onClick={handleLogout}
            >
              <Icon name="keluar" />
            </button>
          </div>
        </div>
      </aside>

      <div className="wz-backdrop" onClick={() => setSidebarState("default")} />

      <div className="wz-workspace">
        <header className="wz-topbar">
          <div className="wz-top-kiri">
            <button
              type="button"
              className="menu-tombol"
              aria-label="Toggle navigation menu"
              onClick={toggleSidebar}
            >
              <Icon name="menu" />
            </button>
            <div className="wz-crumb">
              <span className="wz-pill-root">ASUNA</span>
              <span className="wz-sep" aria-hidden="true">
                ›
              </span>
              <h1 className="judul-hal">{title}</h1>
              {subtitle && (
                <>
                  <span className="wz-sep wz-crumb-sub-sep" aria-hidden="true">
                    ›
                  </span>
                  <span className="wz-crumb-sub">{subtitle}</span>
                </>
              )}
            </div>
          </div>

          <div className="wz-top-kanan">
            <span className={`status-modul ${statusCls}`}>
              <span className="titik" aria-hidden="true" />
              <span>{statusText}</span>
            </span>
            <button
              type="button"
              className="tema-tombol"
              title={theme === "dark" ? "Switch to Light mode" : "Switch to Dark mode"}
              aria-label="Toggle color theme"
              onClick={toggleTheme}
            >
              <Icon name={theme === "dark" ? "matahari" : "bulan"} />
            </button>
            <Link
              to={user.hak.kelola_pengguna ? "/settings?tab=profil" : "/profile"}
              title={`${user.nama || user.username} (${user.peran_label})`}
            >
              <UserAvatar user={user} active={path === "/profile"} />
            </Link>
            {user.hak.kelola_pengguna && (
              <Link
                className={`wz-ikon-btn${isSettingsGroup ? " aktif" : ""}`}
                to="/settings"
                title="Settings"
                aria-label="Settings"
              >
                <Icon name="pengaturan" />
              </Link>
            )}
            <button
              type="button"
              className="wz-ikon-btn"
              title="Sign out"
              aria-label="Sign out"
              onClick={handleLogout}
            >
              <Icon name="keluar" />
            </button>
          </div>
        </header>

        {toolbar && (
          <div className="wz-toolbar">
            <div className="wz-toolbar-kanan">{toolbar}</div>
          </div>
        )}

        <main className="wz-main">{children}</main>

        <footer className="kaki">
          ASUNA{org.nama_organisasi ? ` · ${org.nama_organisasi}` : ""} · Timezone: {org.zona_teks || org.zona_label}
        </footer>
      </div>
    </div>
  );
};
