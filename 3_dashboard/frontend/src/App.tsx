import React from "react";
import { BrowserRouter, Navigate, Route, Routes, useParams } from "react-router-dom";
import { AuthProvider, useAuth } from "./context/AuthContext";
import type { UserRights } from "./api/types";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { AnomaliesPage } from "./pages/AnomaliesPage";
import { NearThresholdPage } from "./pages/NearThresholdPage";
import { ObservedIpsPage } from "./pages/ObservedIpsPage";
import { IpDetailPage } from "./pages/IpDetailPage";
import { ModelsPage } from "./pages/ModelsPage";
import { ReviewsPage } from "./pages/ReviewsPage";
import { ReviewDetailPage } from "./pages/ReviewDetailPage";
import { AiAssistantPage } from "./pages/AiAssistantPage";
import { BlockedIpsPage } from "./pages/BlockedIpsPage";
import { TrafficLogsPage } from "./pages/TrafficLogsPage";
import { AuditLogPage } from "./pages/AuditLogPage";
import { SettingsPage } from "./pages/SettingsPage";
import { ProfilePage } from "./pages/ProfilePage";

const Protected: React.FC<{
  perm?: keyof UserRights;
  allowForcedPw?: boolean;
  children: React.ReactElement;
}> = ({ perm, allowForcedPw = false, children }) => {
  const { loading, user } = useAuth();
  if (loading) {
    return (
      <div className="wz-login-center">
        <p className="redup">Loading FlowGuard…</p>
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  if (user.wajib_ganti_sandi && !allowForcedPw) {
    return <Navigate to="/profile" replace />;
  }
  if (perm && !user.hak[perm]) {
    return <Navigate to="/" replace />;
  }
  return children;
};

const LegacyIpRedirect: React.FC = () => {
  const { ip = "" } = useParams();
  return <Navigate to={`/ip/${encodeURIComponent(ip)}`} replace />;
};

const LegacyReviewRedirect: React.FC = () => {
  const { id = "" } = useParams();
  return <Navigate to={`/reviews/${encodeURIComponent(id)}`} replace />;
};

export const App: React.FC = () => (
  <AuthProvider>
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<LoginPage />} />

        <Route path="/" element={<Protected><OverviewPage /></Protected>} />
        <Route path="/anomalies" element={<Protected><AnomaliesPage /></Protected>} />
        <Route path="/near-threshold" element={<Protected perm="lapor"><NearThresholdPage /></Protected>} />
        <Route path="/observed-ips" element={<Protected><ObservedIpsPage /></Protected>} />
        <Route path="/ip/:ip" element={<Protected><IpDetailPage /></Protected>} />
        <Route path="/models" element={<Protected><ModelsPage /></Protected>} />
        <Route path="/reviews" element={<Protected perm="lapor"><ReviewsPage /></Protected>} />
        <Route path="/reviews/:id" element={<Protected perm="lapor"><ReviewDetailPage /></Protected>} />
        <Route path="/ai" element={<Protected perm="pakai_ai"><AiAssistantPage /></Protected>} />
        <Route path="/blocks" element={<Protected><BlockedIpsPage /></Protected>} />
        <Route path="/traffic" element={<Protected><TrafficLogsPage /></Protected>} />
        <Route path="/audit" element={<Protected perm="lihat_audit"><AuditLogPage /></Protected>} />
        <Route path="/settings" element={<Protected perm="kelola_pengguna"><SettingsPage /></Protected>} />
        <Route path="/profile" element={<Protected allowForcedPw><ProfilePage /></Protected>} />

        {/* Legacy Flask path redirects for bookmarks & Telegram alert links */}
        <Route path="/deteksi" element={<Navigate to="/" replace />} />
        <Route path="/deteksi/anomali" element={<Navigate to="/anomalies" replace />} />
        <Route path="/deteksi/hampir" element={<Navigate to="/near-threshold" replace />} />
        <Route path="/deteksi/ip/:ip" element={<LegacyIpRedirect />} />
        <Route path="/deteksi/model" element={<Navigate to="/models" replace />} />
        <Route path="/deteksi/umpan-balik" element={<Navigate to="/reviews" replace />} />
        <Route path="/deteksi/umpan-balik/:id" element={<LegacyReviewRedirect />} />
        <Route path="/deteksi/ai" element={<Navigate to="/ai" replace />} />
        <Route path="/deteksi/blokir" element={<Navigate to="/blocks" replace />} />
        <Route path="/rekaman" element={<Navigate to="/traffic" replace />} />
        <Route path="/berkas" element={<Navigate to="/traffic" replace />} />
        <Route path="/pengaturan" element={<Navigate to="/settings" replace />} />
        <Route path="/akun" element={<Navigate to="/profile" replace />} />

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  </AuthProvider>
);

export default App;
