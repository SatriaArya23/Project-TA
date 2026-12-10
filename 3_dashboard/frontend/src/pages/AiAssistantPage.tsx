import React, { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { apiFetch, fmtNum } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";
import { AiModelSelector } from "../components/AiModelSelector";
import { PasswordInput } from "../components/PasswordInput";

const PROMPT_CHIPS = [
  "Summarize the top security threats in the last 24 hours",
  "Which IPs are currently blocked and why?",
  "Explain the active Dual-IF model thresholds and adaptation rules",
  "Are there any near-threshold IPs we should investigate?",
  "How is the VPS server health and PCAP traffic capture status?",
];

const PROVIDER_HINTS: Record<string, { model: string; url: string; key: string; name: string }> = {
  openrouter: {
    name: "OpenRouter",
    model: "openai/gpt-4o-mini",
    url: "https://openrouter.ai/api/v1",
    key: "sk-or-v1-...",
  },
  openai: {
    name: "ChatGPT (OpenAI)",
    model: "gpt-4o-mini",
    url: "https://api.openai.com/v1",
    key: "sk-...",
  },
  gemini: {
    name: "Google Gemini",
    model: "gemini-2.5-flash",
    url: "https://generativelanguage.googleapis.com/v1beta",
    key: "AIza...",
  },
  anthropic: {
    name: "Anthropic Claude",
    model: "claude-sonnet-4-5",
    url: "https://api.anthropic.com/v1",
    key: "sk-ant-...",
  },
  groq: {
    name: "Groq",
    model: "llama-3.3-70b-versatile",
    url: "https://api.groq.com/openai/v1",
    key: "gsk_...",
  },
  deepseek: {
    name: "DeepSeek",
    model: "deepseek-chat",
    url: "https://api.deepseek.com/v1",
    key: "sk-...",
  },
  openai_compat: {
    name: "Custom / Ollama",
    model: "llama3.1",
    url: "http://127.0.0.1:11434/v1",
    key: "Optional for local Ollama",
  },
};

export const AiAssistantPage: React.FC = () => {
  const { user } = useAuth();
  const [params, setParams] = useSearchParams();
  const rawTab = params.get("tab") || "chat";
  const tab =
    rawTab === "usage" ? "usage" : rawTab === "koneksi" && user?.hak.kelola_ai ? "koneksi" : "chat";

  const [error, setError] = useState("");
  const [okMsg, setOkMsg] = useState("");

  // Chat state
  const [chatData, setChatData] = useState<any>(null);
  const [chatProfil, setChatProfil] = useState("");
  const [chatModel, setChatModel] = useState("");
  const [question, setQuestion] = useState("");
  const [sending, setSending] = useState(false);

  // Usage state
  const [usageData, setUsageData] = useState<any>(null);

  // Connections state
  const [connData, setConnData] = useState<any>(null);
  const [newNama, setNewNama] = useState("");
  const [newProvider, setNewProvider] = useState("openrouter");
  const [newModel, setNewModel] = useState("");
  const [newApiKey, setNewApiKey] = useState("");
  const [newBaseUrl, setNewBaseUrl] = useState("");
  const [newAktif, setNewAktif] = useState(true);
  const [busyConn, setBusyConn] = useState(false);
  const [modelEdits, setModelEdits] = useState<Record<string, string>>({});

  const loadChat = useCallback(async () => {
    try {
      const res = await apiFetch<any>("/api/ai/chat");
      setChatData(res);
    } catch (e: any) {
      setError(e?.message || "Failed to load AI chat.");
    }
  }, []);

  const loadUsage = useCallback(async () => {
    try {
      const res = await apiFetch<any>("/api/ai/usage");
      setUsageData(res);
    } catch (e: any) {
      setError(e?.message || "Failed to load token usage.");
    }
  }, []);

  const loadConns = useCallback(async () => {
    if (!user?.hak.kelola_ai) return;
    try {
      const res = await apiFetch<any>("/api/ai/connections");
      setConnData(res);
    } catch (e: any) {
      setError(e?.message || "Failed to load AI connections.");
    }
  }, [user?.hak.kelola_ai]);

  useEffect(() => {
    setError("");
    if (tab === "chat") loadChat();
    else if (tab === "usage") loadUsage();
    else if (tab === "koneksi") loadConns();
  }, [tab, loadChat, loadUsage, loadConns]);

  const sendChat = async (e?: React.FormEvent, overrideText?: string) => {
    if (e) e.preventDefault();
    const q = (overrideText ?? question).trim();
    if (!q) return;
    setSending(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<any>("/api/ai/chat", {
        method: "POST",
        body: { pertanyaan: q, profil_id: chatProfil, model: chatModel },
      });
      setChatData((prev: any) => ({
        ...prev,
        riwayat: res.riwayat,
        sesi_token_masuk: res.sesi_token_masuk,
        sesi_token_keluar: res.sesi_token_keluar,
        sesi_token_total: res.sesi_token_total,
      }));
      setQuestion("");
    } catch (err: any) {
      setError(err?.message || "AI request failed.");
    } finally {
      setSending(false);
    }
  };

  const resetChat = async () => {
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/ai/chat/reset", { method: "POST" });
      setOkMsg(res.message);
      await loadChat();
    } catch (err: any) {
      setError(err?.message || "Failed to reset chat.");
    }
  };

  const addConnection = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyConn(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/ai/connections", {
        method: "POST",
        body: {
          nama: newNama.trim() || PROVIDER_HINTS[newProvider]?.name || "AI Connection",
          provider: newProvider,
          model: newModel.trim(),
          api_key: newApiKey,
          base_url: newBaseUrl.trim(),
          aktifkan: newAktif,
        },
      });
      setOkMsg(res.message);
      setNewNama("");
      setNewModel("");
      setNewApiKey("");
      setNewBaseUrl("");
      await loadConns();
    } catch (err: any) {
      setError(err?.message || "Failed to save AI connection.");
    } finally {
      setBusyConn(false);
    }
  };

  const connAction = async (url: string, method: string, body?: any) => {
    setBusyConn(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>(url, { method, body });
      setOkMsg(res.message);
      await loadConns();
    } catch (err: any) {
      setError(err?.message || "Action failed.");
    } finally {
      setBusyConn(false);
    }
  };

  const hint = PROVIDER_HINTS[newProvider] || PROVIDER_HINTS.openai_compat;
  const subLabel = tab === "usage" ? "Token Usage" : tab === "koneksi" ? "API Connections" : "AI Chat";

  return (
    <Layout title="AI Assistant" subtitle={subLabel}>
      {okMsg && <p className="berhasil">{okMsg}</p>}
      {error && <p className="galat">{error}</p>}

      <div className="wz-page-tabs" role="tablist">
        <button type="button" className={tab === "chat" ? "aktif" : ""} onClick={() => setParams({ tab: "chat" })}>
          AI Chat
        </button>
        <button type="button" className={tab === "usage" ? "aktif" : ""} onClick={() => setParams({ tab: "usage" })}>
          Token Usage
        </button>
        {user?.hak.kelola_ai && (
          <button
            type="button"
            className={tab === "koneksi" ? "aktif" : ""}
            onClick={() => setParams({ tab: "koneksi" })}
          >
            API Connections
          </button>
        )}
      </div>

      {tab === "chat" && (
        <section className="wz-card ai-chat-card">
          <div className="ai-bar-atas">
            <h2>
              ASUNA Security AI Chat
              {chatData?.sesi_token_total > 0 && (
                <span className="token-pill">
                  Session: {fmtNum(chatData.sesi_token_total)} tokens ({fmtNum(chatData.sesi_token_masuk)} in /{" "}
                  {fmtNum(chatData.sesi_token_keluar)} out)
                </span>
              )}
            </h2>
            <div className="aksi-baris">
              <AiModelSelector
                aiList={chatData?.ai_list}
                profilId={chatProfil}
                model={chatModel}
                onProfilChange={setChatProfil}
                onModelChange={setChatModel}
              />
              <button type="button" onClick={resetChat}>
                New Chat
              </button>
            </div>
          </div>

          <p className="catatan atas">
            All 6 live telemetry contexts (Anomalies &amp; Top IPs, Blocked IPs &amp; Firewall, Models &amp; Adaptation
            Rules, Near-Threshold IPs, Traffic Logs Summary, and Server Health &amp; Reviews) are automatically attached
            to every query.
          </p>

          <div className="ai-chat-riwayat">
            {chatData?.riwayat?.length ? (
              chatData.riwayat.map((m: any) => (
                <div
                  key={m.id}
                  className={`ai-pesan ${m.role === "user" ? "ai-pesan-user" : "ai-pesan-assistant"}`}
                >
                  <div className="ai-pesan-meta">
                    <strong>{m.role === "user" ? "You" : m.koneksi_nama || "ASUNA AI"}</strong>
                    {m.role === "assistant" && m.model && <span className="lencana netral mono">{m.model}</span>}
                    {m.role === "assistant" && m.token_total > 0 && (
                      <span className="token-pill kecil">
                        {m.token_perkiraan ? "~" : ""}
                        {fmtNum(m.token_total)} tok ({fmtNum(m.token_masuk)} in / {fmtNum(m.token_keluar)} out)
                      </span>
                    )}
                    <span className="redup">{m.waktu_lokal}</span>
                  </div>
                  <div className="ai-teks">{m.konten}</div>
                </div>
              ))
            ) : (
              <p className="redup">
                Start a conversation below or pick a quick security question. Your chat history is private to your
                account.
              </p>
            )}
          </div>

          <div className="ai-chip-bar">
            {PROMPT_CHIPS.map((chip) => (
              <button
                key={chip}
                type="button"
                className="ai-chip"
                disabled={sending || !chatData?.ai_list?.profil?.length}
                onClick={() => sendChat(undefined, chip)}
              >
                {chip}
              </button>
            ))}
          </div>

          <form className="ai-composer" onSubmit={(e) => sendChat(e)}>
            <div className="ai-composer-baris">
              <textarea
                rows={2}
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder={
                  chatData?.ai_list?.profil?.length
                    ? "Ask ASUNA AI about anomalies, blocked IPs, model thresholds, or server health…"
                    : "Configure an AI API connection in the API Connections tab first."
                }
                disabled={sending || !chatData?.ai_list?.profil?.length}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    sendChat();
                  }
                }}
              />
              <button
                type="submit"
                className="utama sedang"
                disabled={sending || !question.trim() || !chatData?.ai_list?.profil?.length}
              >
                {sending ? "Thinking…" : "Send"}
              </button>
            </div>
          </form>
        </section>
      )}

      {tab === "usage" && (
        <>
          <div className="ai-usage-grid">
            <div className="kpi-box">
              <p className="kpi-box-label">Today</p>
              <p className="kpi-box-nilai">{fmtNum(usageData?.usage?.hari_ini?.total || 0)}</p>
              <p className="kpi-box-sub">
                {fmtNum(usageData?.usage?.hari_ini?.permintaan || 0)} requests ·{" "}
                {fmtNum(usageData?.usage?.hari_ini?.masuk || 0)} in /{" "}
                {fmtNum(usageData?.usage?.hari_ini?.keluar || 0)} out
              </p>
            </div>
            <div className="kpi-box">
              <p className="kpi-box-label">Last 30 Days</p>
              <p className="kpi-box-nilai">{fmtNum(usageData?.usage?.tiga_puluh_hari?.total || 0)}</p>
              <p className="kpi-box-sub">
                {fmtNum(usageData?.usage?.tiga_puluh_hari?.permintaan || 0)} requests ·{" "}
                {fmtNum(usageData?.usage?.tiga_puluh_hari?.masuk || 0)} in /{" "}
                {fmtNum(usageData?.usage?.tiga_puluh_hari?.keluar || 0)} out
              </p>
            </div>
            <div className="kpi-box ok">
              <p className="kpi-box-label">All Time</p>
              <p className="kpi-box-nilai">{fmtNum(usageData?.usage?.total?.total || 0)}</p>
              <p className="kpi-box-sub">
                {fmtNum(usageData?.usage?.total?.permintaan || 0)} requests ·{" "}
                {fmtNum(usageData?.usage?.total?.masuk || 0)} in / {fmtNum(usageData?.usage?.total?.keluar || 0)} out
              </p>
            </div>
          </div>

          <section className="wz-card">
            <div className="wz-card-head">
              <h2>Token Consumption by Connection &amp; Model</h2>
            </div>
            <div className="gulir">
              <table>
                <thead>
                  <tr>
                    <th>Connection</th>
                    <th>Model</th>
                    <th className="kanan">Requests</th>
                    <th className="kanan">Input Tokens</th>
                    <th className="kanan">Output Tokens</th>
                    <th className="kanan">Total Tokens</th>
                    <th>Last Used ({usageData?.zona_label || "WITA"})</th>
                  </tr>
                </thead>
                <tbody>
                  {usageData?.usage?.per_model?.length ? (
                    usageData.usage.per_model.map((row: any, i: number) => (
                      <tr key={i}>
                        <td>{row.koneksi_nama || "—"}</td>
                        <td className="mono">{row.model || "—"}</td>
                        <td className="kanan">{fmtNum(row.permintaan)}</td>
                        <td className="kanan">{fmtNum(row.masuk)}</td>
                        <td className="kanan">{fmtNum(row.keluar)}</td>
                        <td className="kanan tebal">{fmtNum(row.total)}</td>
                        <td className="nowrap">{row.terakhir_lokal || "—"}</td>
                      </tr>
                    ))
                  ) : (
                    <tr className="kosong">
                      <td colSpan={7}>No AI requests recorded yet.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {tab === "koneksi" && user?.hak.kelola_ai && (
        <>
          <section className="wz-card">
            <div className="wz-card-head">
              <h2>Add AI API Connection</h2>
            </div>
            <form className="model-form" onSubmit={addConnection}>
              <div className="model-form-grid">
                <label>
                  <span>AI Provider</span>
                  <select value={newProvider} onChange={(e) => setNewProvider(e.target.value)} disabled={busyConn}>
                    {(connData?.providers || []).map((pr: any) => (
                      <option key={pr.id} value={pr.id}>
                        {pr.label}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  <span>Connection Name</span>
                  <input
                    type="text"
                    value={newNama}
                    onChange={(e) => setNewNama(e.target.value)}
                    placeholder={hint.name}
                    disabled={busyConn}
                  />
                </label>
                <label>
                  <span>API Key</span>
                  <PasswordInput
                    eyeLabel="API key"
                    value={newApiKey}
                    onChange={(e) => setNewApiKey(e.target.value)}
                    placeholder={hint.key}
                    disabled={busyConn}
                  />
                </label>
                <label>
                  <span>Default Model (optional)</span>
                  <input
                    type="text"
                    value={newModel}
                    onChange={(e) => setNewModel(e.target.value)}
                    placeholder={hint.model}
                    disabled={busyConn}
                  />
                </label>
              </div>

              <details className="opsi-lanjutan" open={newProvider === "openai_compat"}>
                <summary>Custom Base URL (required for Ollama / self-hosted OpenAI-compatible)</summary>
                <div className="opsi-lanjutan-isi">
                  <input
                    type="text"
                    value={newBaseUrl}
                    onChange={(e) => setNewBaseUrl(e.target.value)}
                    placeholder={hint.url}
                    disabled={busyConn}
                  />
                </div>
              </details>

              <label className="cek-baris">
                <input
                  type="checkbox"
                  checked={newAktif}
                  onChange={(e) => setNewAktif(e.target.checked)}
                  disabled={busyConn}
                />
                <span>Set as default connection for Dashboard &amp; Telegram</span>
              </label>

              <div className="aksi-form akhir">
                <button type="submit" className="utama sedang" disabled={busyConn}>
                  {busyConn ? "Validating & Saving…" : "Save AI Connection"}
                </button>
              </div>
            </form>
          </section>

          <section className="wz-card">
            <div className="wz-card-head">
              <h2>Configured AI Connections</h2>
            </div>
            <div className="gulir">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Provider</th>
                    <th>API Key</th>
                    <th>Default Model</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {connData?.ai_list?.profil?.length ? (
                    connData.ai_list.profil.map((p: any) => {
                      const pickedModel = modelEdits[p.id] ?? p.model;
                      return (
                        <tr key={p.id} className={p.aktif ? "baris-aktif" : ""}>
                          <td className="tebal">{p.nama}</td>
                          <td>{p.provider_label}</td>
                          <td className="mono">{p.kunci_samar || "—"}</td>
                          <td>
                            <div className="aksi-kilat">
                              <select
                                value={pickedModel}
                                onChange={(e) => setModelEdits((prev) => ({ ...prev, [p.id]: e.target.value }))}
                                disabled={busyConn || p.dari_env}
                              >
                                {(p.models?.length ? p.models : [p.model]).map((m: string) => (
                                  <option key={m} value={m}>
                                    {m}
                                  </option>
                                ))}
                              </select>
                              {!p.dari_env && pickedModel !== p.model && (
                                <button
                                  type="button"
                                  disabled={busyConn}
                                  onClick={() =>
                                    connAction(`/api/ai/connections/${encodeURIComponent(p.id)}/model`, "PATCH", {
                                      model: pickedModel,
                                    })
                                  }
                                >
                                  Save
                                </button>
                              )}
                            </div>
                          </td>
                          <td>
                            {p.aktif ? (
                              <span className="lencana ok">Default</span>
                            ) : (
                              <span className="lencana netral">Standby</span>
                            )}
                          </td>
                          <td>
                            <div className="aksi-baris">
                              {!p.aktif && !p.dari_env && (
                                <button
                                  type="button"
                                  disabled={busyConn}
                                  onClick={() =>
                                    connAction(`/api/ai/connections/${encodeURIComponent(p.id)}/activate`, "POST")
                                  }
                                >
                                  Set Default
                                </button>
                              )}
                              <button
                                type="button"
                                disabled={busyConn}
                                onClick={() =>
                                  connAction(`/api/ai/connections/${encodeURIComponent(p.id)}/test`, "POST")
                                }
                              >
                                Test
                              </button>
                              {!p.dari_env && (
                                <>
                                  <button
                                    type="button"
                                    disabled={busyConn}
                                    onClick={() =>
                                      connAction(`/api/ai/connections/${encodeURIComponent(p.id)}/refresh`, "POST")
                                    }
                                  >
                                    Refresh Models
                                  </button>
                                  <button
                                    type="button"
                                    className="bahaya"
                                    disabled={busyConn}
                                    onClick={() => {
                                      if (window.confirm(`Delete AI connection “${p.nama}”?`)) {
                                        connAction(`/api/ai/connections/${encodeURIComponent(p.id)}`, "DELETE");
                                      }
                                    }}
                                  >
                                    Delete
                                  </button>
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  ) : (
                    <tr className="kosong">
                      <td colSpan={6}>No AI API connections configured yet.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </Layout>
  );
};
