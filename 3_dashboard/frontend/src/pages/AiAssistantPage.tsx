import React, { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { apiFetch, fmtNum } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";
import { Icon } from "../components/Icons";
import { PasswordInput } from "../components/PasswordInput";

const SUGGESTION_CARDS = [
  {
    title: "24-hour threat overview",
    prompt: "Summarize the top security threats in the last 24 hours",
  },
  {
    title: "Active firewall blocks",
    prompt: "Which IPs are currently blocked and why?",
  },
  {
    title: "Dual-IF model & rules",
    prompt: "Explain the active Dual-IF model thresholds and adaptation rules",
  },
  {
    title: "Near-threshold & server health",
    prompt: "Are there any near-threshold IPs to investigate and how is server health?",
  },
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

function renderInlineFormatted(text: string): React.ReactNode[] {
  const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return tokens.map((part, idx) => {
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return <strong key={idx}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return (
        <code key={idx} className="chat-inline-code">
          {part.slice(1, -1)}
        </code>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

const FormattedAiText: React.FC<{ content: string }> = ({ content }) => {
  const lines = (content || "").split("\n");
  const blocks: React.ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const raw = lines[i];
    const trimmed = raw.trim();

    if (!trimmed) {
      i++;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith("```")) {
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      blocks.push(
        <pre key={`code-${i}`} className="chat-code-block">
          <code>{codeLines.join("\n")}</code>
        </pre>
      );
      continue;
    }

    // Heading ### / ##
    const headingMatch = trimmed.match(/^(#{1,3})\s+(.+)$/);
    if (headingMatch) {
      blocks.push(
        <h4 key={`h-${i}`} className="chat-md-h">
          {renderInlineFormatted(headingMatch[2])}
        </h4>
      );
      i++;
      continue;
    }

    // Unordered list
    if (/^[-*•]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*•]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^[-*•]\s+/, ""));
        i++;
      }
      blocks.push(
        <ul key={`ul-${i}`} className="chat-md-list">
          {items.map((it, idx) => (
            <li key={idx}>{renderInlineFormatted(it)}</li>
          ))}
        </ul>
      );
      continue;
    }

    // Ordered list
    if (/^\d+[.)]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+[.)]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^\d+[.)]\s+/, ""));
        i++;
      }
      blocks.push(
        <ol key={`ol-${i}`} className="chat-md-list">
          {items.map((it, idx) => (
            <li key={idx}>{renderInlineFormatted(it)}</li>
          ))}
        </ol>
      );
      continue;
    }

    // Paragraph (collect consecutive non-special lines)
    const para: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !lines[i].trim().startsWith("```") &&
      !/^(#{1,3})\s+/.test(lines[i].trim()) &&
      !/^[-*•]\s+/.test(lines[i].trim()) &&
      !/^\d+[.)]\s+/.test(lines[i].trim())
    ) {
      para.push(lines[i].trim());
      i++;
    }
    blocks.push(
      <p key={`p-${i}`} className="chat-md-p">
        {renderInlineFormatted(para.join(" "))}
      </p>
    );
  }

  return <div className="chat-md">{blocks}</div>;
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
  const [pendingPrompt, setPendingPrompt] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [copiedId, setCopiedId] = useState<number | null>(null);

  const threadEndRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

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
      const profs = res.ai_list?.profil || [];
      if (profs.length) {
        const def = profs.find((p: any) => p.aktif) || profs[0];
        setChatProfil((cur) => cur || def.id);
        setChatModel((cur) => cur || def.model || (def.models && def.models[0]) || "");
      }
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

  useEffect(() => {
    if (tab === "chat") {
      threadEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
    }
  }, [tab, chatData?.riwayat?.length, pendingPrompt]);

  const sendChat = async (e?: React.FormEvent, overrideText?: string) => {
    if (e) e.preventDefault();
    const q = (overrideText ?? question).trim();
    if (!q || sending) return;
    setSending(true);
    setPendingPrompt(q);
    setQuestion("");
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
      }));
    } catch (err: any) {
      setError(err?.message || "AI request failed.");
      setQuestion(q);
    } finally {
      setPendingPrompt(null);
      setSending(false);
    }
  };

  const resetChat = async () => {
    setError("");
    setOkMsg("");
    try {
      await apiFetch("/api/ai/chat/reset", { method: "POST" });
      await loadChat();
      textareaRef.current?.focus();
    } catch (err: any) {
      setError(err?.message || "Failed to reset chat.");
    }
  };

  const copyReply = async (id: number, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1600);
    } catch {
      /* clipboard unavailable */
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

  const profils = chatData?.ai_list?.profil || [];
  const activeProf = profils.find((p: any) => p.id === chatProfil) || profils.find((p: any) => p.aktif) || profils[0] || null;
  const profModels: string[] = activeProf?.models?.length
    ? activeProf.models
    : activeProf?.model
      ? [activeProf.model]
      : [];
  const hasConns = profils.length > 0;
  const messages = chatData?.riwayat || [];
  const isEmpty = messages.length === 0 && !pendingPrompt;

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
        <section className="chat-shell">
          {/* Clean minimalist model bar (like ChatGPT / Claude / Gemini) */}
          <div className="chat-topbar">
            <div className="chat-model-pickers">
              {hasConns ? (
                <>
                  <select
                    className="chat-select"
                    aria-label="AI Connection"
                    value={activeProf?.id || ""}
                    onChange={(e) => {
                      const nextId = e.target.value;
                      setChatProfil(nextId);
                      const found = profils.find((p: any) => p.id === nextId);
                      if (found) setChatModel(found.model || (found.models && found.models[0]) || "");
                    }}
                  >
                    {profils.map((p: any) => (
                      <option key={p.id} value={p.id}>
                        {p.nama}
                      </option>
                    ))}
                  </select>
                  <select
                    className="chat-select mono"
                    aria-label="AI Model"
                    value={chatModel || activeProf?.model || ""}
                    onChange={(e) => setChatModel(e.target.value)}
                  >
                    {profModels.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                </>
              ) : (
                <span className="redup kecil">No AI connection configured</span>
              )}
            </div>

            <button
              type="button"
              className="chat-new-btn"
              onClick={resetChat}
              disabled={sending || isEmpty}
            >
              <Icon name="plus" />
              <span>New chat</span>
            </button>
          </div>

          {/* Open scrollable conversation canvas */}
          <div className={`chat-scroll${isEmpty ? " kosong" : ""}`}>
            <div className="chat-column">
              {isEmpty ? (
                <div className="chat-welcome">
                  <span className="asuna-mark-stage login-pixel" aria-hidden="true">
                    <img className="asuna-mark-sprite" src="/asuna-idle-sprite.png" alt="ASUNA" />
                  </span>
                  <h2 className="chat-welcome-title">How can I help secure your server?</h2>
                  <div className="chat-suggest-grid">
                    {SUGGESTION_CARDS.map((card) => (
                      <button
                        key={card.title}
                        type="button"
                        className="chat-suggest-card"
                        disabled={sending || !hasConns}
                        onClick={() => sendChat(undefined, card.prompt)}
                      >
                        <strong>{card.title}</strong>
                        <span>{card.prompt}</span>
                      </button>
                    ))}
                  </div>
                </div>
              ) : (
                <>
                  {messages.map((m: any) =>
                    m.role === "user" ? (
                      <div key={m.id} className="chat-row chat-row-user">
                        <div className="chat-bubble-user">{m.konten}</div>
                      </div>
                    ) : (
                      <div key={m.id} className="chat-row chat-row-ai">
                        <div className="chat-ai-avatar" aria-hidden="true">
                          <Icon name="ai" />
                        </div>
                        <div className="chat-ai-body">
                          <FormattedAiText content={m.konten} />
                          <div className="chat-ai-foot">
                            <span className="mono">{m.model || "ASUNA AI"}</span>
                            {m.token_total > 0 && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span>
                                  {m.token_perkiraan ? "~" : ""}
                                  {fmtNum(m.token_total)} tokens
                                </span>
                              </>
                            )}
                            {m.waktu_lokal && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span>{m.waktu_lokal}</span>
                              </>
                            )}
                            <button
                              type="button"
                              className="chat-copy-btn"
                              title="Copy response"
                              onClick={() => copyReply(m.id, m.konten)}
                            >
                              <Icon name={copiedId === m.id ? "check" : "copy"} />
                              <span>{copiedId === m.id ? "Copied" : "Copy"}</span>
                            </button>
                          </div>
                        </div>
                      </div>
                    )
                  )}

                  {pendingPrompt && (
                    <>
                      <div className="chat-row chat-row-user">
                        <div className="chat-bubble-user">{pendingPrompt}</div>
                      </div>
                      <div className="chat-row chat-row-ai">
                        <div className="chat-ai-avatar" aria-hidden="true">
                          <Icon name="ai" />
                        </div>
                        <div className="chat-ai-body">
                          <div className="chat-thinking" aria-label="ASUNA AI is thinking">
                            <span />
                            <span />
                            <span />
                          </div>
                        </div>
                      </div>
                    </>
                  )}
                </>
              )}
              <div ref={threadEndRef} />
            </div>
          </div>

          {/* Quick suggested prompts (compact bar during active chat) + Floating pill composer */}
          <div className="chat-composer-wrap">
            {!isEmpty && (
              <div className="chat-quick-bar" aria-label="Suggested questions">
                {SUGGESTION_CARDS.map((card) => (
                  <button
                    key={card.title}
                    type="button"
                    className="chat-quick-chip"
                    disabled={sending || !hasConns}
                    onClick={() => sendChat(undefined, card.prompt)}
                  >
                    {card.title}
                  </button>
                ))}
              </div>
            )}
            <form className="chat-pill-box" onSubmit={(e) => sendChat(e)}>
              <textarea
                ref={textareaRef}
                className="chat-pill-input"
                rows={1}
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder={
                  hasConns
                    ? "Message ASUNA AI…"
                    : "Add an AI API connection in the API Connections tab first."
                }
                disabled={sending || !hasConns}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    sendChat();
                  }
                }}
              />
              <button
                type="submit"
                className="chat-send-btn"
                aria-label="Send message"
                title="Send message"
                disabled={sending || !question.trim() || !hasConns}
              >
                <Icon name="send" />
              </button>
            </form>
          </div>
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
