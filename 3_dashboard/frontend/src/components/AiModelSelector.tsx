import React, { useEffect } from "react";
import type { AiList } from "../api/types";

export const AiModelSelector: React.FC<{
  aiList: AiList | null | undefined;
  profilId: string;
  model: string;
  onProfilChange: (id: string) => void;
  onModelChange: (m: string) => void;
}> = ({ aiList, profilId, model, onProfilChange, onModelChange }) => {
  const profils = aiList?.profil || [];
  const activeProf = profils.find((p) => p.id === profilId) || profils.find((p) => p.aktif) || profils[0] || null;
  const models = activeProf?.models?.length ? activeProf.models : activeProf?.model ? [activeProf.model] : [];
  const isCustom = Boolean(model && !models.includes(model));

  useEffect(() => {
    if (!profilId && activeProf) {
      onProfilChange(activeProf.id);
      if (!model && activeProf.model) onModelChange(activeProf.model);
    }
  }, [profilId, activeProf, model, onProfilChange, onModelChange]);

  if (!profils.length) return null;

  return (
    <div className="ai-pemilih">
      <label>
        <span>Connection</span>
        <select
          value={activeProf?.id || ""}
          onChange={(e) => {
            const nextId = e.target.value;
            onProfilChange(nextId);
            const found = profils.find((p) => p.id === nextId);
            if (found) onModelChange(found.model || (found.models && found.models[0]) || "");
          }}
        >
          {profils.map((p) => (
            <option key={p.id} value={p.id}>
              {p.nama} ({p.provider_label})
            </option>
          ))}
        </select>
      </label>

      <label>
        <span>Model</span>
        <select
          value={isCustom ? "__custom__" : model || activeProf?.model || ""}
          onChange={(e) => {
            if (e.target.value === "__custom__") {
              onModelChange(model || activeProf?.model || "");
            } else {
              onModelChange(e.target.value);
            }
          }}
        >
          {models.map((m) => (
            <option key={m} value={m}>
              {m}
            </option>
          ))}
          <option value="__custom__">Custom model ID…</option>
        </select>
      </label>

      {isCustom && (
        <label>
          <span>Custom Model</span>
          <input
            type="text"
            value={model}
            onChange={(e) => onModelChange(e.target.value)}
            placeholder="e.g. openai/gpt-4o-mini"
          />
        </label>
      )}
    </div>
  );
};
