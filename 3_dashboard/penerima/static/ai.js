/* Pemilih provider & model AI dinamis tanpa inline script (patuh CSP default-src 'self'). */
(function () {
  function isiModel(box) {
    var raw = box.getAttribute("data-ai-profil");
    if (!raw) return;
    var profil;
    try { profil = JSON.parse(raw); } catch (e) { return; }
    var selProf = box.querySelector('select[name="profil_id"]');
    var selMod = box.querySelector('select[name="model_pilih"]');
    var inpKustom = box.querySelector('input[name="model_kustom"]');
    var wrapKustom = box.querySelector('[data-ai-kustom-bungkus]') || inpKustom;
    if (!selMod || !profil.length) return;

    function toggleKustom(fokus) {
      if (!inpKustom) return;
      var kustom = selMod.value === "__kustom__";
      if (wrapKustom) wrapKustom.hidden = !kustom;
      inpKustom.hidden = !kustom;
      if (kustom && fokus) inpKustom.focus();
      else if (!kustom) inpKustom.value = "";
    }

    function segarkanSelect() {
      var pid = selProf ? selProf.value : profil[0].id;
      var target = profil.find(function (x) { return x.id === pid; }) || profil[0];
      var daftar = Array.isArray(target.models) && target.models.length ? target.models : [target.model];
      var pilihanLama = selMod.getAttribute("data-model-awal") || target.model;
      selMod.innerHTML = "";
      daftar.forEach(function (m) {
        var opt = document.createElement("option");
        opt.value = m;
        opt.textContent = m;
        if (m === pilihanLama) opt.selected = true;
        selMod.appendChild(opt);
      });
      var optLain = document.createElement("option");
      optLain.value = "__kustom__";
      optLain.textContent = "Enter custom model ID...";
      selMod.appendChild(optLain);
      toggleKustom(false);
      selMod.removeAttribute("data-model-awal");
    }

    if (selProf) {
      selProf.addEventListener("change", segarkanSelect);
    }
    if (inpKustom) {
      selMod.addEventListener("change", function () { toggleKustom(true); });
    }
    segarkanSelect();
  }

  function aturFormTambah(form) {
    var selProv = form.querySelector("[data-ai-provider]");
    var inpKey = form.querySelector("[data-ai-apikey]");
    var inpMod = form.querySelector("[data-ai-model]");
    var boxUrl = form.querySelector("[data-ai-baseurl-box]");
    var lblUrl = form.querySelector("[data-ai-baseurl-label]");
    var inpUrl = form.querySelector("[data-ai-baseurl]");
    if (!selProv) return;

    var petunjuk = {
      openai: { key: "sk-proj-... or sk-...", model: "Auto-detected (e.g. gpt-4o-mini)", url: "https://api.openai.com/v1/chat/completions", wajibUrl: false, wajibKey: true },
      openrouter: { key: "sk-or-v1-...", model: "Auto-detected (e.g. openrouter/auto or openrouter/free)", url: "https://openrouter.ai/api/v1/chat/completions", wajibUrl: false, wajibKey: true },
      gemini: { key: "AIza...", model: "Auto-detected (e.g. gemini-2.5-flash)", url: "Default Google Gemini endpoint", wajibUrl: false, wajibKey: true },
      anthropic: { key: "sk-ant-...", model: "Auto-detected (e.g. claude-3-5-haiku-latest)", url: "https://api.anthropic.com/v1/messages", wajibUrl: false, wajibKey: true },
      groq: { key: "gsk_...", model: "Auto-detected (e.g. llama-3.3-70b-versatile)", url: "https://api.groq.com/openai/v1/chat/completions", wajibUrl: false, wajibKey: true },
      deepseek: { key: "sk-...", model: "Auto-detected (e.g. deepseek-chat)", url: "https://api.deepseek.com/v1/chat/completions", wajibUrl: false, wajibKey: true },
      openai_compat: { key: "API key (optional for local Ollama)", model: "Auto-detected or custom model ID", url: "https://api.example.com/v1 or http://127.0.0.1:11434/v1", wajibUrl: true, wajibKey: false }
    };

    function sinkron() {
      var cfg = petunjuk[selProv.value] || petunjuk.openai;
      if (inpKey) {
        inpKey.placeholder = cfg.key;
        inpKey.required = cfg.wajibKey;
      }
      if (inpMod) inpMod.placeholder = cfg.model;
      if (inpUrl) {
        inpUrl.placeholder = cfg.url;
        inpUrl.required = cfg.wajibUrl;
      }
      if (boxUrl && cfg.wajibUrl) boxUrl.open = true;
      if (lblUrl) {
        lblUrl.textContent = cfg.wajibUrl
          ? "Base URL (required for Custom / Ollama)"
          : "Custom Base URL (optional — pre-configured for selected provider)";
      }
    }

    selProv.addEventListener("change", sinkron);
    sinkron();
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-ai-pemilih]").forEach(isiModel);
    document.querySelectorAll("[data-ai-tambah-form]").forEach(aturFormTambah);
    document.querySelectorAll("[data-ai-contoh]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var card = btn.closest(".ai-chat-card") || btn.closest("form") || document;
        var ta = card.querySelector('textarea[name="pertanyaan"]');
        if (ta) {
          ta.value = btn.getAttribute("data-ai-contoh") || "";
          ta.focus();
        }
      });
    });
  });
})();
