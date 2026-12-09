// Light/dark theme + left sidebar drawer & collapse toggle. Runs in <head> before paint (no flash).
(function () {
  var KUNCI_TEMA = "nids-tema", KUNCI_SISI = "nids-sisi";
  var akar = document.documentElement;
  function baca(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function simpan(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* storage blocked */ } }

  var gelapSistem = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  akar.setAttribute("data-theme", baca(KUNCI_TEMA) || (gelapSistem ? "dark" : "light"));
  if (baca(KUNCI_SISI) === "ciut") akar.setAttribute("data-sisi", "ciut");

  function layarKecil() { return window.matchMedia("(max-width: 960px)").matches; }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-ganti-tema]").forEach(function (b) {
      b.addEventListener("click", function () {
        var baru = akar.getAttribute("data-theme") === "dark" ? "light" : "dark";
        akar.setAttribute("data-theme", baru);
        simpan(KUNCI_TEMA, baru);
      });
    });

    document.querySelectorAll("[data-ganti-sisi]").forEach(function (b) {
      b.addEventListener("click", function (ev) {
        ev.stopPropagation();
        var s = akar.getAttribute("data-sisi");
        if (layarKecil()) {
          akar.setAttribute("data-sisi", s === "buka" ? "" : "buka");
        } else {
          var baru = s === "ciut" ? "" : "ciut";
          akar.setAttribute("data-sisi", baru);
          simpan(KUNCI_SISI, baru);
        }
      });
    });

    document.querySelectorAll("[data-tutup-sisi]").forEach(function (el) {
      el.addEventListener("click", function () {
        if (akar.getAttribute("data-sisi") === "buka") akar.setAttribute("data-sisi", "");
      });
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && akar.getAttribute("data-sisi") === "buka") {
        akar.setAttribute("data-sisi", "");
      }
    });

    document.addEventListener("click", function (ev) {
      if (akar.getAttribute("data-sisi") === "buka" && !ev.target.closest(".sisi")) {
        akar.setAttribute("data-sisi", "");
      }
    });

    document.querySelectorAll("[data-lihat-sandi]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var targetId = btn.getAttribute("aria-controls");
        var inp = targetId ? document.getElementById(targetId) : btn.parentElement.querySelector("input");
        if (!inp) return;
        var tampil = inp.type === "password";
        inp.type = tampil ? "text" : "password";
        btn.classList.toggle("terlihat", tampil);
        btn.setAttribute("aria-pressed", tampil ? "true" : "false");
        btn.setAttribute("aria-label", tampil ? "Hide password" : "Show password");
        btn.setAttribute("title", tampil ? "Hide password" : "Show password");
      });
    });

    document.querySelectorAll("[data-isi-chat-id]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var inp = document.getElementById("tg-chat-id");
        if (!inp) return;
        inp.value = btn.dataset.isiChatId || "";
        inp.focus();
      });
    });

    var splash = document.getElementById("asuna-splash");
    if (splash) {
      var segs = splash.querySelectorAll(".asuna-pxbar-seg");
      var bar = splash.querySelector(".asuna-pxbar");
      var msgEl = document.getElementById("asuna-splash-msg");
      var pctEl = document.getElementById("asuna-splash-pct");
      var pesanTahap = ["INITIALIZING ASUNA...", "SCANNING NETWORK...", "SYNCING SENSORS...", "READY!"];
      var kurangGerak = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      var selesai = false;
      function tutupSplash() {
        if (selesai) return;
        selesai = true;
        splash.classList.add("selesai");
        setTimeout(function () {
          if (splash.parentNode) splash.parentNode.removeChild(splash);
        }, 260);
      }
      splash.addEventListener("click", tutupSplash);
      document.addEventListener("keydown", function (ev) {
        if (ev.key === "Escape") tutupSplash();
      }, { once: true });

      if (kurangGerak) {
        segs.forEach(function (s) { s.classList.add("nyala"); });
        if (bar) bar.setAttribute("aria-valuenow", "100");
        if (pctEl) pctEl.textContent = "100%";
        if (msgEl) msgEl.textContent = "READY!";
        setTimeout(tutupSplash, 320);
      } else {
        var total = segs.length || 12;
        var idx = 0;
        var jeda = 135;
        function maju() {
          if (selesai) return;
          if (idx < total) {
            segs[idx].classList.add("nyala");
            idx += 1;
            var pct = Math.round((idx / total) * 100);
            if (bar) bar.setAttribute("aria-valuenow", String(pct));
            if (pctEl) pctEl.textContent = pct + "%";
            if (msgEl) {
              var mi = idx >= total ? 3 : Math.min(2, Math.floor((idx / total) * 3));
              msgEl.textContent = pesanTahap[mi];
            }
            setTimeout(maju, idx === total ? 240 : jeda);
          } else {
            tutupSplash();
          }
        }
        setTimeout(maju, 90);
      }
    }
  });
})();
