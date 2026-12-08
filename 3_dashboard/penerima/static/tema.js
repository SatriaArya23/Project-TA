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

    document.querySelectorAll("[data-pratinjau-font]").forEach(function (sel) {
      sel.addEventListener("change", function () {
        var jenis = sel.getAttribute("data-pratinjau-font");
        if (jenis === "ui") akar.setAttribute("data-font", sel.value);
        else if (jenis === "logo") akar.setAttribute("data-logo-font", sel.value);
      });
    });
  });
})();
