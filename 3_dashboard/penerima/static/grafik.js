// Tooltip + garis silang + grafik lalu lintas real-time bergulir (halaman Ringkasan).
// Tanpa pustaka eksternal dan tanpa atribut style di HTML (patuh CSP default-src 'self').
// Posisi tooltip diatur lewat CSSOM; tanpa JavaScript, grafik statis & <title> tetap berfungsi penuh.
document.addEventListener("DOMContentLoaded", function () {
  var SVG_NS = "http://www.w3.org/2000/svg";
  var KUNCI_MODE = "asuna-traffic-mode";
  var INTERVAL_MS = 3000;

  function buatSvg(tag, attrs) {
    var el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) { el.setAttribute(k, String(attrs[k])); });
    }
    return el;
  }

  function ikatTooltip(wadah) {
    var svg = wadah.querySelector("svg"), tip = wadah.querySelector("[data-tip-kotak]");
    var silang = wadah.querySelector("[data-silang]"), sorot = wadah.querySelector("[data-sorot]");
    if (!svg || !tip || !silang || !sorot) return;
    var lebarVB = svg.viewBox.baseVal.width || 1000;

    function tampil(r) {
      var x = parseFloat(r.dataset.x), y = parseFloat(r.dataset.y), skala = svg.clientWidth / lebarVB;
      var bagian = (r.dataset.tip || "").split("|");
      silang.setAttribute("x1", x); silang.setAttribute("x2", x);
      sorot.setAttribute("cx", x); sorot.setAttribute("cy", y);
      tip.textContent = "";
      var b = document.createElement("b"); b.textContent = bagian[1] || ""; tip.appendChild(b);
      tip.appendChild(document.createTextNode(bagian[0] || ""));
      tip.hidden = false;
      var kiri = x * skala, min = tip.offsetWidth / 2 + 4, maks = svg.clientWidth - tip.offsetWidth / 2 - 4;
      tip.style.left = Math.max(min, Math.min(maks, kiri)) + "px";
      tip.style.top = (y * skala) + "px";
      wadah.classList.add("sorot");
      wadah.dataset.hoverIdx = r.dataset.idx || "";
    }
    function sembunyi() {
      tip.hidden = true;
      wadah.classList.remove("sorot");
      delete wadah.dataset.hoverIdx;
    }

    var sasaran = wadah.querySelectorAll(".g-sasaran");
    sasaran.forEach(function (r, idx) {
      r.dataset.idx = String(idx);
      var t = r.querySelector("title"); if (t) t.remove();
      r.addEventListener("mouseenter", function () { tampil(r); });
    });
    svg.addEventListener("mouseleave", sembunyi);
    wadah._tampilIdx = function (idxStr) {
      if (!idxStr) return;
      var target = sasaran[parseInt(idxStr, 10)];
      if (target) tampil(target);
    };
  }

  document.querySelectorAll("[data-grafik]").forEach(ikatTooltip);

  function renderGaris(slot, g, kelas, ariaLabel, isLive) {
    var lama = slot.querySelector("[data-grafik]");
    var hoverIdx = (lama && lama.classList.contains("sorot")) ? lama.dataset.hoverIdx : "";

    var wadah = document.createElement("div");
    wadah.className = "grafik-garis" + (isLive ? " mode-live" : "");
    wadah.setAttribute("data-grafik", "");

    var svg = buatSvg("svg", {
      viewBox: "0 0 " + g.lebar + " " + g.tinggi,
      role: "img",
      "aria-label": ariaLabel
    });

    (g.garis || []).forEach(function (l, i) {
      svg.appendChild(buatSvg("line", {
        x1: g.kiri, x2: g.kanan, y1: l.y, y2: l.y,
        "class": i === 0 ? "g-dasar" : "g-garis"
      }));
      var t = buatSvg("text", {
        x: g.kiri - 8, y: (Number(l.y) + 4).toFixed(1),
        "class": "g-teks", "text-anchor": "end"
      });
      t.textContent = l.teks;
      svg.appendChild(t);
    });

    (g.label || []).forEach(function (l) {
      var t = buatSvg("text", {
        x: l.x, y: g.y_label,
        "class": "g-teks", "text-anchor": "middle"
      });
      t.textContent = l.teks;
      svg.appendChild(t);
    });

    if (g.area) {
      svg.appendChild(buatSvg("path", { d: g.area, "class": "g-area " + kelas }));
    }
    if (g.d) {
      svg.appendChild(buatSvg("path", { d: g.d, "class": "g-jalur " + kelas }));
    }
    if (g.akhir) {
      if (isLive) {
        svg.appendChild(buatSvg("circle", {
          cx: g.akhir.x, cy: g.akhir.y, r: 4,
          "class": "g-ujung-cincin " + kelas
        }));
      }
      svg.appendChild(buatSvg("circle", {
        cx: g.akhir.x, cy: g.akhir.y, r: 4,
        "class": "g-ujung " + kelas
      }));
    }

    svg.appendChild(buatSvg("line", {
      "class": "g-silang", x1: 0, x2: 0, y1: g.atas, y2: g.dasar, "data-silang": ""
    }));
    svg.appendChild(buatSvg("circle", {
      "class": "g-ujung g-sorot " + kelas, r: 4.5, cx: 0, cy: 0, "data-sorot": ""
    }));

    var tinggiS = g.dasar - g.atas;
    (g.sasaran || []).forEach(function (p) {
      var rect = buatSvg("rect", {
        "class": "g-sasaran",
        x: p.x, y: g.atas, width: p.w, height: tinggiS,
        "data-x": Number(p.x) + Number(p.w) / 2,
        "data-y": p.y,
        "data-tip": p.tip
      });
      svg.appendChild(rect);
    });

    var tip = document.createElement("div");
    tip.className = "g-tip";
    tip.setAttribute("data-tip-kotak", "");
    tip.hidden = true;

    wadah.appendChild(svg);
    wadah.appendChild(tip);
    slot.textContent = "";
    slot.appendChild(wadah);
    ikatTooltip(wadah);
    if (hoverIdx && wadah._tampilIdx) {
      wadah._tampilIdx(hoverIdx);
    }
  }

  function formatAngka(n) {
    try { return Number(n || 0).toLocaleString("en-US"); }
    catch (e) { return String(n || 0); }
  }

  // ------------------------------------------------------------------ Live Traffic Controller
  var kartu = document.querySelector("[data-live-traffic]");
  if (!kartu) return;

  var urlApi = kartu.dataset.liveUrl;
  var slotAliran = kartu.querySelector('[data-live-slot="aliran"]');
  var slotAnomali = kartu.querySelector('[data-live-slot="anomali"]');
  var statAliran = kartu.querySelector('[data-live-stat="aliran"]');
  var statAnomali = kartu.querySelector('[data-live-stat="anomali"]');
  var elDot = kartu.querySelector("[data-live-dot]");
  var elJudul = kartu.querySelector("[data-live-title]");
  var elSub = kartu.querySelector("[data-live-sub]");
  var elFlows = kartu.querySelector("[data-live-flows]");
  var tombolMode = kartu.querySelectorAll("[data-live-mode]");
  var elUpdated = document.querySelector("[data-live-updated]");
  var elHeartbeat = document.querySelector("[data-live-heartbeat]");
  var elTelegram = document.querySelector("[data-live-telegram]");

  // Simpan salinan grafik statis bawaan agar berpindah ke Static berlangsung instan
  var statisAliran = slotAliran ? slotAliran.firstElementChild.cloneNode(true) : null;
  var statisAnomali = slotAnomali ? slotAnomali.firstElementChild.cloneNode(true) : null;

  var mode = "statis";
  var timer = null;
  var sedangAmbil = false;

  function bacaPref() {
    try { return localStorage.getItem(KUNCI_MODE); } catch (e) { return null; }
  }
  function simpanPref(v) {
    try { localStorage.setItem(KUNCI_MODE, v); } catch (e) { /* storage blocked */ }
  }

  function hentikanTimer() {
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
  }

  function perbaruiTombol() {
    tombolMode.forEach(function (b) {
      var aktif = b.dataset.liveMode === mode;
      b.classList.toggle("aktif", aktif);
      b.setAttribute("aria-pressed", aktif ? "true" : "false");
    });
  }

  function pulihkanStatis() {
    hentikanTimer();
    if (elDot) elDot.hidden = true;
    if (elJudul) elJudul.textContent = "Hourly Traffic";
    if (elSub) elSub.textContent = kartu.dataset.staticSub || "";
    if (elFlows) elFlows.textContent = kartu.dataset.staticFlows || "";
    if (statAliran) statAliran.textContent = "";
    if (statAnomali) statAnomali.textContent = "";
    if (slotAliran && statisAliran) {
      slotAliran.textContent = "";
      var c1 = statisAliran.cloneNode(true);
      slotAliran.appendChild(c1);
      ikatTooltip(c1);
    }
    if (slotAnomali && statisAnomali) {
      slotAnomali.textContent = "";
      var c2 = statisAnomali.cloneNode(true);
      slotAnomali.appendChild(c2);
      ikatTooltip(c2);
    }
  }

  function tarikLive() {
    if (mode === "statis" || document.hidden || sedangAmbil) return;
    sedangAmbil = true;
    var reqMode = mode;
    fetch(urlApi + "?jendela=" + encodeURIComponent(reqMode), {
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Accept": "application/json" }
    })
      .then(function (resp) {
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        return resp.json();
      })
      .then(function (d) {
        if (mode !== reqMode || !d || !d.g_aliran || !d.g_anomali) return;
        if (elDot) {
          elDot.hidden = false;
          elDot.classList.toggle("diam", !d.sensor_aktif);
        }
        if (elJudul) elJudul.textContent = d.sensor_aktif ? "Live Traffic" : "Recent Traffic";
        if (elSub) elSub.textContent = d.label_jendela || "";
        if (elFlows) elFlows.textContent = formatAngka(d.total_aliran) + " flows";
        if (statAliran) statAliran.textContent = formatAngka(d.aliran_terakhir) + " " + (d.satuan_laju || "");
        if (statAnomali) statAnomali.textContent = formatAngka(d.total_anomali) + " total";
        if (slotAliran) {
          renderGaris(slotAliran, d.g_aliran, slotAliran.dataset.liveKelas || "s1",
            slotAliran.dataset.liveAria || "Flows inspected", true);
        }
        if (slotAnomali) {
          renderGaris(slotAnomali, d.g_anomali, slotAnomali.dataset.liveKelas || "s2",
            slotAnomali.dataset.liveAria || "Flagged anomalies", true);
        }
        if (elUpdated && d.diperbarui) elUpdated.textContent = "Updated to " + d.diperbarui;
        if (elHeartbeat && d.terakhir_lalu) elHeartbeat.textContent = d.terakhir_lalu;
        if (elTelegram) {
          var tag = elTelegram.querySelector(".wz-tag");
          if (tag) tag.textContent = d.telegram_aktif ? "Active" : "Inactive";
        }
      })
      .catch(function () { /* tetap pakai tampilan terakhir; coba lagi siklus berikutnya */ })
      .finally(function () { sedangAmbil = false; });
  }

  function aturMode(baru, simpanPilihan) {
    if (baru !== "5m" && baru !== "1j" && baru !== "statis") baru = "5m";
    mode = baru;
    if (simpanPilihan) simpanPref(mode);
    perbaruiTombol();
    if (mode === "statis") {
      pulihkanStatis();
      return;
    }
    if (elDot) elDot.hidden = false;
    if (elJudul) elJudul.textContent = "Live Traffic";
    hentikanTimer();
    tarikLive();
    timer = setInterval(tarikLive, INTERVAL_MS);
  }

  tombolMode.forEach(function (b) {
    b.addEventListener("click", function () {
      aturMode(b.dataset.liveMode, true);
    });
  });

  document.addEventListener("visibilitychange", function () {
    if (mode === "statis") return;
    if (document.hidden) {
      hentikanTimer();
    } else {
      tarikLive();
      hentikanTimer();
      timer = setInterval(tarikLive, INTERVAL_MS);
    }
  });

  // Bila pengguna membuka ?rentang=7h secara eksplisit, tampilkan 7 hari statis;
  // selain itu pakai preferensi terakhir (bawaan: Live 5m).
  var rentangUrl = "";
  try { rentangUrl = new URLSearchParams(window.location.search).get("rentang") || ""; } catch (e) {}
  var pref = bacaPref();
  if (rentangUrl === "7h") {
    aturMode("statis", false);
  } else {
    aturMode(pref || "5m", false);
  }
});
