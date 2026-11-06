/* PHP2Shell Guard — interaksi frontend */

/* ---------- Modal ---------- */
function openModal(id) {
  const src = document.getElementById(id);
  if (!src) return;
  document.getElementById("modalBody").innerHTML = "";
  const content = src.cloneNode(true);
  content.hidden = false;
  content.id = "";
  content.classList.add("modal-content");
  document.getElementById("modalBody").appendChild(content);
  document.getElementById("modalTitle").textContent =
    (content.dataset.title || src.dataset.title || "Formulir");
  document.getElementById("modalBackdrop").hidden = false;
  const first = content.querySelector("input, textarea, select");
  if (first) first.focus();
}

function closeModal() {
  document.getElementById("modalBackdrop").hidden = true;
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeModal();
});

document.addEventListener("click", (e) => {
  if (e.target.id === "modalBackdrop") closeModal();
});

/* ---------- Konfirmasi hapus ---------- */
document.addEventListener("submit", (e) => {
  const msg = e.target.getAttribute("data-confirm");
  if (msg && !confirm(msg)) e.preventDefault();
});

/* ---------- Salin teks ---------- */
function copyText(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    const old = btn.textContent;
    btn.textContent = "Tersalin ✓";
    setTimeout(() => (btn.textContent = old), 1500);
  });
}

/* ---------- Tabs settings ---------- */
function activateTab(name) {
  document.querySelectorAll(".tab").forEach((t) =>
    t.classList.toggle("active", t.dataset.tab === name)
  );
  document.querySelectorAll(".tab-panel").forEach((p) =>
    p.classList.toggle("active", p.id === "tab-" + name)
  );
}

document.addEventListener("click", (e) => {
  const tab = e.target.closest(".tab");
  if (!tab) return;
  e.preventDefault();
  activateTab(tab.dataset.tab);
  history.replaceState(null, "", tab.getAttribute("href"));
});

/* ---------- Sidebar mobile ---------- */
const menuToggle = document.getElementById("menuToggle");
if (menuToggle) {
  menuToggle.addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });
}

/* ---------- Auto-hide flash ---------- */
setTimeout(() => {
  document.querySelectorAll(".flash-stack .flash").forEach((el) => {
    if (el.querySelector(".reveal-key")) return; // kunci API jangan hilang
    el.style.transition = "opacity .4s";
    el.style.opacity = "0";
    setTimeout(() => el.remove(), 420);
  });
}, 6000);

/* ---------- Polling status scan ---------- */
function scanPoll(scanId, total) {
  const bar = document.getElementById("progressBar");
  const text = document.getElementById("progressText");
  const badge = document.getElementById("statusBadge");
  const panel = document.getElementById("progressPanel");
  const body = document.getElementById("resultsBody");

  async function tick() {
    try {
      const res = await fetch(`/scans/${scanId}/status`);
      if (!res.ok) return;
      const data = await res.json();
      const pct = data.total ? Math.round((100 * data.completed) / data.total) : 0;
      if (bar) bar.style.width = pct + "%";
      if (text) text.textContent = `${data.completed}/${data.total} target · ${data.vulnerable} rentan`;
      if (badge) badge.textContent = data.status;
      if (badge) badge.className = "badge " + data.status;

      // Tambahkan baris hasil terbaru yang belum ada
      if (body && data.latest && data.latest.length) {
        const known = new Set(
          Array.from(body.querySelectorAll("td:nth-child(2)")).map((td) =>
            td.textContent.trim()
          )
        );
        // tampilkan 30 terbaru secara ringkas bila tabel masih kosong placeholder
        if (body.dataset.polling !== "1") {
          body.dataset.polling = "1";
          body.innerHTML = "";
          data.latest
            .slice()
            .reverse()
            .forEach((r) => body.appendChild(rowFor(r)));
        } else {
          data.latest
            .slice()
            .reverse()
            .slice(0, 3)
            .forEach((r) => {
              if (!known.has(r.target)) body.prepend(rowFor(r));
            });
        }
      }

      if (data.status === "done" || data.status === "failed") {
        if (panel) panel.hidden = true;
        if (badge) badge.className = "badge " + data.status;
        // muat ulang untuk menampilkan ringkasan & rekomendasi final
        setTimeout(() => location.reload(), 900);
        return;
      }
    } catch (err) {
      /* jaring pengaman: coba lagi pada tick berikutnya */
    }
    setTimeout(tick, 1600);
  }

  function rowFor(r) {
    const tr = document.createElement("tr");
    const labels = {
      VULNERABLE: "RENTAN", FIXED: "AMAN", NO_SIGNAL: "TIDAK ADA SINYAL",
      UNKNOWN: "TIDAK DIKETAHUI", NOT_PHP: "PHP TIDAK TERDETEKSI",
      INCONCLUSIVE: "TIDAK KONKLUSIF", ERROR: "GAGAL"
    };
    tr.innerHTML = `
      <td><span class="badge verdict ${r.verdict}">${labels[r.verdict] || r.verdict}</span></td>
      <td class="mono">${r.target}</td>
      <td>${r.php_version || "-"}</td>
      <td class="hint">${r.sapi || "-"}</td>
      <td class="reason">${r.reason || "-"}</td>
      <td class="hint">${r.duration_ms || 0} ms</td>`;
    return tr;
  }

  tick();
}
