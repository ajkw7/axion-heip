// Business/app logic, separate from style.css (how glass surfaces are
// painted). In a real app this is where results from a Rust command —
// itself calling into a C++ backend via `cxx`, mirroring this workspace's
// `heip-ffi` — would come back and update the DOM; the DOM never talks to
// the backend directly, only through invoke().

// Builds the moving background strip the glass panels blur live. Six
// unique cards, duplicated once — `translateX(-50%)` in the CSS marquee
// animation then loops seamlessly, since the second half is identical to
// the first.
const HUES = [260, 200, 160, 20, 320, 40];
const track = document.getElementById("stripTrack");
for (let rep = 0; rep < 2; rep++) {
  for (const hue of HUES) {
    const card = document.createElement("div");
    card.className = "strip-card";
    card.style.setProperty("--hue", hue);
    track.appendChild(card);
  }
}

const root = document.documentElement;
const themeBtn = document.getElementById("themeBtn");
themeBtn.addEventListener("click", () => {
  const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  themeBtn.textContent = next === "dark" ? "🌙 Dark" : "☀️ Light";
});

const preview = document.getElementById("previewCard");
const materialButtons = document.querySelectorAll("#materialPicker [data-select-material]");
materialButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    preview.setAttribute("data-material", btn.getAttribute("data-select-material"));
    materialButtons.forEach((b) => b.classList.toggle("selected", b === btn));
  });
});

// Proves the Rust <-> JS bridge actually works, the same way main.rs's
// native-backdrop probe proved platform integration in the Slint version.
// window.__TAURI__ only exists because tauri.conf.json sets
// app.withGlobalTauri: true — without that this would need an npm-built
// `import { invoke } from "@tauri-apps/api/core"`, which this prototype
// deliberately avoids to keep Node out of the toolchain entirely.
const backendBtn = document.getElementById("backendBtn");
window.__TAURI__.core
  .invoke("backend_status")
  .then((status) => {
    backendBtn.textContent = status;
  })
  .catch((err) => {
    backendBtn.textContent = "Backend error: " + err;
  });
