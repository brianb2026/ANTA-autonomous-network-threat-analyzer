// Statistics → Checkup report: what ANTA found, as one document to hand over (anta/checkup.py).
// The whole network for an IT client, or one device for its maker (with evidence toward ETSI EN
// 303 645). The window shows the fix list; the server builds the full HTML document (every network
// value escaped), saved as a self-contained file that prints to PDF from any browser.
"use strict";

const ckView = { device: "", since: "", site: null };

TOOLS.checkup = (box) => {
  const all = invGet("checkup", "/api/checkup");
  const q = new URLSearchParams();
  if (ckView.device) q.set("device", ckView.device);
  if (ckView.since) q.set("since", ckView.since);
  if (ckView.site !== null) q.set("site", ckView.site);
  const slot = q.toString() ? invGet(`checkup:${q}`, `/api/checkup?${q}`) : all;
  box.append(el("p", { class: "tool-note" }, "One report to hand over: for an IT client, the whole network's fix list, devices "
    + "and what left the network; for a device's maker, one device's findings with evidence toward ETSI EN 303 645. Every "
    + "finding names the filter that shows its packets, and the report carries the recording's SHA-256. Passwords are never "
    + "included."));
  const bar = el("div", { class: "ck-bar" });
  const pick = el("select");
  pick.append(el("option", { value: "" }, "The whole network (for an IT client)"));
  for (const dv of (all.data && all.data.report.devices) || []) {
    pick.append(el("option", { value: dv.ip }, `Device report: ${dv.ip}${dv.name ? ` (${dv.name})` : ""}`));
  }
  pick.value = ckView.device;
  pick.addEventListener("change", () => { ckView.device = pick.value; RX.rerender(); });
  const site = el("input", { type: "text", maxlength: "80", placeholder: "e.g. Acme Dental, main office", size: "24" });
  site.value = ckView.site ?? ((all.data && all.data.report.site) || "");
  site.addEventListener("change", () => { ckView.site = site.value.trim(); ckView.since = ""; RX.rerender(); });
  const sl = el("label", { class: "small" }, "Site or client ");
  sl.append(site);
  bar.append(sl);
  const lab = el("label", { class: "small" }, "Report on ");
  lab.append(pick);
  bar.append(lab);
  const earlier = ((slot.data || all.data) || {}).history || [];  // (the newest answer: the site may have just changed)
  if (earlier.length) {  // (earlier checkups ANTA kept: their findings only)
    const cmp = el("select");
    cmp.append(el("option", { value: "" }, "Don't compare"));
    for (const h of earlier) {
      cmp.append(el("option", { value: h.id }, `The checkup of ${h.first ? quietWhen(h.first) : "an earlier recording"} `
        + `(${h.names.join(", ")}, ${h.findings} finding${h.findings === 1 ? "" : "s"})`));
    }
    cmp.value = ckView.since;
    cmp.addEventListener("change", () => { ckView.since = cmp.value; RX.rerender(); });
    const cl = el("label", { class: "small" }, "Compare with ");
    cl.append(cmp);
    bar.append(cl);
  }
  box.append(bar);
  if (invPending(box, slot, "everything for the report")) return;
  const d = slot.data;
  const save = el("button", { type: "button", class: "tb tb-primary" }, "Save report…");
  save.addEventListener("click", async () => {
    try {
      await saveTextFile(d.file_name, "html", d.html);
    } catch (err) {
      save.textContent = `Could not save: ${err.message}`;
    }
  });
  const c = d.report.counts;
  bar.append(save, el("span", { class: "muted small" }, `${c[1]} to fix now · ${c[2]} to fix soon · open the saved file in a `
    + "browser and print it for a PDF"));
  const r = d.report;
  if (r.etsi) {
    section(box, "Evidence toward ETSI EN 303 645", "what this device's traffic shows; not a conformity assessment");
    dataTable(box, "checkup-etsi", [
      { label: "Provision", type: "text", get: (x) => `${x.id} ${x.title}` },
      { label: "Status", type: "text", get: (x) => x.status },
      { label: "What the traffic shows", type: "text", get: (x) => x.evidence },
    ], r.etsi, {});
  }
  if (r.since) {
    section(box, `Since the checkup of ${r.since.first ? quietWhen(r.since.first) : "an earlier recording"}`,
      "a finding no longer seen is fixed, or its device was off or quiet this time");
    const rows = [["No longer seen", "gone"], ["New", "new"], ["Still open", "still"]]
      .flatMap(([change, key]) => r.since[key].map((g) => ({ change, ...g })));
    dataTable(box, "checkup-since", [
      { label: "Change", type: "text", get: (x) => x.change },
      { label: "Priority", type: "text", get: (x) => x.label },
      { label: "What", type: "text", get: (x) => x.what },
      { label: "Device", type: "text", get: (x) => x.devices.slice(0, 10).join(", ") + (x.devices.length > 10 ? ` and ${x.devices.length - 10} more` : "") },
    ], rows, {});
  }
  section(box, "What to fix", "worst first; click a row for its packets");
  dataTable(box, "checkup", [
    { label: "Priority", type: "text", get: (x) => x.label },
    { label: "Device", type: "text", get: (x) => x.devices.slice(0, 10).join(", ") + (x.devices.length > 10 ? ` and ${x.devices.length - 10} more` : "") },
    { label: "What", type: "text", get: (x) => x.what },
    { label: "Why", type: "text", get: (x) => x.why },
    { label: "What to do", type: "text", get: (x) => x.fix },
  ], r.findings, { onRow: (e, x) => { if (!x.evidence.startsWith("alert ")) RX.showPackets(x.evidence); } });
  if (r.health.length) {
    section(box, "Connection health", "packets sent again (healthy: under 1%), attempts not answered, time to the internet");
    dataTable(box, "checkup-health", [
      { label: "Device", type: "text", get: (x) => x.ip },
      { label: "Connections", type: "num", get: (x) => x.connections },
      { label: "Sent again", type: "pct", get: (x) => x.resent / Math.max(x.packets, 1) },
      { label: "Not answered or refused", type: "num", get: (x) => x.failed },
      { label: "Round trip to the internet (ms)", type: "num", get: (x) => (x.rtt_ms === null ? null : Math.round(x.rtt_ms)) },
    ], r.health, { onRow: (e, x) => RX.showPackets(`ip.addr == ${x.ip} && tcp.analysis.retransmission`) });
  }
  // Who made the report: an IT provider's name and logo on every report they hand over.
  const brand = el("details", { class: "lint-passed" });
  brand.append(el("summary", {}, d.brand.by || d.brand.logo ? `Reports show ${d.brand.by ? `“${d.brand.by}”` : "your logo"}`
    : "Put your name and logo on reports"));
  const by = el("input", { type: "text", maxlength: "80", placeholder: "Your company's name", size: "28" });
  by.value = d.brand.by;
  const note = el("span", { class: "small muted" });
  const done = () => { invForget("checkup"); RX.rerender(); };
  by.addEventListener("change", async () => {
    try { await api("/api/settings", "PUT", { settings: { report_by: by.value } }); done(); } catch (err) { note.textContent = err.message; }
  });
  const logo = el("input", { type: "file", accept: "image/png,image/jpeg" });
  logo.addEventListener("change", () => {
    const f = logo.files[0];
    if (!f) return;
    if (f.size > 256 * 1024) { note.textContent = "That image is over 256 KB."; return; }
    const rd = new FileReader();
    rd.onload = async () => {
      try { await api("/api/report/logo", "PUT", { data: String(rd.result).split(",")[1] || "" }); done(); } catch (err) { note.textContent = err.message; }
    };
    rd.readAsDataURL(f);
  });
  const nl = el("label", { class: "small" }, "Name ");
  nl.append(by);
  const ll = el("label", { class: "small" }, "Logo (PNG or JPEG) ");
  ll.append(logo);
  brand.append(nl, ll);
  if (d.brand.logo) {
    const rm = el("button", { type: "button", class: "tb small" }, "Remove the logo");
    rm.addEventListener("click", async () => { await api("/api/report/logo", "PUT", { data: null }); done(); });
    brand.append(rm);
  }
  brand.append(note);
  box.append(brand);
  // Automatic checkups: during a live capture, a report saved every day or week.
  const auto = el("select", { "aria-label": "Make a checkup automatically" });
  for (const [h, label] of [[0, "Off"], [24, "Every day"], [168, "Every week"]]) auto.append(el("option", { value: String(h) }, label));
  if (![0, 24, 168].includes(d.auto.hours)) auto.append(el("option", { value: String(d.auto.hours) }, `Every ${d.auto.hours} hours`));
  auto.value = String(d.auto.hours);
  const autoNote = el("span", { class: "small muted" }, d.auto.hours ? `Saved in ${d.auto.dir}` : "");
  auto.addEventListener("change", async () => {
    try {
      const r = await api("/api/settings", "PUT", { settings: { auto_checkup_hours: Number(auto.value) } });
      d.auto.hours = r.settings.auto_checkup_hours;
      autoNote.textContent = d.auto.hours ? `Saved in ${d.auto.dir}` : "";
    } catch (err) { autoNote.textContent = err.message; }
  });
  const al = el("label", { class: "small" }, "During live captures, save a checkup ");
  al.append(auto);
  const autoBar = el("div", { class: "ck-bar" });
  autoBar.append(al, autoNote);
  box.append(autoBar);
  box.append(el("p", { class: "muted small" }, `The saved report also lists ${r.kind === "device" ? "what the device sent out "
    + "and where" : "every device and what each sent out and where"}, and the recording's SHA-256: ${r.fingerprint || "none (live capture)"}.`));
};
