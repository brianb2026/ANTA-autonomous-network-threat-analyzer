// Statistics → Checkup report: what ANTA found, as one document to hand over (anta/checkup.py).
// The whole network for an IT client, or one device for its maker (with evidence toward ETSI EN
// 303 645). The window shows the fix list; the server builds the full HTML document (every network
// value escaped), saved as a self-contained file that prints to PDF from any browser.
"use strict";

const ckView = { device: "" };

TOOLS.checkup = (box) => {
  const all = invGet("checkup", "/api/checkup");
  const slot = ckView.device ? invGet(`checkup:${ckView.device}`, `/api/checkup?device=${encodeURIComponent(ckView.device)}`) : all;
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
  const lab = el("label", { class: "small" }, "Report on ");
  lab.append(pick);
  bar.append(lab);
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
  section(box, "What to fix", "worst first; click a row for its packets");
  dataTable(box, "checkup", [
    { label: "Priority", type: "text", get: (x) => x.label },
    { label: "Device", type: "text", get: (x) => x.devices.join(", ") },
    { label: "What", type: "text", get: (x) => x.what },
    { label: "Why", type: "text", get: (x) => x.why },
    { label: "What to do", type: "text", get: (x) => x.fix },
  ], r.findings, { onRow: (e, x) => { if (!x.evidence.startsWith("alert ")) RX.showPackets(x.evidence); } });
  box.append(el("p", { class: "muted small" }, `The saved report also lists ${r.kind === "device" ? "what the device sent out "
    + "and where" : "every device and what each sent out and where"}, and the recording's SHA-256: ${r.fingerprint || "none (live capture)"}.`));
};
