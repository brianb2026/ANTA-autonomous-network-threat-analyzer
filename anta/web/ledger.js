// Statistics → What left (recorded): from the flow log ANTA keeps during live captures
// (anta/ledger.py), what each device sent out of the network between two times, to where,
// whether the record of it is intact, and whether the recorder was running throughout.
// Everything from the network is rendered with textContent only.
"use strict";

const ledgerView = { from: null, to: null };

function ledgerWhen(t) {
  return new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function ledgerInput(t) {  // epoch seconds -> the datetime-local field's local time
  const d = new Date(t * 1000);
  d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
  return d.toISOString().slice(0, 16);
}

TOOLS.ledger = (box) => {
  box.append(el("p", { class: "tool-note" }, "What left the network between two times, from the flow log ANTA keeps while it "
    + "records live: what each device sent out, to where, and how much was encrypted. Each line of the log is chained to "
    + "the one before, so a changed or deleted line shows; and while recording, ANTA notes every few minutes that it was "
    + "running, so a stretch with nothing in it means nothing happened, not that ANTA was off. Capture files opened later "
    + "aren't counted."));
  const bar = el("div", { class: "ck-bar" });
  const from = el("input", { type: "datetime-local" });
  const to = el("input", { type: "datetime-local" });
  if (ledgerView.from !== null) {
    from.value = ledgerInput(ledgerView.from);
    to.value = ledgerInput(ledgerView.to);
  }
  const ask = el("button", { type: "button", class: "tb tb-primary" }, "Show what left");
  ask.addEventListener("click", () => {
    const a = new Date(from.value).getTime() / 1000;
    const b = new Date(to.value).getTime() / 1000;
    if (!(a < b)) return;
    ledgerView.from = a;
    ledgerView.to = b;
    RX.rerender();
  });
  const fl = el("label", { class: "small" }, "From ");
  fl.append(from);
  const tl = el("label", { class: "small" }, "to ");
  tl.append(to);
  bar.append(fl, tl, ask);
  box.append(bar);

  // (until a stretch is chosen, the server picks it: the last day, or the demo's whole recording)
  const slot = invGet(`ledger:${ledgerView.from}:${ledgerView.to}`,
    ledgerView.from === null ? "/api/ledger" : `/api/ledger?from=${ledgerView.from}&to=${ledgerView.to}`);
  if (invPending(box, slot, "the flow log")) return;
  const d = slot.data;
  const c = d.chain;
  if (ledgerView.from === null) {
    from.value = ledgerInput(d.from);
    to.value = ledgerInput(d.to);
  }
  if (d.demo) {
    box.append(el("p", { class: "small quiet-warn" }, "This is the demo's own recording: ANTA records the demo as if it were "
      + "live, in a log kept apart from your real one and started fresh each time the demo runs."));
  }

  const proof = el("section", { class: "quiet-cert", "aria-label": "Is the record intact?" });
  if (!c.lines && !c.unsealed) {
    proof.append(el("p", { class: "quiet-claim" }, "The flow log is empty: nothing has been recorded live yet."));
  } else if (c.intact) {
    proof.append(el("p", { class: "quiet-claim" }, `The record is intact: ${fmtNum(c.lines)} lines, each following the one `
      + `written before it${c.starts_at > 1 ? ` (lines before ${fmtNum(c.starts_at)} were removed by the retention setting)` : ""}.`));
  } else {
    proof.append(el("p", { class: "quiet-claim quiet-warn" }, "The record was changed after it was written."));
    const ul = el("ul", { class: "small" });
    for (const p of c.problems) ul.append(el("li", {}, `${p.file}${p.line ? `, line ${p.line}` : ""}: ${p.what}`));
    for (const [a, b] of c.missing) ul.append(el("li", {}, a === b ? `Line ${fmtNum(a)} is missing.` : `Lines ${fmtNum(a)} to ${fmtNum(b)} are missing.`));
    proof.append(ul);
  }
  if (c.unsealed) proof.append(el("p", { class: "small muted" }, `${fmtNum(c.unsealed)} older lines were written before the log was chained and can't be checked.`));
  if (c.cut) {
    proof.append(el("p", { class: "small muted" }, `${fmtNum(c.cut)} line${c.cut === 1 ? " was" : "s were"} cut off mid-write when `
      + "ANTA stopped suddenly (a power cut or crash). The numbering shows nothing else is missing."));
  }
  if (c.head) {
    const keep = `ANTA flow log, line ${c.head.n}: SHA-256 ${c.head.h} (${new Date().toISOString()})`;
    const p = el("p", { class: "small" });
    p.append(document.createTextNode("Newest line's hash: "), el("code", {}, c.head.h), document.createTextNode(" "));
    const copy = el("button", { type: "button", class: "tb small" }, "Copy it to keep elsewhere");
    copy.addEventListener("click", () => copyText(keep));
    p.append(copy);
    proof.append(p, el("p", { class: "small muted" }, "Send it to someone you trust, or keep it off this computer: later it proves "
      + "nothing written before now was changed, even by someone who rewrote the whole log."));
  }
  if (!d.demo) {  // (each day, the newest hash into a folder kept off this computer: a synced folder or a USB drive)
    const a = d.anchor;
    const keep = el("div", { class: "ck-bar" });
    const folder = el("input", { type: "text", size: "40", placeholder: "A synced folder or a USB drive" });
    folder.value = a.dir;
    const msg = el("span", { class: a.error ? "small quiet-warn" : "small muted" },
      a.error || (a.dir ? `Each day ANTA adds the newest hash to “${a.file}” there.` : ""));
    const setFolder = async (path) => {
      try {
        const r = await api("/api/settings", "PUT", { settings: { anchor_dir: path } });
        a.dir = folder.value = r.settings.anchor_dir;
        msg.textContent = a.dir ? `Each day ANTA adds the newest hash to “${a.file}” there.` : "";
      } catch (err) { msg.textContent = err.message; }
    };
    folder.addEventListener("change", () => setFolder(folder.value));
    const choose = el("button", { type: "button", class: "tb small" }, "Choose…");
    choose.addEventListener("click", async () => {
      try {
        const r = await api("/api/native/choose-folder", "POST");
        if (r.path) await setFolder(r.path);
      } catch { msg.textContent = "Type the folder's path."; }
    });
    const now = el("button", { type: "button", class: "tb small" }, "Write it now");
    now.addEventListener("click", async () => {
      try {
        const r = await api("/api/ledger/anchor", "POST");
        msg.textContent = r.error || (r.written ? `Added: ${r.written.line}` : `Already there: the newest line (${fmtNum(c.head.n)}) is in the file.`);
      } catch (err) { msg.textContent = err.message; }
    });
    const fl = el("label", { class: "small" }, "Keep it in a folder each day ");
    fl.append(folder);
    keep.append(fl, choose, now, msg);
    proof.append(keep);
  }
  if (c.head) {  // (the stretch, its lines and a checker to hand to an insurer, a lawyer or IT)
    const pack = el("button", { type: "button", class: "tb small" }, "Save an evidence package…");
    const note = el("span", { class: "small muted" }, "The log's lines for this stretch, the answer, and a checker anyone can run.");
    pack.addEventListener("click", async () => {
      pack.disabled = true;
      try {
        const r = await api("/api/ledger/package", "POST", { from: d.from, to: d.to });
        saveDownload(r);
        note.textContent = `Saved ${r.name}: ${fmtNum(r.files)} day${r.files === 1 ? "" : "s"} of the log, `
          + (r.intact ? "intact." : "not intact (verify.py inside shows where).");
      } catch (err) { note.textContent = err.message; }
      pack.disabled = false;
    });
    const bar = el("div", { class: "ck-bar" });
    bar.append(pack, note);
    proof.append(bar);
  }
  box.append(proof);

  const pct = Math.round(d.coverage * 1000) / 10;
  tiles(box, [["Sent out", fmtBytes(d.totals.sent), `by ${fmtNum(d.totals.devices)} device${d.totals.devices === 1 ? "" : "s"}`],
    ["Encrypted", fmtBytes(d.totals.encrypted), d.totals.sent ? `${Math.round(100 * d.totals.encrypted / d.totals.sent)}% of it` : ""],
    ["In name lookups", fmtBytes(d.totals.in_names), "what devices put into names (the resolver passes them on)"],
    ["Recorder running", d.heartbeats ? `${pct}%` : "no record", d.heartbeats ? `of ${ledgerWhen(d.from)} to ${ledgerWhen(d.to)}` : "no live recording in this stretch"]]);
  if (!d.recording && !d.demo) {
    box.append(el("p", { class: "small muted" }, "ANTA isn't recording live now. The log only grows during live captures, with "
      + "flow logs turned on in Settings."));
  }
  if (d.missed_packets) {
    box.append(el("p", { class: "small quiet-warn" }, `The capture missed ${fmtNum(d.missed_packets)} packets in this stretch `
      + "(the network was busier than the computer could record), so the amounts below may be too low."));
  }
  if (d.gaps.length && d.heartbeats) {
    section(box, "When ANTA wasn't recording", "anything that left then isn't in the log");
    const ul = el("ul", { class: "small quiet-list" });
    for (const g of d.gaps) ul.append(el("li", {}, `${ledgerWhen(g.from)} to ${ledgerWhen(g.to)}`));
    box.append(ul);
  }

  if (d.since) {
    section(box, "First time", `places a device sent to that it never had since ${ledgerWhen(d.since)}, when the log starts`);
    if (d.first_time.length) {
      dataTable(box, "ledger-first", [
        { label: "Device", type: "text", get: (x) => x.device },
        { label: "To", type: "text", get: (x) => whereWent({ ...x, new: false }) },
        { label: "Sent", type: "bytes", get: (x) => x.bytes },
      ], d.first_time, { onRow: (e, x) => window.openHost(x.device) });
    } else {
      box.append(el("p", { class: "small" }, "None: every device sent only to places it had sent to before."));
    }
  } else if (d.devices.length) {
    box.append(el("p", { class: "small muted" }, "The log doesn't go back before this stretch, so it can't say which "
      + "places are new to a device yet."));
  }

  section(box, "Largest single transfers out", "click a row for the device");
  dataTable(box, "ledger-largest", [
    { label: "When", type: "text", get: (x) => ledgerWhen(x.ts) },
    { label: "Device", type: "text", get: (x) => x.device },
    { label: "To", type: "text", get: (x) => x.to },
    { label: "Sent", type: "bytes", get: (x) => x.bytes },
    { label: "Encrypted", type: "text", get: (x) => (x.encrypted ? "yes" : "no") },
    { label: "Service", type: "text", get: (x) => x.service || "—" },
  ], d.largest, { onRow: (e, x) => window.openHost(x.device) });

  section(box, "Each device", "everything it sent out in this stretch");
  dataTable(box, "ledger-devices", [
    { label: "Device", type: "text", get: (x) => x.ip },
    { label: "Sent", type: "bytes", get: (x) => x.sent },
    { label: "Encrypted", type: "bytes", get: (x) => x.encrypted },
    { label: "In name lookups", type: "bytes", get: (x) => x.in_names },
    { label: "Connections", type: "num", get: (x) => x.connections },
    { label: "Where it went", type: "text", get: (x) => (x.to || []).slice(0, 3).map(whereWent).join(", ") || "—" },
  ], d.devices, { onRow: (e, x) => window.openHost(x.ip) });

  const notes = el("details", { class: "lint-passed" });
  notes.append(el("summary", {}, "How sure is this?"));
  const ul = el("ul", { class: "small" });
  for (const n of d.notes) ul.append(el("li", {}, n));
  notes.append(ul);
  box.append(notes);
};
