"use strict";

(() => {
  const ALLOWED_EXTENSIONS = new Set([".jpg", ".jpeg", ".png", ".webp", ".pdf"]);
  const MAX_BATCH_FILES = 25;

  const state = {
    items: [], // { id, file, status, inspection, cleanFilename, cleanBlobUrl, cleanSize, bytesRemoved, afterCount, afterItems, verifiedClean, error }
    selectedId: null,
    nextId: 1,
    busy: false,
    theme: "dark",
  };

  const els = {
    statusPill: document.getElementById("status-pill"),
    statusText: document.getElementById("status-text"),
    themeToggleBtn: document.getElementById("theme-toggle-btn"),
    dropzone: document.getElementById("dropzone"),
    fileInput: document.getElementById("file-input"),
    browseBtn: document.getElementById("browse-btn"),
    optStripIcc: document.getElementById("opt-strip-icc"),
    optStripAnnots: document.getElementById("opt-strip-annots"),
    optJpegQuality: document.getElementById("opt-jpeg-quality"),
    jpegQualityVal: document.getElementById("jpeg-quality-val"),
    queueStats: document.getElementById("queue-stats"),
    stripAllBtn: document.getElementById("strip-all-btn"),
    downloadZipBtn: document.getElementById("download-zip-btn"),
    clearQueueBtn: document.getElementById("clear-queue-btn"),
    liveStatus: document.getElementById("live-status"),
    emptyState: document.getElementById("empty-state"),
    fileList: document.getElementById("file-list"),
    comparisonSection: document.getElementById("comparison-section"),
    comparisonSubtitle: document.getElementById("comparison-subtitle"),
    comparisonActions: document.getElementById("comparison-actions"),
    comparisonMetrics: document.getElementById("comparison-metrics"),
    comparisonTableBody: document.getElementById("comparison-table-body"),
    privacyDialog: document.getElementById("privacy-dialog"),
    openPrivacyBtn: document.getElementById("open-privacy-btn"),
  };

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
    if (bytes < 1024) return `${bytes} B`;
    const units = ["KB", "MB", "GB"];
    let val = bytes / 1024;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return `${val.toFixed(val >= 10 ? 1 : 2)} ${units[idx]}`;
  }

  function getExt(name) {
    const dot = name.lastIndexOf(".");
    return dot === -1 ? "" : name.slice(dot).toLowerCase();
  }

  function setStatus(message, tone = "neutral") {
    els.liveStatus.textContent = message;
    els.liveStatus.dataset.tone = tone;
  }

  function getOptionsFormData(formData) {
    formData.append("strip_icc", els.optStripIcc.checked ? "true" : "false");
    formData.append("strip_pdf_annotations", els.optStripAnnots.checked ? "true" : "false");
    formData.append("jpeg_quality", els.optJpegQuality.value);
    return formData;
  }

  async function checkHealth() {
    try {
      const resp = await fetch("/api/health", { cache: "no-store" });
      if (!resp.ok) throw new Error("Health check failed");
      const data = await resp.json();
      if (data.status === "ok" && data.offline === true && data.logging === false) {
        els.statusPill.dataset.state = "online";
        els.statusText.textContent = "Local Engine Ready (Zero-Logging)";
        return;
      }
      throw new Error("Unexpected engine state");
    } catch {
      els.statusPill.dataset.state = "offline";
      els.statusText.textContent = "Local Engine Unreachable";
    }
  }

  function setupDialogPolyfills() {
    if (!("commandForElement" in HTMLButtonElement.prototype)) {
      els.openPrivacyBtn.addEventListener("click", () => {
        els.privacyDialog.showModal();
      });
    }

    if (!("closedBy" in HTMLDialogElement.prototype)) {
      const isOutside = (e, dialog) => {
        const rect = dialog.getBoundingClientRect();
        return (
          e.clientX < rect.left ||
          e.clientX > rect.right ||
          e.clientY < rect.top ||
          e.clientY > rect.bottom
        );
      };
      for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
        let pressedOutside = false;
        dialog.addEventListener("pointerdown", (e) => {
          pressedOutside = isOutside(e, dialog);
        });
        dialog.addEventListener("pointerup", (e) => {
          if (pressedOutside && isOutside(e, dialog)) {
            dialog.close();
          }
        });
      }
    }

    els.privacyDialog.addEventListener("close", () => {
      els.privacyDialog.returnValue = "";
    });
  }

  function toggleTheme() {
    state.theme = state.theme === "dark" ? "light" : "dark";
    if (state.theme === "light") {
      document.documentElement.setAttribute("data-theme", "light");
      els.themeToggleBtn.textContent = "Theme: Light";
      els.themeToggleBtn.setAttribute("aria-pressed", "true");
    } else {
      document.documentElement.removeAttribute("data-theme");
      els.themeToggleBtn.textContent = "Theme: Dark";
      els.themeToggleBtn.setAttribute("aria-pressed", "false");
    }
  }

  function revokeItemUrl(item) {
    if (item.cleanBlobUrl) {
      URL.revokeObjectURL(item.cleanBlobUrl);
      item.cleanBlobUrl = null;
    }
  }

  function createPill(text, variant) {
    const span = document.createElement("span");
    span.className = `pill ${variant}`;
    span.textContent = text;
    return span;
  }

  function createMetricCard(label, value, tone = "") {
    const card = document.createElement("div");
    card.className = "metric-card";
    const lbl = document.createElement("div");
    lbl.className = "metric-label";
    lbl.textContent = label;
    const val = document.createElement("div");
    val.className = `metric-value ${tone ? `is-${tone}` : ""}`.trim();
    val.textContent = value;
    card.append(lbl, val);
    return card;
  }

  function renderComparisonPanel() {
    const selected = state.items.find((i) => i.id === state.selectedId) || state.items[0];
    if (!selected || !selected.inspection) {
      els.comparisonSection.hidden = true;
      return;
    }

    state.selectedId = selected.id;
    const insp = selected.inspection;
    const isCleaned = selected.status === "cleaned";

    els.comparisonSection.hidden = false;
    els.comparisonSubtitle.textContent = `${selected.file.name} (${insp.file_type.toUpperCase()} · ${formatBytes(insp.original_size)})`;

    // Action buttons in comparison header
    els.comparisonActions.replaceChildren();
    if (isCleaned && selected.cleanBlobUrl) {
      const dlLink = document.createElement("a");
      dlLink.className = "btn btn-primary";
      dlLink.href = selected.cleanBlobUrl;
      dlLink.download = selected.cleanFilename;
      dlLink.textContent = `Download ${selected.cleanFilename}`;
      els.comparisonActions.appendChild(dlLink);
    } else if (selected.status !== "error") {
      const stripBtn = document.createElement("button");
      stripBtn.type = "button";
      stripBtn.className = "btn btn-primary";
      stripBtn.textContent = "Strip Metadata & Verify";
      stripBtn.disabled = state.busy || selected.status === "stripping";
      stripBtn.addEventListener("click", () => stripSingleItem(selected));
      els.comparisonActions.appendChild(stripBtn);
    }

    // Metrics bar
    els.comparisonMetrics.replaceChildren();
    els.comparisonMetrics.appendChild(
      createMetricCard(
        "Before (Found Tags)",
        `${insp.metadata_count}`,
        insp.high_risk_count > 0 ? "danger" : ""
      )
    );
    els.comparisonMetrics.appendChild(
      createMetricCard(
        "After (Remaining)",
        isCleaned ? `${selected.afterCount}` : "Pending",
        isCleaned ? "ok" : ""
      )
    );
    els.comparisonMetrics.appendChild(
      createMetricCard(
        "File Size Change",
        isCleaned
          ? `${formatBytes(selected.file.size)} → ${formatBytes(selected.cleanSize)}`
          : formatBytes(selected.file.size)
      )
    );
    els.comparisonMetrics.appendChild(
      createMetricCard(
        "Verification",
        isCleaned
          ? selected.verifiedClean
            ? "VERIFIED CLEAN"
            : "PARTIAL (OPTIONAL KEPT)"
          : "INSPECTED",
        isCleaned && selected.verifiedClean ? "ok" : ""
      )
    );

    // Before vs. After Table
    els.comparisonTableBody.replaceChildren();

    const afterLookup = new Map();
    if (isCleaned && Array.isArray(selected.afterItems)) {
      for (const aItem of selected.afterItems) {
        afterLookup.set(`${aItem.source}::${aItem.key}`, aItem);
      }
    }

    if (insp.items.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.textContent = isCleaned
        ? "Verified clean: 0 metadata tags present before or after sanitization."
        : "No hidden metadata tags detected in original file.";
      tr.appendChild(td);
      els.comparisonTableBody.appendChild(tr);
      return;
    }

    for (const tag of insp.items) {
      const tr = document.createElement("tr");

      const riskTd = document.createElement("td");
      const riskVariant =
        tag.risk === "high" ? "pill-high" : tag.risk === "medium" ? "pill-med" : "pill-neutral";
      riskTd.appendChild(createPill(tag.risk.toUpperCase(), riskVariant));

      const catTd = document.createElement("td");
      catTd.textContent = tag.category;

      const srcTd = document.createElement("td");
      srcTd.className = "mono";
      srcTd.textContent = tag.source;

      const keyTd = document.createElement("td");
      keyTd.className = "mono";
      keyTd.textContent = tag.key;

      const beforeTd = document.createElement("td");
      beforeTd.className = "mono";
      beforeTd.textContent = tag.value;

      const afterTd = document.createElement("td");
      if (!isCleaned) {
        afterTd.appendChild(createPill("Pending Strip", "pill-neutral"));
      } else {
        const retained = afterLookup.get(`${tag.source}::${tag.key}`);
        if (retained) {
          afterTd.appendChild(createPill(`Kept: ${retained.value}`, "pill-neutral"));
        } else {
          afterTd.appendChild(createPill("REMOVED", "pill-ok"));
        }
      }

      tr.append(riskTd, catTd, srcTd, keyTd, beforeTd, afterTd);
      els.comparisonTableBody.appendChild(tr);
    }
  }

  function renderQueue() {
    const count = state.items.length;
    const cleanedCount = state.items.filter((i) => i.status === "cleaned").length;
    const totalMeta = state.items.reduce(
      (acc, item) => acc + (item.inspection ? item.inspection.metadata_count : 0),
      0
    );

    els.queueStats.textContent = `${count} file${count === 1 ? "" : "s"} queued · ${totalMeta} metadata tag${totalMeta === 1 ? "" : "s"} found · ${cleanedCount} cleaned`;

    els.emptyState.hidden = count > 0;
    els.fileList.hidden = count === 0;

    const hasCleanable = state.items.some((i) => i.status !== "error");
    els.stripAllBtn.disabled = state.busy || !hasCleanable;
    els.downloadZipBtn.disabled = state.busy || !hasCleanable;
    els.clearQueueBtn.disabled = state.busy || count === 0;

    els.fileList.replaceChildren();

    for (const item of state.items) {
      const li = document.createElement("li");
      li.className = "file-card";
      li.dataset.selected = item.id === state.selectedId ? "true" : "false";

      const main = document.createElement("div");
      main.className = "file-main";

      const ext = getExt(item.file.name).replace(".", "") || "file";
      const typeBadge = document.createElement("span");
      typeBadge.className = "type-badge";
      typeBadge.textContent = item.inspection ? item.inspection.file_type : ext;

      const meta = document.createElement("div");
      meta.className = "file-meta";

      const nameEl = document.createElement("div");
      nameEl.className = "file-name";
      nameEl.textContent = item.file.name;

      const subEl = document.createElement("div");
      subEl.className = "file-sub";

      const sizeText = document.createElement("span");
      if (item.status === "cleaned") {
        sizeText.textContent = `${formatBytes(item.file.size)} → ${formatBytes(item.cleanSize)} (saved ${formatBytes(item.bytesRemoved)})`;
      } else {
        sizeText.textContent = formatBytes(item.file.size);
      }
      subEl.appendChild(sizeText);

      if (item.inspection?.summary) {
        const s = item.inspection.summary;
        const dims = document.createElement("span");
        if (s.width && s.height) {
          dims.textContent = `${s.width}×${s.height}`;
          subEl.appendChild(dims);
        } else if (s.pages) {
          dims.textContent = `${s.pages} page${s.pages === 1 ? "" : "s"}`;
          subEl.appendChild(dims);
        }
      }

      const badges = document.createElement("div");
      badges.className = "badge-row";

      if (item.status === "inspecting") {
        badges.appendChild(createPill("Inspecting…", "pill-neutral"));
      } else if (item.status === "stripping") {
        badges.appendChild(createPill("Stripping…", "pill-neutral"));
      } else if (item.status === "error") {
        badges.appendChild(createPill(item.error || "Invalid file", "pill-high"));
      } else if (item.status === "cleaned") {
        badges.appendChild(
          createPill(
            item.verifiedClean
              ? "Verified Clean (0 tracking tags)"
              : `${item.afterCount} optional item(s) kept`,
            "pill-ok"
          )
        );
        if (item.inspection && item.inspection.metadata_count > 0) {
          badges.appendChild(
            createPill(`Removed ${item.inspection.metadata_count - item.afterCount} tag(s)`, "pill-neutral")
          );
        }
      } else if (item.inspection) {
        if (item.inspection.high_risk_count > 0) {
          badges.appendChild(
            createPill(`${item.inspection.high_risk_count} High-Risk`, "pill-high")
          );
        }
        if (item.inspection.medium_risk_count > 0) {
          badges.appendChild(
            createPill(`${item.inspection.medium_risk_count} Medium-Risk`, "pill-med")
          );
        }
        if (item.inspection.metadata_count === 0) {
          badges.appendChild(createPill("No tracking metadata found", "pill-ok"));
        } else {
          badges.appendChild(
            createPill(`${item.inspection.metadata_count} tag(s) found`, "pill-neutral")
          );
        }
      }

      meta.append(nameEl, subEl, badges);
      main.append(typeBadge, meta);

      const actions = document.createElement("div");
      actions.className = "file-actions";

      if (item.inspection) {
        const viewBtn = document.createElement("button");
        viewBtn.type = "button";
        viewBtn.className = "btn btn-ghost btn-sm";
        viewBtn.textContent = "Before vs. After";
        viewBtn.addEventListener("click", () => {
          state.selectedId = item.id;
          renderQueue();
        });
        actions.appendChild(viewBtn);
      }

      if (item.status === "cleaned" && item.cleanBlobUrl) {
        const dlLink = document.createElement("a");
        dlLink.className = "btn btn-primary btn-sm";
        dlLink.href = item.cleanBlobUrl;
        dlLink.download = item.cleanFilename;
        dlLink.textContent = "Download Clean";
        actions.appendChild(dlLink);
      } else if (item.status !== "error") {
        const stripBtn = document.createElement("button");
        stripBtn.type = "button";
        stripBtn.className = "btn btn-secondary btn-sm";
        stripBtn.textContent = "Strip Metadata";
        stripBtn.disabled = state.busy || item.status === "stripping";
        stripBtn.addEventListener("click", () => stripSingleItem(item));
        actions.appendChild(stripBtn);
      }

      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "btn btn-ghost btn-sm";
      removeBtn.textContent = "Remove";
      removeBtn.setAttribute("aria-label", `Remove ${item.file.name}`);
      removeBtn.disabled = state.busy;
      removeBtn.addEventListener("click", () => {
        revokeItemUrl(item);
        state.items = state.items.filter((x) => x.id !== item.id);
        if (state.selectedId === item.id) {
          state.selectedId = state.items[0]?.id ?? null;
        }
        renderQueue();
      });
      actions.appendChild(removeBtn);

      li.append(main, actions);
      els.fileList.appendChild(li);
    }

    renderComparisonPanel();
  }

  async function inspectItem(item) {
    item.status = "inspecting";
    renderQueue();

    const formData = new FormData();
    formData.append("file", item.file, item.file.name);

    try {
      const resp = await fetch("/api/inspect", { method: "POST", body: formData });
      const payload = await resp.json();
      if (!resp.ok) {
        item.status = "error";
        item.error = payload.error || "Inspection failed";
      } else {
        item.inspection = payload.inspection;
        item.cleanFilename = payload.clean_filename;
        item.status = "inspected";
        if (state.selectedId === null) {
          state.selectedId = item.id;
        }
      }
    } catch {
      item.status = "error";
      item.error = "Network error communicating with local engine";
    }
    renderQueue();
  }

  async function stripSingleItem(item) {
    state.selectedId = item.id;
    item.status = "stripping";
    renderQueue();

    const formData = getOptionsFormData(new FormData());
    formData.append("file", item.file, item.file.name);

    try {
      const resp = await fetch("/api/strip", { method: "POST", body: formData });
      if (!resp.ok) {
        let errMsg = "Failed to strip metadata";
        try {
          const errJson = await resp.json();
          errMsg = errJson.error || errMsg;
        } catch {
          // ignore
        }
        item.status = "error";
        item.error = errMsg;
        setStatus(errMsg, "error");
        renderQueue();
        return;
      }

      const reportRaw = resp.headers.get("X-ZeroTrace-Report");
      const report = reportRaw ? JSON.parse(reportRaw) : {};
      const blob = await resp.blob();

      revokeItemUrl(item);
      item.cleanBlobUrl = URL.createObjectURL(blob);
      item.cleanFilename = report.clean_filename || item.cleanFilename || `clean_${item.file.name}`;
      item.cleanSize = report.cleaned_size ?? blob.size;
      item.bytesRemoved = report.bytes_removed ?? Math.max(0, item.file.size - blob.size);
      item.afterCount = report.after_count ?? 0;
      item.afterItems = report.after_items || [];
      item.verifiedClean = Boolean(report.verified_clean);
      item.status = "cleaned";
      setStatus(
        `Sanitized ${item.cleanFilename} in RAM — verified ${item.afterCount} remaining tag(s).`,
        "ok"
      );
    } catch {
      item.status = "error";
      item.error = "Local processing failed";
      setStatus("Failed to communicate with local engine.", "error");
    }

    renderQueue();
  }

  async function stripAllItems() {
    if (state.busy) return;
    const targets = state.items.filter((i) => i.status !== "error" && i.status !== "cleaned");
    const list = targets.length > 0 ? targets : state.items.filter((i) => i.status !== "error");
    if (list.length === 0) return;

    state.busy = true;
    renderQueue();
    setStatus(`Sanitizing ${list.length} file(s) strictly in RAM…`);

    for (const item of list) {
      await stripSingleItem(item);
    }

    state.busy = false;
    renderQueue();
    setStatus(`Finished sanitizing ${list.length} file(s). Ready to download.`, "ok");
  }

  async function downloadBatchZip() {
    const valid = state.items.filter((i) => i.status !== "error");
    if (valid.length === 0 || state.busy) return;

    state.busy = true;
    renderQueue();
    setStatus(`Building clean ZIP archive in RAM for ${valid.length} file(s)…`);

    const formData = getOptionsFormData(new FormData());
    for (const item of valid) {
      formData.append("files", item.file, item.file.name);
    }

    try {
      const resp = await fetch("/api/strip-batch", { method: "POST", body: formData });
      if (!resp.ok) {
        let errMsg = "Batch ZIP failed";
        try {
          const errJson = await resp.json();
          errMsg = errJson.error || errMsg;
        } catch {
          // ignore
        }
        setStatus(errMsg, "error");
      } else {
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "zerotrace_clean_bundle.zip";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
        setStatus("Clean ZIP archive downloaded.", "ok");
      }
    } catch {
      setStatus("Batch sanitization failed.", "error");
    }

    state.busy = false;
    renderQueue();
  }

  function addFiles(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;

    if (state.items.length + files.length > MAX_BATCH_FILES) {
      setStatus(`Queue limit is ${MAX_BATCH_FILES} files at once.`, "error");
      return;
    }

    const added = [];
    for (const file of files) {
      const ext = getExt(file.name);
      if (!ALLOWED_EXTENSIONS.has(ext)) {
        setStatus(
          `Skipped unsupported file "${file.name}". Allowed: JPG, JPEG, PNG, WebP, PDF.`,
          "error"
        );
        continue;
      }
      const item = {
        id: state.nextId++,
        file,
        status: "pending",
        inspection: null,
        cleanFilename: null,
        cleanBlobUrl: null,
        cleanSize: null,
        bytesRemoved: 0,
        afterCount: 0,
        afterItems: [],
        verifiedClean: false,
        error: null,
      };
      state.items.push(item);
      added.push(item);
    }

    if (added.length > 0) {
      state.selectedId = added[0].id;
      setStatus(`Inspecting ${added.length} file(s) in RAM…`);
      renderQueue();
      for (const item of added) {
        inspectItem(item);
      }
    }
  }

  function setupEventListeners() {
    els.themeToggleBtn.addEventListener("click", toggleTheme);

    els.optJpegQuality.addEventListener("input", () => {
      els.jpegQualityVal.textContent = els.optJpegQuality.value;
    });

    els.browseBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      els.fileInput.click();
    });

    els.dropzone.addEventListener("click", () => {
      els.fileInput.click();
    });

    els.dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        els.fileInput.click();
      }
    });

    els.fileInput.addEventListener("change", () => {
      addFiles(els.fileInput.files);
      els.fileInput.value = "";
    });

    window.addEventListener("dragover", (e) => e.preventDefault());
    window.addEventListener("drop", (e) => e.preventDefault());

    els.dropzone.addEventListener("dragenter", (e) => {
      e.preventDefault();
      els.dropzone.classList.add("is-dragover");
    });

    els.dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      els.dropzone.classList.add("is-dragover");
    });

    els.dropzone.addEventListener("dragleave", (e) => {
      if (!els.dropzone.contains(e.relatedTarget)) {
        els.dropzone.classList.remove("is-dragover");
      }
    });

    els.dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      els.dropzone.classList.remove("is-dragover");
      addFiles(e.dataTransfer?.files);
    });

    els.stripAllBtn.addEventListener("click", stripAllItems);
    els.downloadZipBtn.addEventListener("click", downloadBatchZip);
    els.clearQueueBtn.addEventListener("click", () => {
      for (const item of state.items) {
        revokeItemUrl(item);
      }
      state.items = [];
      state.selectedId = null;
      setStatus("Queue cleared from memory.");
      renderQueue();
    });

    window.addEventListener("beforeunload", () => {
      for (const item of state.items) {
        revokeItemUrl(item);
      }
    });
  }

  setupDialogPolyfills();
  setupEventListeners();
  renderQueue();
  checkHealth();
})();
