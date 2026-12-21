(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  let busy = false;

  async function api(path, options = {}) {
    const response = await fetch(path, options);
    let data = {};
    try {
      data = await response.json();
    } catch {
      /* empty body */
    }
    if (!response.ok) {
      throw new Error(data.error || `HTTP ${response.status}`);
    }
    return data;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function setStatus(text, className) {
    const pill = $("status-pill");
    pill.textContent = text;
    pill.className = `pill ${className}`;
  }

  function addLog(line) {
    const log = $("log");
    const prefix = log.textContent.trim() ? "\n" : "";
    log.textContent += prefix + line;
    log.scrollTop = log.scrollHeight;
  }

  function updateButtons() {
    const allowed = $("authorized").checked && !busy;
    $("forge-btn").disabled = !allowed;
    $("analyze-btn").disabled = !allowed;
    $("auth-btn").disabled = !allowed;
  }

  function outcomeClass(outcome) {
    if (outcome === "SUCCESS") return "success";
    if (outcome === "FAILED") return "failed";
    return "unverified";
  }

  function setOutcome(label, className) {
    const pill = $("outcome");
    pill.textContent = label;
    pill.className = `pill ${className}`;
  }

  function evidenceList(items) {
    const list = el("ul", "evidence");
    for (const item of items || []) {
      list.append(el("li", null, String(item)));
    }
    return list;
  }

  function tokenRow(token, hint) {
    const wrapper = el("div");
    wrapper.append(el("p", "muted small", hint));
    const row = el("div", "token-row");
    const code = el("code", null, token);
    const button = el("button", "btn tiny secondary", "Copy");
    button.type = "button";
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(token);
        button.textContent = "Copied";
      } catch {
        button.textContent = "Select manually";
      }
      setTimeout(() => {
        button.textContent = "Copy";
      }, 1400);
    });
    row.append(code, button);
    wrapper.append(row);
    return wrapper;
  }

  function keyValues(entries) {
    const list = el("dl", "key-value");
    for (const [label, value] of entries) {
      if (value === undefined || value === null || value === "") continue;
      const item = el("div");
      item.append(el("dt", null, label), el("dd", null, String(value)));
      list.append(item);
    }
    return list;
  }

  function renderResult(data) {
    setOutcome(data.outcome || "UNKNOWN", outcomeClass(data.outcome));
    const body = $("result-body");
    body.replaceChildren();
    body.append(el("p", "muted small", `Objective: ${data.objective || ""}`));
    const details = data.details || {};

    if (data.action === "forge") {
      body.append(el("h3", null, "Token before and after"));
      body.append(
        keyValues([
          ["Fields before", JSON.stringify(details.fields_before)],
          ["Fields after", JSON.stringify(details.fields_after)],
          ["Admin before", details.admin_before],
          ["Admin after", details.admin_after],
        ])
      );
      body.append(tokenRow(details.original_token, "Original CFB token (hex)"));
      body.append(tokenRow(details.forged_token, "Forged admin CFB token (hex)"));
    } else if (data.action === "analyze") {
      body.append(el("h3", null, details.verdict || "CFB malleability"));
      body.append(
        keyValues([
          ["Flip index", details.flip_index],
          ["XOR mask", `0x${Number(details.xor_mask || 0).toString(16).padStart(2, "0")}`],
          ["Targeted change", details.targeted_change],
          ["Next block exists", details.next_block_exists],
          ["Next block corrupted bytes", details.next_block_corrupted_bytes],
          ["Changed indices", (details.changed_indices || []).join(", ")],
        ])
      );
    } else if (data.action === "auth") {
      body.append(
        keyValues([
          ["Tampering rejected", details.rejected],
          ["Rejection message", details.error],
          ["MAC length", `${details.mac_len} bytes`],
        ])
      );
      body.append(tokenRow(details.tampered_token, "Tampered token (hex)"));
    }

    body.append(el("h3", null, "Evidence"));
    body.append(evidenceList(data.evidence));
    $("result-card").classList.remove("hidden");
  }

  function showError(message) {
    setOutcome("ERROR", "error");
    const body = $("result-body");
    body.replaceChildren(el("p", "muted small", message));
    $("result-card").classList.remove("hidden");
  }

  async function runAction(path, body, label) {
    if (busy || !$("authorized").checked) return;
    busy = true;
    updateButtons();
    setStatus("Running", "running");
    $("result-card").classList.add("hidden");
    addLog(`Running ${label}...`);
    try {
      const data = await api(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ authorized: true, ...body }),
      });
      renderResult(data);
      addLog(`Outcome: ${data.outcome}`);
      setStatus(data.outcome, outcomeClass(data.outcome));
    } catch (error) {
      showError(error.message);
      addLog(`Error: ${error.message}`);
      setStatus("Error", "error");
    } finally {
      busy = false;
      updateButtons();
    }
  }

  function init() {
    $("authorized").addEventListener("change", updateButtons);
    $("forge-btn").addEventListener("click", () =>
      runAction("/api/cfb/forge", { username: $("forge-username").value }, "CFB bit-flip forgery")
    );
    $("analyze-btn").addEventListener("click", () =>
      runAction(
        "/api/cfb/analyze",
        {
          plaintext: $("analyze-plaintext").value,
          flip_index: $("analyze-index").value,
          xor_mask: $("analyze-mask").value,
        },
        "CFB malleability analysis"
      )
    );
    $("auth-btn").addEventListener("click", () =>
      runAction(
        "/api/cfb/auth",
        { username: $("auth-username").value },
        "authenticated CFB check"
      )
    );
    $("clear-log").addEventListener("click", () => {
      $("log").textContent = "";
    });
    updateButtons();
  }

  init();
})();
