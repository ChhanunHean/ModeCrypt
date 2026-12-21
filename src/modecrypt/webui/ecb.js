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
    $("detect-btn").disabled = !allowed;
    $("recover-btn").disabled = !allowed;
    $("forge-btn").disabled = !allowed;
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
    if (data.action === "detect") {
      if (details.verdict) body.append(el("h3", null, details.verdict));
      body.append(
        keyValues([
          ["Block size", details.block_size],
          ["Total blocks", details.total_blocks],
          ["Duplicate blocks", details.duplicate_blocks],
          ["Score", details.score],
        ])
      );
      const repeated = details.repeated || {};
      const entries = Object.entries(repeated);
      if (entries.length) {
        body.append(el("h3", null, "Repeated blocks"));
        const list = el("ul", "verdict-list");
        for (const [hex, indexes] of entries) {
          const item = el("li");
          item.append(el("span", "mono", hex), el("span", null, `blocks ${indexes.join(", ")}`));
          list.append(item);
        }
        body.append(list);
      }
    } else if (data.action === "recover") {
      body.append(
        keyValues([
          ["Oracle", details.oracle],
          ["Block size", details.block_size],
          ["Prefix length", details.prefix_len],
          ["Match", details.match],
        ])
      );
      body.append(tokenRow(details.recovered, "Recovered plaintext"));
      body.append(keyValues([["Secret set in oracle", details.secret]]));
    } else if (data.action === "forge") {
      body.append(
        keyValues([
          ["Target role", details.target_role],
          ["Role is target", details.role_is_target],
          ["Decoded fields", JSON.stringify(details.fields)],
        ])
      );
      body.append(tokenRow(details.forged_token, "Forged ECB token (hex)"));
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
    $("detect-btn").addEventListener("click", () =>
      runAction("/api/ecb/detect", { ciphertext_hex: $("detect-hex").value }, "ECB detection")
    );
    $("recover-btn").addEventListener("click", () =>
      runAction(
        "/api/ecb/recover",
        { secret: $("recover-secret").value, prefixed: $("recover-prefixed").checked },
        "byte-at-a-time recovery"
      )
    );
    $("forge-btn").addEventListener("click", () =>
      runAction("/api/ecb/forge", { target_role: $("forge-role").value }, "ECB role forgery")
    );
    $("clear-log").addEventListener("click", () => {
      $("log").textContent = "";
    });
    updateButtons();
  }

  init();
})();
