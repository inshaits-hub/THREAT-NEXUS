(function () {
  var api = window.LogAnalyzer.Api;
  var config = window.LogAnalyzer.config;
  var format = window.LogAnalyzer.core.format;
  var dom = window.LogAnalyzer.core.dom;
  var severity = window.LogAnalyzer.ui.severity;

  var searchInput = document.getElementById("detail-search");
  var severitySelect = document.getElementById("detail-filter-severity");
  var statusFilterSelect = document.getElementById("detail-filter-status");
  var countText = document.getElementById("detail-count-text");
  var tbody = document.getElementById("detail-tbody");
  var statusLeft = document.getElementById("detail-status-left");
  var statusRight = document.getElementById("detail-status-right");

  var emptyBlock = document.getElementById("detail-empty");
  var headerEl = document.getElementById("detail-header");
  var fieldsEl = document.getElementById("detail-fields");
  var footerEl = document.getElementById("detail-footer");

  var severityDot = document.getElementById("detail-severity-dot");
  var severityLabel = document.getElementById("detail-severity-label");
  var statusPillWrap = document.getElementById("detail-status-pill");
  var titleEl = document.getElementById("detail-title");
  var closeButton = document.getElementById("detail-close-button");

  var ipEl = document.getElementById("detail-ip");
  var copyIconButton = document.getElementById("detail-copy-icon-button");
  var targetAccountsEl = document.getElementById("detail-target-accounts");
  var detectedAtEl = document.getElementById("detail-detected-at");
  var ruleEl = document.getElementById("detail-rule");
  var detailsEl = document.getElementById("detail-details");
  var riskScoreEl = document.getElementById("detail-risk-score");
  var riskMaxEl = document.getElementById("detail-risk-max");
  var riskBar = document.getElementById("detail-risk-bar");
  var maliciousTag = document.getElementById("detail-malicious-tag");
  var riskFactorsEl = document.getElementById("detail-risk-factors");

  var copyButton = document.getElementById("detail-copy-button");
  var exportButton = document.getElementById("detail-export-button");

  var logLinesSection = document.getElementById("detail-log-lines-section");
  var logLinesTitle = document.getElementById("detail-log-lines-title");
  var logLinesShowing = document.getElementById("detail-log-lines-showing");
  var logLinesBox = document.getElementById("detail-log-lines-box");
  var logLinesShowAll = document.getElementById("detail-log-lines-show-all");
  var copilotSection = document.getElementById("detail-copilot-section");
  var copilotError = document.getElementById("detail-copilot-error");
  var copilotExplanation = document.getElementById("detail-copilot-explanation");
  var copilotWarnings = document.getElementById("detail-copilot-warnings");
  var copilotSteps = document.getElementById("detail-copilot-steps");
  var copilotCommandsWrap = document.getElementById("detail-copilot-commands-wrap");
  var copilotCommands = document.getElementById("detail-copilot-commands");
  var copilotCopyButton = document.getElementById("detail-copilot-copy-button");
  var copilotNote = document.getElementById("detail-copilot-note");
  var hostSection = document.getElementById("detail-host-section");
  var hostCountEl = document.getElementById("detail-host-count");
  var hostListEl = document.getElementById("detail-host-list");
  var triageSection = document.getElementById("detail-triage-section");
  var triageUpdatedEl = document.getElementById("detail-triage-updated");
  var triageStatusSelect = document.getElementById("detail-triage-status");
  var triageNotesInput = document.getElementById("detail-triage-notes");
  var triageFeedbackEl = document.getElementById("detail-triage-feedback");
  var triageSaveButton = document.getElementById("detail-triage-save");
  var currentCopilotCommands = [];
  var MAX_LOG_LINES_SHOWN = 6;
  var MAX_TARGET_ACCOUNTS_SHOWN = 5;

  var allThreats = [];
  var selectedId = null;
  var currentSelectedItem = null;
  var loadFailed = false;

  function getFilteredThreats() {
    var searchTerm = searchInput.value.trim().toLowerCase();
    var severityFilter = severitySelect.value;
    var statusFilter = statusFilterSelect ? statusFilterSelect.value : "";

    return allThreats
      .filter(function (item) {
        if (searchTerm) {
          var haystack =
            (displayIp(item.ip) + " " + item.title + " " + item.type + " " + item.details).toLowerCase();
          if (haystack.indexOf(searchTerm) === -1) {
            return false;
          }
        }
        if (severityFilter && item.severity !== severityFilter) {
          return false;
        }
        if (statusFilter && severity.normalizeStatus(item.status) !== statusFilter) {
          return false;
        }
        return true;
      })
      .sort(function (a, b) {
        return format.parseTimestamp(b.timestamp) - format.parseTimestamp(a.timestamp);
      });
  }

  // Threats can be raised without a source IP (e.g. an internal-only
  // finding). `item.ip` is then null, and assigning it straight to
  // textContent renders the literal word "null".
  function displayIp(ip) {
    return ip ? ip : "-";
  }

  function updateCountText(count) {
    countText.textContent =
      count === 0 ? "Displaying 0 of 0 threats" : "Displaying 1-" + count + " of " + count + " threats";
  }

  function buildTableRow(item, isSelected) {
    var tr = document.createElement("tr");
    tr.className = isSelected
      ? "row-link bg-primary/[0.06] shadow-[inset_3px_0_0_0_#2563eb]"
      : "row-link";

    var chevronTd = document.createElement("td");
    if (isSelected) {
      chevronTd.className = "text-center text-primary";
      var chevron = document.createElement("span");
      chevron.className = "material-symbols-outlined";
      chevron.setAttribute("data-icon", "chevron_right");
      chevron.textContent = "chevron_right";
      chevronTd.appendChild(chevron);
    } else {
      chevronTd.className = "text-center text-outline-variant";
    }
    tr.appendChild(chevronTd);

    var nameTd = document.createElement("td");
    var nameLine1 = document.createElement("div");
    nameLine1.className = "text-[13px] font-medium text-on-surface";
    nameLine1.textContent = item.title;
    var nameLine2 = document.createElement("div");
    nameLine2.className = "text-[11px] mono text-secondary";
    nameLine2.textContent = item.type;
    nameTd.appendChild(nameLine1);
    nameTd.appendChild(nameLine2);
    tr.appendChild(nameTd);

    var ipTd = document.createElement("td");
    ipTd.className = "mono " + (isSelected ? "font-medium" : "text-secondary");
    ipTd.textContent = displayIp(item.ip);
    tr.appendChild(ipTd);

    var severityTd = document.createElement("td");
    severityTd.appendChild(severity.buildPill(item.severity));
    tr.appendChild(severityTd);

    var riskTd = document.createElement("td");
    riskTd.className = "num " + (isSelected ? "font-semibold" : "");
    riskTd.textContent = format.formatNumber(item.risk_score);
    tr.appendChild(riskTd);

    var timestampTd = document.createElement("td");
    timestampTd.className = "mono text-secondary";
    timestampTd.textContent = format.shortDateTime(item.timestamp);
    tr.appendChild(timestampTd);

    tr.addEventListener("click", function () {
      selectThreat(item.id);
    });

    return tr;
  }

  function showEmptyPanel() {
    emptyBlock.classList.remove("hidden");
    headerEl.classList.add("hidden");
    fieldsEl.classList.add("hidden");
    footerEl.classList.add("hidden");
    logLinesSection.classList.add("hidden");
    dom.clear(riskFactorsEl);
    if (hostSection) {
      hostSection.classList.add("hidden");
      dom.clear(hostListEl);
    }
    if (triageSection) {
      triageSection.classList.add("hidden");
    }
    hideCopilot();
    currentSelectedItem = null;
  }

  function isIpMatchStandalone(text, matchIndex, matchLength) {
    var before = matchIndex > 0 ? text.charAt(matchIndex - 1) : "";
    if (before && /[0-9A-Za-z.]/.test(before)) {
      return false;
    }
    var afterIndex = matchIndex + matchLength;
    var after = afterIndex < text.length ? text.charAt(afterIndex) : "";
    if (after) {
      if (/[0-9A-Za-z]/.test(after)) {
        return false;
      }
      if (after === "." && /[0-9]/.test(text.charAt(afterIndex + 1))) {
        return false;
      }
    }
    return true;
  }

  function appendTextWithIpHighlight(container, text, ip) {
    if (!ip) {
      container.appendChild(document.createTextNode(text));
      return;
    }
    var cursor = 0;
    var searchFrom = 0;
    var matchIndex;
    while ((matchIndex = text.indexOf(ip, searchFrom)) !== -1) {
      if (isIpMatchStandalone(text, matchIndex, ip.length)) {
        if (matchIndex > cursor) {
          container.appendChild(document.createTextNode(text.slice(cursor, matchIndex)));
        }
        var ipSpan = document.createElement("span");
        ipSpan.className = "text-sev-critical-text font-medium";
        ipSpan.textContent = ip;
        container.appendChild(ipSpan);
        cursor = matchIndex + ip.length;
        searchFrom = cursor;
      } else {
        searchFrom = matchIndex + 1;
      }
    }
    if (cursor < text.length) {
      container.appendChild(document.createTextNode(text.slice(cursor)));
    }
  }

  function buildLogLineDiv(event, ip) {
    var div = document.createElement("div");
    var rest = event.raw_line;

    if (
      (event.log_type === "auth" || event.log_type === "syslog") &&
      event.raw_line.indexOf(event.timestamp) === 0
    ) {
      var tsSpan = document.createElement("span");
      tsSpan.className = "text-secondary";
      tsSpan.textContent = event.timestamp;
      div.appendChild(tsSpan);
      rest = event.raw_line.slice(event.timestamp.length);
    }

    appendTextWithIpHighlight(div, rest, ip);
    return div;
  }

  function fillTargetAccounts(events) {
    var seen = [];
    events.forEach(function (event) {
      if (event.user && seen.indexOf(event.user) === -1) {
        seen.push(event.user);
      }
    });
    if (seen.length === 0) {
      targetAccountsEl.textContent = "-";
      return;
    }
    var shown = seen.slice(0, MAX_TARGET_ACCOUNTS_SHOWN);
    var text = shown.join(", ");
    if (seen.length > MAX_TARGET_ACCOUNTS_SHOWN) {
      text += " +" + (seen.length - MAX_TARGET_ACCOUNTS_SHOWN) + " more";
    }
    targetAccountsEl.textContent = text;
  }

  function fillLogLines(events, ip) {
    var count = events.length;
    logLinesSection.classList.remove("hidden");
    dom.clear(logLinesBox);

    if (count === 0) {
      logLinesTitle.textContent = "Matching log lines (0)";
      logLinesShowing.textContent = "";
      logLinesShowAll.classList.add("hidden");
      var noneDiv = document.createElement("div");
      noneDiv.className = "text-secondary";
      noneDiv.textContent = "No log lines found for this IP.";
      logLinesBox.appendChild(noneDiv);
      return;
    }

    logLinesTitle.textContent = "Matching log lines (" + format.formatNumber(count) + ")";
    var shownCount = Math.min(MAX_LOG_LINES_SHOWN, count);
    logLinesShowing.textContent = "Showing " + shownCount + " latest";
    logLinesShowAll.classList.remove("hidden");
    // No IP to deep-link on; keep the "show all" row hidden rather than
    // sending the user to log-events.html?ip=null, which matches nothing.
    logLinesShowAll.classList.toggle("hidden", !ip);
    if (ip) {
      logLinesShowAll.href = "log-events.html?ip=" + encodeURIComponent(ip);
    }

    events.slice(0, shownCount).forEach(function (event) {
      logLinesBox.appendChild(buildLogLineDiv(event, ip));
    });
  }

  function showLogLinesFailure() {
    logLinesSection.classList.remove("hidden");
    logLinesTitle.textContent = "Matching log lines";
    logLinesShowing.textContent = "";
    logLinesShowAll.classList.add("hidden");
    dom.clear(logLinesBox);
    var failDiv = document.createElement("div");
    failDiv.className = "text-secondary";
    failDiv.textContent = "Couldn't load log lines.";
    logLinesBox.appendChild(failDiv);
  }

  function loadEventsForThreat(item) {
    var requestedId = item.id;
    // Only send `ip` when the threat actually has one. The backend guards
    // its filter with `if ip:`, so passing ip="" (what `item.ip || ""` did)
    // disabled the filter and returned the newest events from ANY host,
    // which then got rendered under "Matching log lines" for this threat.
    var params = { limit: 200 };
    if (item.ip) {
      params.ip = item.ip;
    }

    api
      .getEvents(params)
      .then(function (data) {
        if (selectedId !== requestedId) {
          return;
        }
        fillTargetAccounts(data.events);
        fillLogLines(data.events, item.ip);
      })
      .catch(function (error) {
        if (selectedId !== requestedId) {
          return;
        }
        console.error(error);
        targetAccountsEl.textContent = "-";
        showLogLinesFailure();
      });
  }

  function hideCopilot() {
    currentCopilotCommands = [];
    if (copilotSection) {
      copilotSection.classList.add("hidden");
    }
    if (copilotError) {
      copilotError.classList.add("hidden");
      copilotError.textContent = "";
    }
  }

  function renderCopilot(data) {
    if (!copilotSection || !data) {
      return;
    }
    var playbook = data.playbook || {};
    if (copilotError) {
      copilotError.classList.add("hidden");
      copilotError.textContent = "";
    }
    copilotExplanation.textContent = data.explanation || "";

    if (copilotWarnings) {
      dom.clear(copilotWarnings);
      var warnings = playbook.warnings || [];
      warnings.forEach(function (warning) {
        var row = document.createElement("div");
        row.textContent = warning;
        copilotWarnings.appendChild(row);
      });
      copilotWarnings.classList.toggle("hidden", warnings.length === 0);
    }

    dom.clear(copilotSteps);
    (playbook.steps || []).forEach(function (step) {
      var li = document.createElement("li");
      li.textContent = step;
      copilotSteps.appendChild(li);
    });

    dom.clear(copilotCommands);
    var commands = playbook.commands || [];
    currentCopilotCommands = commands.slice();
    commands.forEach(function (command) {
      var line = document.createElement("div");
      line.textContent = command;
      copilotCommands.appendChild(line);
    });
    if (copilotCommandsWrap) {
      copilotCommandsWrap.classList.toggle("hidden", commands.length === 0);
    } else {
      copilotCommands.classList.toggle("hidden", commands.length === 0);
    }

    copilotNote.textContent = playbook.note || "";
    copilotSection.classList.remove("hidden");
  }

  function showCopilotFailure() {
    if (!copilotSection) {
      return;
    }
    currentCopilotCommands = [];
    copilotExplanation.textContent = "";
    if (copilotWarnings) {
      dom.clear(copilotWarnings);
      copilotWarnings.classList.add("hidden");
    }
    dom.clear(copilotSteps);
    dom.clear(copilotCommands);
    if (copilotCommandsWrap) {
      copilotCommandsWrap.classList.add("hidden");
    }
    copilotNote.textContent = "";
    if (copilotError) {
      copilotError.textContent = "Couldn't load Copilot recommendations.";
      copilotError.classList.remove("hidden");
    }
    copilotSection.classList.remove("hidden");
  }

  function loadCopilot(item) {
    hideCopilot();
    if (!copilotSection || !api.getCopilot || item.id === null || item.id === undefined) {
      return;
    }
    var requestedId = item.id;
    api
      .getCopilot(requestedId)
      .then(function (data) {
        if (selectedId !== requestedId) {
          return;
        }
        renderCopilot(data);
      })
      .catch(function (error) {
        if (selectedId !== requestedId) {
          return;
        }
        console.error(error);
        showCopilotFailure();
      });
  }

  // Backend factor names look like "rule:SSH_BRUTE_FORCE", "failed_logins",
  // "time_decay"; turn them into readable labels.
  function formatFactorName(name) {
    var text = String(name == null ? "" : name).replace(/^rule:/, "").replace(/_/g, " ").trim();
    return text ? text.charAt(0).toUpperCase() + text.slice(1).toLowerCase() : "Unknown factor";
  }

  function formatFactorPoints(points) {
    var value = Number(points);
    if (!isFinite(value)) {
      return "0";
    }
    return (value > 0 ? "+" : value < 0 ? "-" : "") + format.formatNumber(Math.abs(value));
  }

  function fillRiskFactors(factors) {
    dom.clear(riskFactorsEl);

    var list = Array.isArray(factors)
      ? factors.filter(function (f) {
          return f && typeof f === "object";
        })
      : [];

    var wrapper = document.createElement("div");
    wrapper.className = "px-5 pb-5";

    var heading = document.createElement("h3");
    heading.className = "text-[12.5px] font-semibold text-on-surface mb-2";
    heading.textContent = "Risk factors";
    wrapper.appendChild(heading);

    if (list.length === 0) {
      var none = document.createElement("div");
      none.className = "text-[12px] text-secondary";
      none.textContent = "No contributing factors available";
      wrapper.appendChild(none);
      riskFactorsEl.appendChild(wrapper);
      return;
    }

    var box = document.createElement("div");
    box.className = "rounded-lg border border-outline-variant overflow-hidden";

    list.forEach(function (factor, index) {
      var points = Number(factor.points) || 0;

      var row = document.createElement("div");
      row.className =
        "flex items-start justify-between gap-3 px-3 py-2 text-[12.5px]" +
        (index < list.length - 1 ? " border-b border-surface-container" : "");

      var left = document.createElement("div");
      left.className = "min-w-0";
      var name = document.createElement("div");
      name.className = "font-medium text-on-surface";
      name.textContent = formatFactorName(factor.factor);
      left.appendChild(name);
      if (factor.detail) {
        var detail = document.createElement("div");
        detail.className = "text-[11.5px] text-secondary break-words";
        detail.textContent = String(factor.detail);
        left.appendChild(detail);
      }

      var pts = document.createElement("div");
      pts.className =
        "mono tnum font-semibold shrink-0 " + (points < 0 ? "text-secondary" : "text-sev-critical-text");
      pts.textContent = formatFactorPoints(points);

      row.appendChild(left);
      row.appendChild(pts);
      box.appendChild(row);
    });

    wrapper.appendChild(box);
    riskFactorsEl.appendChild(wrapper);
  }
  function fillRelatedHostAlerts(item) {
    if (!hostSection || !hostListEl) {
      return;
    }
    dom.clear(hostListEl);
    if (!item.ip) {
      hostSection.classList.add("hidden");
      return;
    }
    var related = allThreats.filter(function (other) {
      return other.ip === item.ip && other.id !== item.id;
    });
    if (related.length === 0) {
      hostSection.classList.add("hidden");
      return;
    }
    hostCountEl.textContent = (related.length + 1) + " total for " + item.ip;
    related.slice(0, 5).forEach(function (other) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className =
        "w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg border border-outline-variant bg-surface-container-low/50 hover:bg-surface-container-low text-left text-[12px] transition-colors";
      var left = document.createElement("span");
      left.className = "truncate font-medium text-on-surface";
      left.textContent = other.title;
      var right = document.createElement("span");
      right.className = "shrink-0 flex items-center gap-1.5";
      right.appendChild(severity.buildPill(other.severity));
      btn.appendChild(left);
      btn.appendChild(right);
      btn.addEventListener("click", function () {
        selectThreat(other.id);
      });
      hostListEl.appendChild(btn);
    });
    hostSection.classList.remove("hidden");
  }

  function fillTriagePanel(item) {
    if (!triageSection) {
      return;
    }
    triageStatusSelect.value = severity.normalizeStatus(item.status);
    triageNotesInput.value = item.notes || "";
    triageUpdatedEl.textContent = item.updated_at ? "Updated " + item.updated_at : "";
    triageFeedbackEl.textContent = "";
    triageFeedbackEl.className = "text-[12px] text-secondary";
    dom.setDisabled(triageSaveButton, false);
    triageSection.classList.remove("hidden");
  }

  function showFilledPanel(item) {
    emptyBlock.classList.add("hidden");
    headerEl.classList.remove("hidden");
    fieldsEl.classList.remove("hidden");
    footerEl.classList.remove("hidden");

    var meta = severity.getPanelHeaderMeta(item.severity);
    severityDot.className = "sev-dot w-2.5 h-2.5";
    severityDot.style.backgroundColor = meta.dotHex;
    severityLabel.className = meta.textClass + " text-[11px] font-semibold uppercase tracking-[0.04em]";
    severityLabel.textContent = meta.label;
    if (statusPillWrap) {
      dom.clear(statusPillWrap);
      statusPillWrap.appendChild(severity.buildStatusPill(item.status));
    }
    titleEl.textContent = item.title;

    ipEl.textContent = displayIp(item.ip);
    detectedAtEl.textContent = format.isoDateTime(item.timestamp);
    ruleEl.textContent = item.title + " (" + item.type + ")";
    detailsEl.textContent = item.details;
    var riskScore = Number(item.risk_score) || 0;
    riskScoreEl.textContent = format.formatNumber(riskScore);
    riskMaxEl.textContent = format.formatNumber(config.RISK_SCORE_MAX);
    riskBar.style.width = Math.min(100, Math.max(0, (riskScore / config.RISK_SCORE_MAX) * 100)) + "%";
    maliciousTag.classList.toggle("hidden", riskScore < config.MALICIOUS_SCORE_THRESHOLD);

    fillRiskFactors(item.risk_factors);
    fillRelatedHostAlerts(item);
    fillTriagePanel(item);

    currentSelectedItem = item;

    targetAccountsEl.textContent = "-";
    logLinesSection.classList.add("hidden");
    loadEventsForThreat(item);
    loadCopilot(item);
  }

  function renderPanel() {
    if (loadFailed || allThreats.length === 0) {
      showEmptyPanel();
      return;
    }
    var selected = allThreats.filter(function (t) {
      return t.id === selectedId;
    })[0];
    if (!selected) {
      showEmptyPanel();
      return;
    }
    showFilledPanel(selected);
  }

  function render() {
    dom.clear(tbody);

    if (loadFailed) {
      dom.appendMessageRow(tbody, { colspan: 7, message: "Couldn't load threats. Check that the backend is running." });
      countText.textContent = "Displaying 0 of 0 threats";
      renderPanel();
      return;
    }

    if (allThreats.length === 0) {
      dom.appendMessageRow(tbody, { colspan: 7, message: "No threats found." });
      countText.textContent = "Displaying 0 of 0 threats";
      renderPanel();
      return;
    }

    var filtered = getFilteredThreats();
    if (filtered.length === 0) {
      dom.appendMessageRow(tbody, { colspan: 7, message: "No threats match the current filters." });
      countText.textContent = "Displaying 0 of 0 threats";
      renderPanel();
      return;
    }

    filtered.forEach(function (item) {
      tbody.appendChild(buildTableRow(item, item.id === selectedId));
    });
    updateCountText(filtered.length);
    renderPanel();
  }

  function selectThreat(id) {
    selectedId = id;
    history.replaceState(null, "", "threat-detail.html?id=" + id);
    render();
  }

  function resolveInitialSelection() {
    var params = new URLSearchParams(window.location.search);
    var idParam = params.get("id");
    if (idParam !== null) {
      var numericId = Number(idParam);
      var match = allThreats.filter(function (t) {
        return t.id === numericId;
      })[0];
      if (match) {
        selectedId = match.id;
        return;
      }
    }
    var filtered = getFilteredThreats();
    selectedId = filtered.length > 0 ? filtered[0].id : null;
  }

  function updateStatusBar() {
    statusLeft.textContent = api.USE_MOCK ? "Data source: mock" : "Data source: " + api.BASE_URL;
    statusRight.textContent = "Threats loaded: " + allThreats.length;
  }

  function handleCopyIp() {
    if (!currentSelectedItem || !currentSelectedItem.ip) {
      return;
    }
    navigator.clipboard
      .writeText(currentSelectedItem.ip)
      .then(function () {
        copyButton.textContent = "Copied";
        setTimeout(function () {
          copyButton.textContent = "Copy IP";
        }, 1500);
      })
      .catch(function (error) {
        console.error(error);
      });
  }

  function handleExportJson() {
    if (!currentSelectedItem) {
      return;
    }
    var json = JSON.stringify(currentSelectedItem, null, 2);
    var blob = new Blob([json], { type: "application/json" });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.href = url;
    link.download = "threat-" + currentSelectedItem.id + ".json";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  function handleCopyCommands() {
    if (!currentCopilotCommands.length || !copilotCopyButton) {
      return;
    }
    navigator.clipboard
      .writeText(currentCopilotCommands.join("\n"))
      .then(function () {
        var label = copilotCopyButton.querySelector("span:last-child");
        if (label) {
          label.textContent = "Copied";
          setTimeout(function () {
            label.textContent = "Copy";
          }, 1500);
        }
      })
      .catch(function (error) {
        console.error(error);
      });
  }

  function handleSaveTriage() {
    if (!currentSelectedItem || !api.updateThreatTriage) {
      return;
    }
    var targetId = currentSelectedItem.id;
    var payload = {
      status: triageStatusSelect.value,
      notes: triageNotesInput.value
    };
    dom.setDisabled(triageSaveButton, true);
    triageFeedbackEl.className = "text-[12px] text-secondary";
    triageFeedbackEl.textContent = "Saving...";

    api
      .updateThreatTriage(targetId, payload)
      .then(function (updated) {
        allThreats.forEach(function (entry) {
          if (entry.id === targetId) {
            entry.status = updated.status;
            entry.notes = updated.notes;
            entry.updated_at = updated.updated_at;
          }
        });
        if (selectedId === targetId) {
          render();
          triageFeedbackEl.className = "text-[12px] text-secondary";
          triageFeedbackEl.textContent = "Triage saved.";
        }
      })
      .catch(function (error) {
        console.error(error);
        if (selectedId === targetId) {
          dom.setDisabled(triageSaveButton, false);
          triageFeedbackEl.className = "text-[12px] text-sev-critical-text";
          triageFeedbackEl.textContent = "Couldn't save triage changes.";
        }
      });
  }

  searchInput.addEventListener("input", render);
  severitySelect.addEventListener("change", render);
  if (statusFilterSelect) {
    statusFilterSelect.addEventListener("change", render);
  }
  if (triageSaveButton) {
    triageSaveButton.addEventListener("click", handleSaveTriage);
  }

  copyIconButton.addEventListener("click", handleCopyIp);
  copyButton.addEventListener("click", handleCopyIp);
  if (copilotCopyButton) {
    copilotCopyButton.addEventListener("click", handleCopyCommands);
  }
  exportButton.addEventListener("click", handleExportJson);

  closeButton.addEventListener("click", function () {
    window.location.href = "threats.html";
  });

  api
    .getThreats()
    .then(function (data) {
      allThreats = data;
      resolveInitialSelection();
      render();
      updateStatusBar();
    })
    .catch(function (error) {
      console.error(error);
      loadFailed = true;
      render();
      updateStatusBar();
    });
})();
