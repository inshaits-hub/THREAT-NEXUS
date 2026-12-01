(function () {
  var api = window.LogAnalyzer.Api;
  var format = window.LogAnalyzer.core.format;
  var dom = window.LogAnalyzer.core.dom;
  var pagination = window.LogAnalyzer.core.pagination;
  var severity = window.LogAnalyzer.ui.severity;

  var DISABLED_BUTTON_CLASS = "btn btn-icon opacity-40 pointer-events-none";
  var ENABLED_BUTTON_CLASS = "btn btn-icon";

  var countEl = document.getElementById("threats-count");
  var searchInput = document.getElementById("threats-search");
  var severitySelect = document.getElementById("threats-filter-severity");
  var statusSelect = document.getElementById("threats-filter-status");
  var typeSelect = document.getElementById("threats-filter-type");
  var timeSelect = document.getElementById("threats-filter-time");
  var clearFiltersButton = document.getElementById("threats-clear-filters");
  var sortHeader = document.getElementById("threats-sort-last-seen");
  var sortIcon = document.getElementById("threats-sort-icon");
  var tbody = document.getElementById("threats-tbody");
  var rangeEl = document.getElementById("threats-range");
  var pageSizeSelect = document.getElementById("threats-page-size");
  var prevButton = document.getElementById("threats-prev-button");
  var nextButton = document.getElementById("threats-next-button");

  var exportButton = document.getElementById("threats-export-button");
  var exportDialogOverlay = document.getElementById("export-dialog-overlay");
  var exportDialogCloseButton = document.getElementById("export-dialog-close-button");
  var exportDialogCancelButton = document.getElementById("export-dialog-cancel-button");
  var exportDialogExportButton = document.getElementById("export-dialog-export-button");
  var exportDialogHelperText = document.getElementById("export-dialog-helper-text");
  var exportDialogError = document.getElementById("export-dialog-error");
  var exportFormatHtmlRadio = document.getElementById("export-format-html");
  var exportFormatJsonRadio = document.getElementById("export-format-json");

  var blocklistButton = document.getElementById("threats-blocklist-button");
  var blocklistOverlay = document.getElementById("blocklist-dialog-overlay");
  var blocklistCloseButton = document.getElementById("blocklist-dialog-close-button");
  var blocklistCancelButton = document.getElementById("blocklist-dialog-cancel-button");
  var blocklistMinSeverity = document.getElementById("blocklist-min-severity");
  var blocklistSummaryText = document.getElementById("blocklist-summary-text");
  var blocklistCommandsBox = document.getElementById("blocklist-commands-box");
  var blocklistNoteText = document.getElementById("blocklist-note-text");
  var blocklistError = document.getElementById("blocklist-dialog-error");
  var blocklistCopyButton = document.getElementById("blocklist-copy-button");
  var blocklistDownloadButton = document.getElementById("blocklist-download-button");
  var currentBlocklistCommands = [];

  var allThreats = [];
  var threatsLoadFailed = false;
  var state = {
    search: "",
    severity: "",
    status: "",
    type: "",
    timeWindowHours: 24,
    sortDirection: "desc",
    page: 1,
    pageSize: 25
  };

  function getReferenceTime() {
    if (allThreats.length === 0) {
      return Date.now();
    }
    return Math.max.apply(
      null,
      allThreats.map(function (item) {
        return format.parseTimestamp(item.timestamp).getTime();
      })
    );
  }

  function applyFilters() {
    var searchTerm = state.search.trim().toLowerCase();
    var referenceTime = getReferenceTime();
    var windowMs = state.timeWindowHours * 60 * 60 * 1000;

    var filtered = allThreats.filter(function (item) {
      if (searchTerm) {
        var haystack = (item.ip + " " + item.type + " " + item.title + " " + item.details).toLowerCase();
        if (haystack.indexOf(searchTerm) === -1) {
          return false;
        }
      }
      if (state.severity && item.severity !== state.severity) {
        return false;
      }
      if (state.status && severity.normalizeStatus(item.status) !== state.status) {
        return false;
      }
      if (state.type && item.type !== state.type) {
        return false;
      }
      var itemTime = format.parseTimestamp(item.timestamp).getTime();
      if (referenceTime - itemTime > windowMs) {
        return false;
      }
      return true;
    });

    filtered.sort(function (a, b) {
      var diff = format.parseTimestamp(a.timestamp).getTime() - format.parseTimestamp(b.timestamp).getTime();
      return state.sortDirection === "asc" ? diff : -diff;
    });

    return filtered;
  }

  function buildRow(item) {
    var tr = document.createElement("tr");
    tr.className = "row-link";
    tr.addEventListener("click", function () {
      window.location.href = "threat-detail.html?id=" + item.id;
    });

    var severityTd = document.createElement("td");
    severityTd.appendChild(severity.buildPill(item.severity));
    tr.appendChild(severityTd);

    var statusTd = document.createElement("td");
    statusTd.appendChild(severity.buildStatusPill(item.status));
    tr.appendChild(statusTd);

    var typeTd = document.createElement("td");
    typeTd.className = "font-medium";
    typeTd.textContent = item.title;
    tr.appendChild(typeTd);

    var ipTd = document.createElement("td");
    ipTd.className = "mono text-secondary";
    ipTd.textContent = item.ip;
    tr.appendChild(ipTd);

    var detailsTd = document.createElement("td");
    detailsTd.className = "mono text-secondary max-w-[22rem] truncate";
    detailsTd.setAttribute("title", item.details);
    detailsTd.textContent = item.details;
    tr.appendChild(detailsTd);

    var riskTd = document.createElement("td");
    riskTd.className = "num";
    riskTd.textContent = format.formatNumber(item.risk_score);
    tr.appendChild(riskTd);

    var timestampTd = document.createElement("td");
    timestampTd.className = "num mono text-secondary";
    timestampTd.textContent = format.isoDateTime(item.timestamp);
    tr.appendChild(timestampTd);

    return tr;
  }

  function setButtonDisabled(button, disabled) {
    dom.setDisabled(button, disabled);
    button.className = disabled ? DISABLED_BUTTON_CLASS : ENABLED_BUTTON_CLASS;
  }

  function updateSortIcon() {
    if (state.sortDirection === "desc") {
      sortIcon.textContent = "arrow_downward";
      sortIcon.setAttribute("data-icon", "arrow_downward");
    } else {
      sortIcon.textContent = "arrow_upward";
      sortIcon.setAttribute("data-icon", "arrow_upward");
    }
  }

  function render() {
    dom.clear(tbody);

    var filtered = applyFilters();
    var result = pagination.paginate(filtered, state.page, state.pageSize);
    state.page = result.page;

    if (result.total === 0) {
      dom.appendMessageRow(tbody, { colspan: 7, message: "No threats match the current filters." });
    } else {
      result.pageItems.forEach(function (item) {
        tbody.appendChild(buildRow(item));
      });
    }

    rangeEl.textContent = result.rangeText;

    setButtonDisabled(prevButton, result.page <= 1 || result.total === 0);
    setButtonDisabled(nextButton, result.page >= result.totalPages || result.total === 0);
  }

  function renderLoadFailure() {
    dom.clear(tbody);
    dom.appendMessageRow(tbody, { colspan: 7, message: "Couldn't load threats. Check that the backend is running." });
    rangeEl.textContent = "0 of 0";
    setButtonDisabled(prevButton, true);
    setButtonDisabled(nextButton, true);
  }

  searchInput.addEventListener("input", function () {
    state.search = searchInput.value;
    state.page = 1;
    render();
  });

  severitySelect.addEventListener("change", function () {
    state.severity = severitySelect.value;
    state.page = 1;
    render();
  });

  if (statusSelect) {
    statusSelect.addEventListener("change", function () {
      state.status = statusSelect.value;
      state.page = 1;
      render();
    });
  }

  typeSelect.addEventListener("change", function () {
    state.type = typeSelect.value;
    state.page = 1;
    render();
  });

  timeSelect.addEventListener("change", function () {
    state.timeWindowHours = Number(timeSelect.value);
    state.page = 1;
    render();
  });

  clearFiltersButton.addEventListener("click", function () {
    state.search = "";
    state.severity = "";
    state.status = "";
    state.type = "";
    state.timeWindowHours = 24;
    state.page = 1;
    searchInput.value = "";
    severitySelect.value = "";
    if (statusSelect) {
      statusSelect.value = "";
    }
    typeSelect.value = "";
    timeSelect.value = "24";
    render();
  });

  sortHeader.addEventListener("click", function () {
    state.sortDirection = state.sortDirection === "desc" ? "asc" : "desc";
    updateSortIcon();
    render();
  });

  pageSizeSelect.addEventListener("change", function () {
    state.pageSize = Number(pageSizeSelect.value);
    state.page = 1;
    render();
  });

  prevButton.addEventListener("click", function () {
    if (state.page > 1) {
      state.page -= 1;
      render();
    }
  });

  nextButton.addEventListener("click", function () {
    var totalPages = Math.max(1, Math.ceil(applyFilters().length / state.pageSize));
    if (state.page < totalPages) {
      state.page += 1;
      render();
    }
  });

  function openExportDialog() {
    exportDialogOverlay.classList.remove("hidden");
    exportFormatHtmlRadio.checked = true;
    exportFormatJsonRadio.checked = false;
    exportDialogError.classList.add("hidden");
    exportDialogError.textContent = "";
    exportDialogHelperText.textContent = threatsLoadFailed
      ? "The report includes all stored threats. Filters on this page are not applied."
      : "The report includes all " + format.formatNumber(allThreats.length) + " stored threats. Filters on this page are not applied.";
    exportFormatHtmlRadio.focus();
  }

  function closeExportDialog() {
    exportDialogOverlay.classList.add("hidden");
    exportButton.focus();
  }

  exportButton.addEventListener("click", openExportDialog);

  exportDialogCloseButton.addEventListener("click", closeExportDialog);

  exportDialogCancelButton.addEventListener("click", closeExportDialog);

  exportDialogOverlay.addEventListener("click", function (event) {
    if (event.target === exportDialogOverlay) {
      closeExportDialog();
    }
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && !exportDialogOverlay.classList.contains("hidden")) {
      closeExportDialog();
    }
    if (event.key === "Escape" && blocklistOverlay && !blocklistOverlay.classList.contains("hidden")) {
      closeBlocklistDialog();
    }
  });

  function loadBlocklistPreview() {
    if (!blocklistOverlay || !api.getCopilotBlocklist) {
      return;
    }
    var minSev = blocklistMinSeverity ? blocklistMinSeverity.value : "";
    currentBlocklistCommands = [];
    blocklistError.classList.add("hidden");
    blocklistError.textContent = "";
    blocklistSummaryText.textContent = "Generating...";
    dom.clear(blocklistCommandsBox);
    dom.setDisabled(blocklistCopyButton, true);
    dom.setDisabled(blocklistDownloadButton, true);

    api.getCopilotBlocklist(minSev ? { severity: minSev } : {})
      .then(function (data) {
        currentBlocklistCommands = (data.commands || []).slice();
        blocklistSummaryText.textContent =
          format.formatNumber(data.total_ips) + " IP(s) from " +
          format.formatNumber(data.total_threats) + " active alert(s)";
        blocklistNoteText.textContent = data.note || "";
        dom.clear(blocklistCommandsBox);
        if (currentBlocklistCommands.length === 0) {
          var emptyLine = document.createElement("div");
          emptyLine.className = "text-secondary";
          emptyLine.textContent = "No active attacker IPs match this severity filter.";
          blocklistCommandsBox.appendChild(emptyLine);
        } else {
          currentBlocklistCommands.forEach(function (cmd) {
            var line = document.createElement("div");
            line.textContent = cmd;
            blocklistCommandsBox.appendChild(line);
          });
        }
        dom.setDisabled(blocklistCopyButton, currentBlocklistCommands.length === 0);
        dom.setDisabled(blocklistDownloadButton, false);
      })
      .catch(function (error) {
        console.error(error);
        blocklistSummaryText.textContent = "Unavailable";
        blocklistError.textContent = "Couldn't load the Copilot blocklist. Check that the backend is running.";
        blocklistError.classList.remove("hidden");
      });
  }

  function openBlocklistDialog() {
    if (!blocklistOverlay) {
      return;
    }
    blocklistOverlay.classList.remove("hidden");
    loadBlocklistPreview();
    if (blocklistMinSeverity) {
      blocklistMinSeverity.focus();
    }
  }

  function closeBlocklistDialog() {
    if (!blocklistOverlay) {
      return;
    }
    blocklistOverlay.classList.add("hidden");
    if (blocklistButton) {
      blocklistButton.focus();
    }
  }

  if (blocklistButton) {
    blocklistButton.addEventListener("click", openBlocklistDialog);
  }
  if (blocklistCloseButton) {
    blocklistCloseButton.addEventListener("click", closeBlocklistDialog);
  }
  if (blocklistCancelButton) {
    blocklistCancelButton.addEventListener("click", closeBlocklistDialog);
  }
  if (blocklistOverlay) {
    blocklistOverlay.addEventListener("click", function (event) {
      if (event.target === blocklistOverlay) {
        closeBlocklistDialog();
      }
    });
  }
  if (blocklistMinSeverity) {
    blocklistMinSeverity.addEventListener("change", loadBlocklistPreview);
  }
  if (blocklistCopyButton) {
    blocklistCopyButton.addEventListener("click", function () {
      if (!currentBlocklistCommands.length) {
        return;
      }
      navigator.clipboard
        .writeText(currentBlocklistCommands.join("\n"))
        .then(function () {
          var label = blocklistCopyButton.querySelector("span:last-child");
          if (label) {
            label.textContent = "Copied";
            setTimeout(function () {
              label.textContent = "Copy commands";
            }, 1500);
          }
        })
        .catch(function (error) {
          console.error(error);
        });
    });
  }
  if (blocklistDownloadButton) {
    blocklistDownloadButton.addEventListener("click", function () {
      var minSev = blocklistMinSeverity ? blocklistMinSeverity.value : "";
      var label = blocklistDownloadButton.querySelector("span:last-child");
      dom.setDisabled(blocklistDownloadButton, true);
      if (label) {
        label.textContent = "Downloading...";
      }
      api.downloadCopilotBlocklist(minSev ? { severity: minSev } : {})
        .then(function () {
          dom.setDisabled(blocklistDownloadButton, false);
          if (label) {
            label.textContent = "Download .sh";
          }
        })
        .catch(function (error) {
          console.error(error);
          dom.setDisabled(blocklistDownloadButton, false);
          if (label) {
            label.textContent = "Download .sh";
          }
          blocklistError.textContent = "Couldn't download the blocklist script.";
          blocklistError.classList.remove("hidden");
        });
    });
  }

  exportDialogExportButton.addEventListener("click", function () {
    var exportFormat = exportFormatJsonRadio.checked ? "json" : "html";
    exportDialogExportButton.setAttribute("disabled", "");
    exportDialogExportButton.textContent = "Exporting...";
    api.exportReport(exportFormat)
      .then(function () {
        exportDialogExportButton.removeAttribute("disabled");
        exportDialogExportButton.textContent = "Export";
        closeExportDialog();
      })
      .catch(function (error) {
        console.error(error);
        exportDialogExportButton.removeAttribute("disabled");
        exportDialogExportButton.textContent = "Export";
        exportDialogError.textContent = "Couldn't export the report. Check that the backend is running.";
        exportDialogError.classList.remove("hidden");
      });
  });

    var refreshTimer = null;

  // silent = live refresh: on failure keep showing the table we already have.
  function loadThreats(silent) {
    return api.getThreats()
      .then(function (data) {
        allThreats = data;
        threatsLoadFailed = false;
        countEl.textContent = format.formatNumber(allThreats.length);
        render();
      })
      .catch(function (error) {
        console.error(error);
        if (silent) {
          return;
        }
        threatsLoadFailed = true;
        countEl.textContent = "-";
        renderLoadFailure();
      });
  }

  // A whole upload can emit dozens of alerts within milliseconds; wait for the
  // burst to settle and reload the list once.
  window.addEventListener("threat-alert", function () {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(function () {
      loadThreats(true);
    }, 300);
  });

  updateSortIcon();
  loadThreats(false);
})();
