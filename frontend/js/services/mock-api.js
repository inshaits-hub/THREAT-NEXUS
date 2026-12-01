/*
 * Mock implementations of every endpoint LogAnalyzer.Api exposes. Used
 * in place of the real fetch calls whenever LogAnalyzer.config.USE_MOCK
 * is true. Honors the "mock" URL query param (?mock=empty / ?mock=error)
 * as a frontend testing switch - it has no effect on the real API.
 */
(function () {
  window.LogAnalyzer = window.LogAnalyzer || {};
  window.LogAnalyzer.services = window.LogAnalyzer.services || {};

  var config = window.LogAnalyzer.config;
  var mockData = window.LogAnalyzer.services.mockData;
  var reportBuilder = window.LogAnalyzer.services.reportBuilder;
  var download = window.LogAnalyzer.services.download;

  function mockResponse(data, delayMs) {
    var delay = typeof delayMs === "number" ? delayMs : 300;
    return new Promise(function (resolve) {
      setTimeout(function () {
        resolve(data);
      }, delay);
    });
  }

  function mockError() {
    return new Promise(function (resolve, reject) {
      setTimeout(function () {
        reject(new Error("Mock network error"));
      }, 300);
    });
  }

  function getSummary() {
    var scenario = config.getMockScenario();
    if (scenario === "error") {
      return mockError();
    }
    if (scenario === "empty") {
      return mockResponse({
        total_events: 0,
        total_threats: 0,
        critical_threats: 0,
        unique_ips: 0
      });
    }
    return mockResponse(mockData.SUMMARY);
  }

  function getStats() {
    var scenario = config.getMockScenario();
    if (scenario === "error") {
      return mockError();
    }
    if (scenario === "empty") {
      return mockResponse({
        severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
        top_risk_ips: [],
        recent_summaries: []
      });
    }
    return mockResponse(mockData.STATS);
  }

  function getThreats(params) {
    var scenario = config.getMockScenario();
    if (scenario === "error") {
      return mockError();
    }
    if (scenario === "empty") {
      return mockResponse([]);
    }
    var severity = params && params.severity;
    var ip = params && params.ip;
    var status = params && params.status;
    var limit = params && params.limit;
    var results = mockData.THREATS.filter(function (item) {
      if (severity && item.severity !== severity) {
        return false;
      }
      if (ip && item.ip !== ip) {
        return false;
      }
      var itemStatus = (item.status || "OPEN").toUpperCase();
      if (status && itemStatus !== String(status).toUpperCase()) {
        return false;
      }
      return true;
    }).map(function (item) {
      return Object.assign({ status: "OPEN", notes: "" }, item);
    });
    if (limit) {
      results = results.slice(0, limit);
    }
    return mockResponse(results.slice());
  }

  function getEvents(params) {
    var scenario = config.getMockScenario();
    if (scenario === "error") {
      return mockError();
    }
    if (scenario === "empty") {
      return mockResponse({ count: 0, events: [] });
    }
    var ip = params && params.ip;
    var limit = (params && params.limit) || 200;
    var results = mockData.EVENTS.filter(function (item) {
      if (ip && item.ip !== ip) {
        return false;
      }
      return true;
    });
    if (limit) {
      results = results.slice(0, limit);
    }
    return mockResponse({ count: results.length, events: results.slice() });
  }

  // Same contract as the real XHR upload in api.js: a cancelled upload
  // rejects with an error whose `name` is "AbortError", so callers detect
  // it by name instead of matching on the message text.
  function buildMockPlaybook(threat) {
    var ip = threat.ip || "<ATTACKER_IP>";
    var warnings = threat.ip
      ? []
      : ["No source IP on this alert; <ATTACKER_IP> is a placeholder."];
    var byType = {
      SSH_BRUTE_FORCE_SUCCESS: {
        explanation: "A successful SSH login for " + ip + " followed repeated failed attempts - treat the account as compromised until verified.",
        steps: [
          "Reset credentials for the accessed account immediately.",
          "Inspect ~/.ssh/authorized_keys and recent shell history.",
          "Block the source IP pending investigation."
        ],
        commands: ["sudo ufw deny from " + ip + " comment 'ThreatNexus: post-brute login'"]
      },
      SSH_BRUTE_FORCE: {
        explanation: "Repeated failed SSH login attempts from " + ip + " inside a short window indicate credential brute-forcing.",
        steps: [
          "Confirm " + ip + " is not a trusted NAT or VPN egress address.",
          "Enforce key-only SSH authentication and rate limiting.",
          "Review targeted user accounts for weak credentials."
        ],
        commands: [
          "sudo ufw deny from " + ip + " comment 'ThreatNexus: SSH brute force'",
          "sudo ufw limit in on eth0 port 22 proto tcp"
        ]
      },
      SQL_INJECTION: {
        explanation: "HTTP payloads from " + ip + " matched SQL injection signatures aimed at probing or mutating database queries.",
        steps: [
          "Verify parameterized queries or ORM bindings on the targeted endpoint.",
          "Inspect application and database logs around this timestamp.",
          "Rate-limit or block the source while the route is verified."
        ],
        commands: ["sudo ufw deny from " + ip + " comment 'ThreatNexus: SQL injection'"]
      },
      DIRECTORY_TRAVERSAL: {
        explanation: "Requests from " + ip + " attempted path traversal to read sensitive host files outside the web root.",
        steps: [
          "Verify path canonicalization and file allow-lists on the endpoint.",
          "Confirm web-server user permissions cannot read system files.",
          "Block the source if unauthorized probing continues."
        ],
        commands: ["sudo ufw deny from " + ip + " comment 'ThreatNexus: traversal attempt'"]
      },
      XSS_ATTEMPT: {
        explanation: "Requests from " + ip + " contained script tags or event handlers consistent with an XSS probe.",
        steps: [
          "Confirm output encoding on the targeted route.",
          "Review any stored user content submitted near this timestamp.",
          "Rate-limit the source pending verification."
        ],
        commands: ["sudo ufw deny from " + ip + " comment 'ThreatNexus: XSS attempt'"]
      }
    };
    var template = byType[threat.type] || {
      explanation: "Suspicious " + threat.title + " activity detected from " + ip + ". Review the matched log lines before applying firewall changes.",
      steps: [
        "Confirm the source is not an authorized scanner or internal service.",
        "Review the related log lines and affected endpoints.",
        "Block or rate-limit the source if confirmed malicious."
      ],
      commands: ["sudo ufw deny from " + ip + " comment 'ThreatNexus: " + threat.type + "'"]
    };
    return {
      threat_id: threat.id,
      analysis: {
        attack_type: threat.type,
        title: threat.title,
        ip: threat.ip || null,
        evidence: threat.details || "",
        severity: threat.severity
      },
      explanation: template.explanation,
      playbook: {
        steps: template.steps,
        commands: template.commands,
        warnings: warnings,
        note: "ThreatNexus only recommends defensive commands - review each one and run it yourself; the platform never modifies the firewall."
      }
    };
  }

  function getCopilot(id) {
    var scenario = config.getMockScenario();
    if (scenario === "error") {
      return mockError();
    }
    if (scenario === "empty") {
      return Promise.reject(new Error("Threat " + id + " not found."));
    }
    var match = mockData.THREATS.filter(function (item) {
      return item.id === Number(id);
    })[0];
    if (!match) {
      return Promise.reject(new Error("Threat " + id + " not found."));
    }
    return mockResponse(buildMockPlaybook(match));
  }
  function updateThreatTriage(id, payload) {
    if (config.getMockScenario() === "error") {
      return mockError();
    }
    var match = mockData.THREATS.filter(function (item) {
      return item.id === Number(id);
    })[0];
    if (!match) {
      return Promise.reject(new Error("Threat " + id + " not found."));
    }
    if (payload && typeof payload.status === "string") {
      match.status = payload.status.trim().toUpperCase();
    }
    if (payload && typeof payload.notes === "string") {
      match.notes = payload.notes.trim();
    }
    match.updated_at = download.formatReportTimestamp(new Date());
    return mockResponse({
      id: match.id,
      type: match.type,
      ip: match.ip,
      severity: match.severity,
      status: match.status || "OPEN",
      notes: match.notes || "",
      updated_at: match.updated_at
    }, 150);
  }

  function buildMockBlocklist(params) {
    var SEVERITY_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    var minSeverity = params && params.severity ? String(params.severity).toUpperCase() : "";
    var threshold = minSeverity && SEVERITY_RANK.hasOwnProperty(minSeverity) ? SEVERITY_RANK[minSeverity] : 3;
    var byIp = {};
    var activeCount = 0;

    mockData.THREATS.forEach(function (item) {
      var st = (item.status || "OPEN").toUpperCase();
      if (st === "RESOLVED" || st === "FALSE_POSITIVE") {
        return;
      }
      var rank = SEVERITY_RANK.hasOwnProperty(item.severity) ? SEVERITY_RANK[item.severity] : 3;
      if (rank > threshold || !item.ip) {
        return;
      }
      activeCount += 1;
      var entry = byIp[item.ip];
      if (!entry) {
        byIp[item.ip] = {
          ip: item.ip,
          highest_severity: item.severity,
          _rank: rank,
          max_risk_score: Number(item.risk_score) || 0,
          threat_count: 1,
          attack_types: [item.type]
        };
      } else {
        entry.threat_count += 1;
        entry.max_risk_score = Math.max(entry.max_risk_score, Number(item.risk_score) || 0);
        if (rank < entry._rank) {
          entry._rank = rank;
          entry.highest_severity = item.severity;
        }
        if (entry.attack_types.indexOf(item.type) === -1) {
          entry.attack_types.push(item.type);
        }
      }
    });

    var entries = Object.keys(byIp)
      .map(function (ip) {
        return byIp[ip];
      })
      .sort(function (a, b) {
        if (a._rank !== b._rank) {
          return a._rank - b._rank;
        }
        if (a.max_risk_score !== b.max_risk_score) {
          return b.max_risk_score - a.max_risk_score;
        }
        return a.ip.localeCompare(b.ip);
      })
      .map(function (entry) {
        var types = entry.attack_types.slice().sort();
        var tag = types.slice(0, 2).join(", ") + (types.length > 2 ? " +" + (types.length - 2) : "");
        return {
          ip: entry.ip,
          highest_severity: entry.highest_severity,
          max_risk_score: entry.max_risk_score,
          threat_count: entry.threat_count,
          attack_types: types,
          command: "sudo ufw deny from " + entry.ip + " comment 'ThreatNexus: " + tag + "'"
        };
      });

    return {
      generated_at: download.formatReportTimestamp(new Date()) + " UTC",
      total_ips: entries.length,
      total_threats: activeCount,
      skipped_count: 0,
      entries: entries,
      commands: entries.map(function (entry) {
        return entry.command;
      }),
      warnings: [],
      note: "ThreatNexus only recommends defensive commands - review each one and run it yourself; the platform never modifies the firewall."
    };
  }

  function getCopilotBlocklist(params) {
    var scenario = config.getMockScenario();
    if (scenario === "error") {
      return mockError();
    }
    if (scenario === "empty") {
      return mockResponse({
        generated_at: download.formatReportTimestamp(new Date()) + " UTC",
        total_ips: 0,
        total_threats: 0,
        skipped_count: 0,
        entries: [],
        commands: [],
        warnings: [],
        note: "ThreatNexus only recommends defensive commands - review each one and run it yourself; the platform never modifies the firewall."
      }, 150);
    }
    return mockResponse(buildMockBlocklist(params), 150);
  }

  function downloadCopilotBlocklist(params) {
    var scenario = config.getMockScenario();
    if (scenario === "error") {
      return mockError();
    }
    var data = scenario === "empty" ? { total_ips: 0, total_threats: 0, entries: [], note: "" } : buildMockBlocklist(params);
    var lines = [
      "#!/usr/bin/env bash",
      "# ThreatNexus Copilot - Recommended UFW Blocklist (Review Before Running)",
      "# Active attacker IPs: " + data.total_ips + " (from " + data.total_threats + " active threat(s))",
      ""
    ];
    if (data.entries.length === 0) {
      lines.push("# No active attacker IPs matched the selected filter.");
    } else {
      data.entries.forEach(function (entry) {
        lines.push("# " + entry.ip + " | " + entry.highest_severity + " (risk " + entry.max_risk_score + ")");
        lines.push(entry.command);
      });
    }
    var filename = "threatnexus_blocklist_" + download.formatFileStamp(new Date()) + "_mock.sh";
    var blob = new Blob([lines.join("\n") + "\n"], { type: "text/plain" });
    download.triggerBlobDownload(blob, filename);
    return mockResponse(undefined, 150);
  }

  function getHostSummary(ip) {
    if (config.getMockScenario() === "error") {
      return mockError();
    }
    var threats = mockData.THREATS.filter(function (item) {
      return item.ip === ip;
    });
    var events = mockData.EVENTS.filter(function (item) {
      return item.ip === ip;
    });
    if (threats.length === 0 && events.length === 0) {
      return Promise.reject(new Error("No threats or events found for " + ip));
    }
    return mockResponse({
      ip: ip,
      threat_count: threats.length,
      event_count: events.length,
      threats: threats
    }, 150);
  }

  function abortError() {
    var error = new Error("Upload cancelled");
    error.name = "AbortError";
    return error;
  }

  function uploadLogFile(file, options) {
    options = options || {};
    var onProgress = options.onProgress;

    if (config.getMockScenario() === "error") {
      return new Promise(function (resolve, reject) {
        var cancelled = false;
        var failTimer = null;

        var tickTimer = setTimeout(function () {
          if (cancelled) {
            return;
          }
          if (typeof onProgress === "function") {
            onProgress(20);
          }
          failTimer = setTimeout(function () {
            if (cancelled) {
              return;
            }
            reject(new Error("Mock network error"));
          }, 300);
        }, 300);

        if (options.signal) {
          options.signal.addEventListener("abort", function () {
            cancelled = true;
            clearTimeout(tickTimer);
            if (failTimer) {
              clearTimeout(failTimer);
            }
            reject(abortError());
          });
        }
      });
    }

    return new Promise(function (resolve, reject) {
      var percent = 0;
      var cancelled = false;

      var timer = setInterval(function () {
        if (cancelled) {
          return;
        }
        percent = Math.min(percent + 20, 100);
        if (typeof onProgress === "function") {
          onProgress(percent);
        }
        if (percent >= 100) {
          clearInterval(timer);
          resolve({
            status: "success",
            filename: file.name,
            parsed_events: 1418,
            threats_detected: 12,
            severity_counts: { CRITICAL: 2, HIGH: 6, MEDIUM: 4, LOW: 0 },
            high_risk_accounts: ["root", "admin"],
            riskiest_ip: { ip: "203.0.113.45", risk_score: 92, threat_count: 2 },
            message: "Analyzed 1418 events, 12 alerts."
          });
        }
      }, 300);

      if (options.signal) {
        options.signal.addEventListener("abort", function () {
          cancelled = true;
          clearInterval(timer);
          reject(abortError());
        });
      }
    });
  }

  function exportReport(format) {
    var now = new Date();
    var fileStamp = download.formatFileStamp(now);

    var scenario = config.getMockScenario();
    if (scenario === "error") {
      return mockError();
    }
    var threats = scenario === "empty" ? [] : mockData.THREATS.slice();
    var summary = scenario === "empty"
      ? { total_events: 0, total_threats: 0, critical_threats: 0, unique_ips: 0 }
      : mockData.SUMMARY;
    var stats = scenario === "empty"
      ? { severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }, top_risk_ips: [], recent_summaries: [] }
      : mockData.STATS;
    var generatedAt = download.formatReportTimestamp(now);
    var filename = "report_" + fileStamp + "_mock." + format;

    return new Promise(function (resolve) {
      setTimeout(function () {
        var blob = format === "json"
          ? new Blob([reportBuilder.buildJsonReport(generatedAt, summary, stats, threats)], { type: "application/json" })
          : new Blob([reportBuilder.buildHtmlReport(generatedAt, summary, threats)], { type: "text/html" });
        download.triggerBlobDownload(blob, filename);
        resolve();
      }, 300);
    });
  }

  window.LogAnalyzer.services.mockApi = {
    getSummary: getSummary,
    getStats: getStats,
    getThreats: getThreats,
    getEvents: getEvents,
    getCopilot: getCopilot,
    updateThreatTriage: updateThreatTriage,
    getCopilotBlocklist: getCopilotBlocklist,
    downloadCopilotBlocklist: downloadCopilotBlocklist,
    getHostSummary: getHostSummary,
    uploadLogFile: uploadLogFile,
    exportReport: exportReport
  };
})();
