/*
 * Thin fetch wrapper used by the real (non-mock) API calls.
 */
(function () {
  window.LogAnalyzer = window.LogAnalyzer || {};
  window.LogAnalyzer.services = window.LogAnalyzer.services || {};

  var config = window.LogAnalyzer.config;
  var BASE_URL = config.BASE_URL;

  function buildAuthHeaders(extra) {
    var headers = Object.assign({}, extra || {});
    if (config.API_TOKEN && !headers.Authorization) {
      headers.Authorization = "Bearer " + config.API_TOKEN;
    }
    return headers;
  }

  function request(path, options) {
    var opts = Object.assign({}, options || {});
    if (config.API_TOKEN) {
      opts.headers = buildAuthHeaders(opts.headers);
    }
    return fetch(BASE_URL + path, opts).then(function (response) {
      if (!response.ok) {
        throw new Error("Request to " + path + " failed with HTTP status " + response.status);
      }
      return response.json();
    });
  }

  // Null/undefined/empty values are dropped rather than stringified. The
  // backend guards optional filters with `if ip:` / `if severity:`, so
  // sending "null" would be worse than sending nothing: it both escapes
  // the guard and changes the response versus omitting the parameter.
  function buildQueryString(params) {
    if (!params) {
      return "";
    }
    var parts = Object.keys(params)
      .filter(function (key) {
        var value = params[key];
        return value !== null && value !== undefined && value !== "";
      })
      .map(function (key) {
        return encodeURIComponent(key) + "=" + encodeURIComponent(params[key]);
      });
    return parts.length === 0 ? "" : "?" + parts.join("&");
  }

  window.LogAnalyzer.services.http = {
    BASE_URL: BASE_URL,
    buildAuthHeaders: buildAuthHeaders,
    request: request,
    buildQueryString: buildQueryString
  };
})();
