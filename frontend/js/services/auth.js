/*
 * Browser session and CSRF helpers. Session credentials remain HttpOnly
 * cookies; this module never copies them into browser storage.
 */
(function () {
  window.LogAnalyzer = window.LogAnalyzer || {};
  var config = window.LogAnalyzer.config;
  var csrfPromise = null;
  var sessionPromise = null;
  var baseUrl = config.BASE_URL;

  function isLoginPage() {
    return /(?:^|\/)login\.html$/.test(window.location.pathname);
  }

  function redirectToLogin() {
    if (isLoginPage() || config.USE_MOCK) {
      return;
    }
    var next = window.location.pathname + window.location.search + window.location.hash;
    var query = new URLSearchParams();
    query.set("next", next);
    window.location.replace("login.html?" + query.toString());
  }

  function getCsrfToken() {
    if (!csrfPromise) {
      csrfPromise = fetch(baseUrl + "/auth/csrf", {
        credentials: "include",
        headers: { Accept: "application/json" }
      })
        .then(function (response) {
          if (!response.ok) {
            throw new Error("Unable to initialize the security token.");
          }
          return response.json();
        })
        .then(function (body) {
          if (!body || typeof body.csrf_token !== "string") {
            throw new Error("The server returned an invalid security token.");
          }
          return body.csrf_token;
        })
        .catch(function (error) {
          csrfPromise = null;
          throw error;
        });
    }
    return csrfPromise;
  }

  function updateUser(user) {
    var layout = window.LogAnalyzer.ui && window.LogAnalyzer.ui.layout;
    if (layout && typeof layout.setUser === "function") {
      layout.setUser(user);
    }
  }

  function ensureSession() {
    if (config.USE_MOCK || isLoginPage()) {
      return Promise.resolve(null);
    }
    if (!sessionPromise) {
      sessionPromise = fetch(baseUrl + "/auth/session", {
        credentials: "include",
        headers: { Accept: "application/json" }
      })
        .then(function (response) {
          if (!response.ok) {
            throw new Error("Unable to verify the current session.");
          }
          return response.json();
        })
        .then(function (body) {
          if (!body || body.authenticated !== true || !body.user) {
            redirectToLogin();
            var error = new Error("Sign in to continue.");
            error.name = "AuthenticationRequiredError";
            throw error;
          }
          updateUser(body.user);
          if (
            body.user.role === "analyst" &&
            /(?:^|\/)upload\.html$/.test(window.location.pathname)
          ) {
            window.location.replace("index.html");
          }
          return body.user;
        })
        .catch(function (error) {
          sessionPromise = null;
          var status = document.getElementById("app-auth-error");
          if (status) {
            status.textContent = error.message || "Session verification failed.";
          }
          throw error;
        });
    }
    return sessionPromise;
  }

  function login(username, password) {
    return getCsrfToken().then(function (token) {
      return fetch(baseUrl + "/auth/login", {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": token
        },
        body: JSON.stringify({ username: username, password: password })
      });
    }).then(function (response) {
      return response.json().catch(function () {
        return null;
      }).then(function (body) {
        if (!response.ok) {
          var message = body && body.message ? body.message : "Sign-in failed.";
          var error = new Error(message);
          error.status = response.status;
          throw error;
        }
        csrfPromise = null;
        sessionPromise = null;
        return getCsrfToken().then(function () {
          return body;
        });
      });
    });
  }

  function logout() {
    return ensureSession()
      .then(getCsrfToken)
      .then(function (token) {
        return fetch(baseUrl + "/auth/logout", {
          method: "POST",
          credentials: "include",
          headers: { "X-CSRF-Token": token }
        });
      })
      .then(function (response) {
        if (!response.ok) {
          if (response.status === 401) {
            redirectToLogin();
          }
          throw new Error("Sign-out failed. Please try again.");
        }
        sessionPromise = null;
        csrfPromise = null;
        window.location.replace("login.html");
      });
  }

  function destinationAfterLogin() {
    var requested = new URLSearchParams(window.location.search).get("next") || "index.html";
    try {
      var destination = new URL(requested, window.location.href);
      if (
        destination.origin !== window.location.origin ||
        /(?:^|\/)login\.html$/.test(destination.pathname)
      ) {
        return "index.html";
      }
      return destination.pathname + destination.search + destination.hash;
    } catch (error) {
      return "index.html";
    }
  }

  function bindLoginForm() {
    var form = document.getElementById("login-form");
    if (!form) {
      return;
    }
    var errorBox = document.getElementById("login-error");
    var submit = document.getElementById("login-submit");
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      errorBox.textContent = "";
      errorBox.hidden = true;
      submit.disabled = true;
      var username = document.getElementById("login-username").value;
      var password = document.getElementById("login-password").value;
      login(username, password)
        .then(function () {
          window.location.replace(destinationAfterLogin());
        })
        .catch(function (error) {
          errorBox.textContent = error.message || "Sign-in failed.";
          errorBox.hidden = false;
        })
        .then(function () {
          submit.disabled = false;
        });
    });
  }

  function bindLogout() {
    var button = document.getElementById("app-logout");
    if (!button) {
      return;
    }
    button.addEventListener("click", function () {
      button.disabled = true;
      logout().catch(function (error) {
        button.disabled = false;
        var status = document.getElementById("app-auth-error");
        if (status) {
          status.textContent = error.message || "Sign-out failed.";
        }
      });
    });
  }

  window.LogAnalyzer.auth = {
    ensureSession: ensureSession,
    getCsrfToken: getCsrfToken,
    login: login,
    logout: logout,
    redirectToLogin: redirectToLogin
  };

  if (isLoginPage()) {
    bindLoginForm();
  } else if (!config.USE_MOCK) {
    bindLogout();
    ensureSession().catch(function () {});
  }
})();
