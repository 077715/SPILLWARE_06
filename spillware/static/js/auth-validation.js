/* Shared strict live + click-outside (blur) validation for SPILLWARE Sign-In and Registration forms. */
(function () {
  "use strict";

  var USERNAME_CHAR_RE = /^[A-Za-z0-9_.-]+$/;
  var EMAIL_RE = /^[^\s@]+@[^\s@]+\.[A-Za-z]{2,}$/;

  function findErrorAnchor(input) {
    var parent = input.parentElement;
    if (parent && (parent.classList.contains("pw-wrap") || parent.classList.contains("sw-password-wrap"))) {
      return parent;
    }
    return input;
  }

  function getOrCreateErrorEl(input) {
    var anchor = findErrorAnchor(input);
    var next = anchor.nextElementSibling;
    if (next && next.classList.contains("sw-field-err") && next.dataset.forField === input.id) {
      return next;
    }
    var err = document.createElement("div");
    err.className = "sw-field-err";
    err.dataset.forField = input.id || input.name || "";
    err.setAttribute("role", "alert");
    err.setAttribute("aria-live", "polite");
    err.hidden = true;
    anchor.insertAdjacentElement("afterend", err);
    return err;
  }

  function setFieldState(input, msg) {
    var err = getOrCreateErrorEl(input);
    if (msg) {
      input.classList.add("is-invalid");
      input.classList.remove("is-valid");
      input.setAttribute("aria-invalid", "true");
      err.textContent = msg;
      err.hidden = false;
      return false;
    }
    input.classList.remove("is-invalid");
    input.removeAttribute("aria-invalid");
    if ((input.value || "").trim().length > 0) {
      input.classList.add("is-valid");
    } else {
      input.classList.remove("is-valid");
    }
    err.textContent = "";
    err.hidden = true;
    return true;
  }

  function validateField(form, input, mode) {
    // mode: "input" (live typing) or "strict" (blur / submit)
    var name = input.name || "";
    var raw = input.value || "";
    var val = raw.trim();
    var formType = form.getAttribute("data-sw-auth-form") || "login";

    if (name === "identifier" || name === "username") {
      // Immediate numbers-only check on every keystroke, blur, and submit
      if (/^\d+$/.test(val)) {
        return "Numbers only is not allowed — include both letters and numbers (e.g. user123).";
      }
      if (val && val.indexOf("@") === -1 && !USERNAME_CHAR_RE.test(val)) {
        return "Use only letters, numbers, _, ., or - (no spaces or special symbols).";
      }
      if (mode === "input") {
        // Clear error immediately once no longer numbers-only / invalid-char, unless already invalid
        if (input.classList.contains("is-invalid")) {
          // Re-run strict rules to see if the user finished fixing it
          return validateField(form, input, "strict");
        }
        return "";
      }

      if (!val) {
        return name === "identifier"
          ? "Enter your username or email address."
          : "Enter a username with both letters and numbers (e.g. user123).";
      }

      if (val.indexOf("@") !== -1) {
        if (formType === "register") {
          return "Username cannot be an email address — use letters and numbers (e.g. user123).";
        }
        if (!EMAIL_RE.test(val)) {
          return "Email address is incomplete — enter a full email like name@example.com.";
        }
        return "";
      }

      if (val.length < 3) {
        return "Incomplete username — enter at least 3 characters (letters and numbers).";
      }
      if (val.length > 32) {
        return "Username must be 32 characters or fewer.";
      }

      var hasLetter = /[A-Za-z]/.test(val);
      var hasDigit = /\d/.test(val);

      if (formType === "register") {
        if (!hasLetter || !hasDigit) {
          return "Username must include both letters and numbers (e.g. user125).";
        }
        return "";
      }

      // Login identifier: allow bootstrap "admin" account, otherwise enforce letters + numbers
      if (val.toLowerCase() !== "admin" && (!hasLetter || !hasDigit)) {
        return "Username must include both letters and numbers (or enter your full email).";
      }
      return "";
    }

    if (name === "full_name") {
      if (/^\d+$/.test(val)) {
        return "Full name cannot be numbers only — enter letters.";
      }
      if (mode === "input") {
        if (input.classList.contains("is-invalid")) return validateField(form, input, "strict");
        return "";
      }
      if (!val) return "Enter your full name.";
      if (val.length < 2 || !/[A-Za-z]/.test(val)) {
        return "Complete your full name (at least 2 letters).";
      }
      return "";
    }

    if (name === "email") {
      if (mode === "input") {
        if (input.classList.contains("is-invalid")) return validateField(form, input, "strict");
        return "";
      }
      if (!val) return "Enter your email address.";
      if (!EMAIL_RE.test(val)) {
        return "Complete your email address (e.g. name@example.com).";
      }
      return "";
    }

    if (name === "password") {
      if (mode === "input") {
        if (input.classList.contains("is-invalid")) return validateField(form, input, "strict");
        return "";
      }
      if (!raw) return "Enter your password.";
      if (formType === "register") {
        if (raw.length < 8) {
          return "Password is incomplete — enter at least 8 characters.";
        }
        if (!/[A-Za-z]/.test(raw) || !/\d/.test(raw)) {
          return "Password must include both letters and numbers.";
        }
      } else {
        if (raw.trim().length < 4) {
          return "Password is incomplete — enter your full password.";
        }
      }
      return "";
    }

    if (name === "confirm_password") {
      var pwInput = form.querySelector('input[name="password"]');
      var pwVal = pwInput ? pwInput.value : "";
      if (mode === "input") {
        if (raw && raw !== pwVal) return "Passwords do not match.";
        return "";
      }
      if (!raw) return "Confirm your password.";
      if (raw !== pwVal) return "Passwords do not match.";
      return "";
    }

    return "";
  }

  function isExemptFocusTarget(rel) {
    if (!rel) return false;
    return Boolean(
      rel.closest(
        ".pw-tog, .sw-password-toggle, #drawer-close, #drawer-bg, [data-login-tab], [data-admin-tab], " +
        "#tab-signin-btn, #tab-reg-btn, button[type='submit'], input[type='submit'], a[href], summary, [data-dr-role]"
      )
    );
  }

  function attachFormValidation(form) {
    form.setAttribute("novalidate", "novalidate");
    var inputs = Array.prototype.slice.call(
      form.querySelectorAll('input[type="text"], input[type="email"], input[type="password"]')
    );

    inputs.forEach(function (inp) {
      inp.addEventListener("input", function () {
        var msg = validateField(form, inp, "input");
        if (msg) {
          setFieldState(inp, msg);
        } else if (inp.classList.contains("is-invalid") || (inp.value || "").trim().length > 0) {
          // Show valid green ring only if strict passes, otherwise clear stale invalid message while typing
          var strictMsg = validateField(form, inp, "strict");
          if (!strictMsg) {
            setFieldState(inp, "");
          } else {
            inp.classList.remove("is-invalid", "is-valid");
            var err = getOrCreateErrorEl(inp);
            err.hidden = true;
            err.textContent = "";
          }
        }
        if (inp.name === "password") {
          var cpw = form.querySelector('input[name="confirm_password"]');
          if (cpw && cpw.value) {
            setFieldState(cpw, validateField(form, cpw, "strict"));
          }
        }
      });

      inp.addEventListener("blur", function (ev) {
        if (isExemptFocusTarget(ev.relatedTarget)) return;
        var msg = validateField(form, inp, "strict");
        setFieldState(inp, msg);
      });
    });

    // Validate on click anywhere outside active input (even on non-focusable elements)
    document.addEventListener("pointerdown", function (ev) {
      var active = document.activeElement;
      if (!active || active.tagName !== "INPUT" || !form.contains(active)) return;
      if (ev.target === active) return;
      if (isExemptFocusTarget(ev.target)) return;
      // Validate immediately on click anywhere outside
      var msg = validateField(form, active, "strict");
      setFieldState(active, msg);
    }, true);

    form.addEventListener("submit", function (e) {
      var firstBad = null;
      inputs.forEach(function (inp) {
        var msg = validateField(form, inp, "strict");
        var ok = setFieldState(inp, msg);
        if (!ok && !firstBad) firstBad = inp;
      });
      if (firstBad) {
        e.preventDefault();
        firstBad.focus();
      }
    }, true);
  }

  function initAll() {
    document.querySelectorAll("form[data-sw-auth-form]").forEach(attachFormValidation);
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initAll);
  } else {
    initAll();
  }
})();
