(function () {
  const form = document.getElementById("webLoginForm");
  const emailInput = document.getElementById("email");
  const passwordInput = document.getElementById("password");
  const errorBox = document.getElementById("webLoginError");
  const errorText = document.getElementById("webLoginErrorText");
  const submitButton = document.getElementById("webLoginSubmit");
  const submitText = document.getElementById("webLoginSubmitText");
  const togglePassword = document.getElementById("togglePassword");

  function normalizeWebLookupEmail(value) {
    const normalized = String(value || "").trim().toLowerCase();
    const parts = normalized.split("@");
    if (parts.length !== 2) return normalized;
    const outlookDomains = new Set(["outlook.com", "hotmail.com", "live.com", "msn.com"]);
    let localPart = parts[0];
    const domain = parts[1];
    if (outlookDomains.has(domain) && localPart.includes("+")) {
      const baseLocal = localPart.split("+")[0];
      if (baseLocal) localPart = baseLocal;
    }
    return localPart + "@" + domain;
  }

  function parseQuickRetrievalTarget(raw) {
    const text = String(raw || "").trim();
    if (!text) return null;
    try {
      if (/^https?:\/\//i.test(text)) {
        const url = new URL(text);
        if (url.pathname.startsWith("/key=") || url.pathname.startsWith("/web/")) return url.href;
      }
    } catch (_error) {}
    if (text.startsWith("/key=") || text.startsWith("/web/")) return text;
    if (text.startsWith("key=")) return "/" + text;
    return null;
  }

  function parseCredentialPaste(raw) {
    const text = String(raw || "").trim();
    const emailMatch = text.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
    if (!emailMatch) return null;
    const email = emailMatch[0];
    const rest = text.slice(emailMatch.index + email.length).trim();
    if (!rest) return null;
    const separators = ["----", "|", ":", " "];
    for (let i = 0; i < separators.length; i += 1) {
      const separator = separators[i];
      if (rest.startsWith(separator)) {
        const password = rest.slice(separator.length).trim();
        if (password) return { email: email, password: password };
      }
    }
    return { email: email, password: rest.replace(/^[:|\s-]+/, "").trim() };
  }

  function showLoginError(message) {
    errorText.textContent = message || "未找到邮箱账户，或邮箱密码不匹配。";
    errorBox.hidden = false;
    errorBox.style.display = "flex";
  }

  function hideLoginError() {
    errorText.textContent = "";
    errorBox.hidden = true;
    errorBox.style.display = "none";
  }

  async function submitLogin() {
    hideLoginError();
    const email = normalizeWebLookupEmail(emailInput.value);
    const password = passwordInput.value.trim();
    if (!email || !password) return;

    submitButton.disabled = true;
    submitText.textContent = "正在打开…";

    try {
      const response = await fetch("/web-login/validate", {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          email: email,
          mailbox_password: password,
        }),
      });
      const payload = await response.json().catch(function () { return {}; });

      if (!response.ok || !payload.ok) {
        const detail = typeof payload.detail === "string" ? payload.detail : "请输入正确的邮箱地址和邮箱密码。";
        showLoginError(detail);
        return;
      }

      if (payload.quick_link) {
        window.location.href = payload.quick_link;
        return;
      }

      const credential = (payload.email_id || email) + "----" + password;
      window.location.href = "/web/" + encodeURIComponent(credential);
    } catch (_error) {
      showLoginError("无法连接服务器，请稍后重试。");
    } finally {
      submitButton.disabled = false;
      submitText.textContent = "继续";
    }
  }

  function handlePaste(event) {
    const pasted = (event.clipboardData || window.clipboardData).getData("text");
    const target = parseQuickRetrievalTarget(pasted);
    if (target) {
      event.preventDefault();
      window.location.href = target;
      return;
    }
    const credentials = parseCredentialPaste(pasted);
    if (credentials && credentials.password) {
      event.preventDefault();
      emailInput.value = credentials.email;
      passwordInput.value = credentials.password;
      submitLogin();
    }
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    submitLogin();
  });

  emailInput.addEventListener("paste", handlePaste);
  passwordInput.addEventListener("paste", handlePaste);

  togglePassword.addEventListener("click", function () {
    const hidden = passwordInput.type === "password";
    passwordInput.type = hidden ? "text" : "password";
    togglePassword.setAttribute("aria-label", hidden ? "隐藏密码" : "显示密码");
  });
})();
