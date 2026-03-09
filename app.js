(function () {
  const DEFAULT_CONFIG = {
    mode: "php-proxy",
    title: "Pico Web Chat",
    subtitle: "轻量 PHP 代理聊天页",
    assistantName: "PicoClaw",
    userName: "我",
    welcomeMessage: "欢迎使用 Pico Web Chat。",
    suggestions: [
      "让我们开启一段新的旅程吧！",
      "能告诉我你能帮我做些什么吗？",
      "帮我整理一下今天的待办事项。"
    ],
    apiEndpoint: "./api.php",
    csrfToken: "",
    currentUser: null,
    initialState: {
      sessions: [],
      activeSession: null
    }
  };

  const config = Object.assign({}, DEFAULT_CONFIG, window.PICO_WEBCHAT_CONFIG || {});
  const state = {
    currentUser: config.currentUser || null,
    sessions: Array.isArray(config.initialState.sessions) ? config.initialState.sessions.slice() : [],
    activeSession: config.initialState.activeSession || null,
    pending: false,
    csrfToken: config.csrfToken || "",
    sidebarOpen: false
  };

  const dom = {
    authShell: document.getElementById("auth-shell"),
    chatShell: document.getElementById("chat-shell"),
    sidebar: document.getElementById("sidebar"),
    sidebarBackdrop: document.getElementById("sidebar-backdrop"),
    sidebarToggle: document.getElementById("sidebar-toggle"),
    sidebarCloseBtn: document.getElementById("sidebar-close-btn"),
    pageTitles: document.querySelectorAll("[data-page-title]"),
    pageSubtitles: document.querySelectorAll("[data-page-subtitle]"),
    status: document.getElementById("status-pill"),
    session: document.getElementById("session-id"),
    wsUrl: document.getElementById("ws-url-view"),
    authMode: document.getElementById("auth-mode-view"),
    mode: document.getElementById("page-mode-view"),
    messages: document.getElementById("messages"),
    typing: document.getElementById("typing"),
    form: document.getElementById("composer"),
    input: document.getElementById("message-input"),
    newSessionBtn: document.getElementById("new-session-btn"),
    changePasswordLink: document.getElementById("change-password-link"),
    sendBtn: document.getElementById("send-btn"),
    logoutBtn: document.getElementById("logout-btn"),
    sessionList: document.getElementById("session-list"),
    sessionCount: document.getElementById("session-count"),
    currentUser: document.getElementById("current-user-name"),
    currentUsername: document.getElementById("current-user-username"),
    currentUserAuthType: document.getElementById("current-user-auth-type"),
    loginForm: document.getElementById("login-form"),
    loginUsername: document.getElementById("login-username"),
    loginPassword: document.getElementById("login-password"),
    loginError: document.getElementById("login-error")
  };

  init();

  function init() {
    updatePageMeta();

    if (dom.wsUrl) {
      dom.wsUrl.textContent = "由 PHP 服务端代理连接 Pico 网关";
    }
    if (dom.authMode) {
      dom.authMode.textContent = "PHP 服务端 Bearer 代理鉴权";
    }
    if (dom.mode) {
      dom.mode.textContent = "php-proxy + ajax";
    }

    bindEvents();
    syncView();
    autoResizeTextarea();

    if (state.currentUser) {
      setStatus("在线", "open");
    } else {
      setStatus("请登录", "closed");
    }
  }

  function bindEvents() {
    if (dom.loginForm) {
      dom.loginForm.addEventListener("submit", async function (event) {
        event.preventDefault();
        await loginWithoutRefresh();
      });
    }

    if (dom.form) {
      dom.form.addEventListener("submit", function (event) {
        event.preventDefault();
        sendProxyMessage();
      });
    }

    if (dom.input) {
      dom.input.addEventListener("keydown", function (event) {
        if (event.key === "Enter" && !event.shiftKey) {
          event.preventDefault();
          sendProxyMessage();
        }
      });

      dom.input.addEventListener("input", function () {
        autoResizeTextarea();
      });
    }

    if (dom.newSessionBtn) {
      dom.newSessionBtn.addEventListener("click", function () {
        createProxySession();
      });
    }

    if (dom.logoutBtn) {
      dom.logoutBtn.addEventListener("click", function () {
        logoutWithoutRefresh();
      });
    }

    if (dom.sidebarToggle) {
      dom.sidebarToggle.addEventListener("click", function () {
        setSidebarOpen(true);
      });
    }

    if (dom.sidebarCloseBtn) {
      dom.sidebarCloseBtn.addEventListener("click", function () {
        setSidebarOpen(false);
      });
    }

    if (dom.sidebarBackdrop) {
      dom.sidebarBackdrop.addEventListener("click", function () {
        setSidebarOpen(false);
      });
    }

    document.addEventListener("click", function (event) {
      if (!event.target.closest(".action-menu")) {
        closeAllMenus();
      }
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        closeAllMenus();
      }
    });

    window.addEventListener("resize", function () {
      if (window.innerWidth > 980) {
        setSidebarOpen(false);
      }
      autoResizeTextarea();
    });
  }

  async function loginWithoutRefresh() {
    hideLoginError();

    const username = dom.loginUsername ? dom.loginUsername.value.trim() : "";
    const password = dom.loginPassword ? dom.loginPassword.value : "";

    if (!username || !password) {
      showLoginError("请输入用户名和密码。");
      return;
    }

    try {
      setLoginPending(true);
      const response = await apiRequest("login", "POST", {
        username: username,
        password: password
      }, false);

      state.currentUser = response.user || null;
      state.sessions = Array.isArray(response.sessions) ? response.sessions : [];
      state.activeSession = response.session || null;
      if (response.csrfToken) {
        state.csrfToken = response.csrfToken;
      }

      if (dom.loginForm) {
        dom.loginForm.reset();
      }

      syncView();
      setStatus("在线", "open");

      if (dom.input) {
        dom.input.focus();
      }
    } catch (error) {
      showLoginError(error.message || "登录失败。");
    } finally {
      setLoginPending(false);
    }
  }

  async function logoutWithoutRefresh() {
    try {
      updatePendingState(true);
      const response = await apiRequest("logout", "POST", {});
      state.currentUser = null;
      state.sessions = [];
      state.activeSession = null;
      state.pending = false;
      if (response.csrfToken) {
        state.csrfToken = response.csrfToken;
      }

      hideTyping();
      syncView();
      setStatus("已退出", "closed");

      if (dom.loginUsername) {
        dom.loginUsername.focus();
      }
    } catch (error) {
      addTransientSystemMessage(error.message || "退出登录失败。");
      setStatus("退出失败", "error");
    } finally {
      updatePendingState(false);
    }
  }

  async function createProxySession() {
    if (state.pending) {
      return;
    }

    try {
      const response = await apiRequest("session_create", "POST", {});
      state.sessions = Array.isArray(response.sessions) ? response.sessions : [];
      state.activeSession = response.session || null;
      renderSessionList();
      renderProxySession(state.activeSession);
      setStatus("新对话已创建", "open");
      setSidebarOpen(false);
      if (dom.input) {
        dom.input.focus();
      }
    } catch (error) {
      addTransientSystemMessage(error.message || "创建会话失败。");
      setStatus("创建会话失败", "error");
    }
  }

  async function loadProxySession(sessionId) {
    if (state.pending) {
      return;
    }

    try {
      const response = await apiRequest("session", "GET", { session_id: sessionId });
      state.sessions = Array.isArray(response.sessions) ? response.sessions : [];
      state.activeSession = response.session || null;
      renderSessionList();
      renderProxySession(state.activeSession);
      setSidebarOpen(false);
      setStatus("会话已切换", "open");
    } catch (error) {
      addTransientSystemMessage(error.message || "加载会话失败。");
      setStatus("加载会话失败", "error");
    }
  }

  async function deleteProxySession(sessionId) {
    if (state.pending) {
      return;
    }

    if (!window.confirm("确认删除这个历史会话吗？删除后无法恢复。")) {
      return;
    }

    try {
      const response = await apiRequest("session_delete", "POST", {
        session_id: sessionId
      });
      state.sessions = Array.isArray(response.sessions) ? response.sessions : [];
      state.activeSession = response.session || null;
      renderSessionList();
      renderProxySession(state.activeSession);
      setStatus("会话已删除", "open");
    } catch (error) {
      addTransientSystemMessage(error.message || "删除会话失败。");
      setStatus("删除会话失败", "error");
    }
  }

  async function deleteProxyMessage(messageId) {
    if (state.pending || !state.activeSession || !messageId) {
      return;
    }

    if (!window.confirm("确认删除这条消息吗？删除后无法恢复。")) {
      return;
    }

    try {
      const response = await apiRequest("message_delete", "POST", {
        session_id: state.activeSession.id,
        message_id: messageId
      });
      state.sessions = Array.isArray(response.sessions) ? response.sessions : [];
      state.activeSession = response.session || null;
      renderSessionList();
      renderProxySession(state.activeSession);
      setStatus("消息已删除", "open");
    } catch (error) {
      addTransientSystemMessage(error.message || "删除消息失败。");
      setStatus("删除消息失败", "error");
    }
  }

  async function sendProxyMessage() {
    if (state.pending) {
      return;
    }

    const text = (dom.input && dom.input.value ? dom.input.value : "").trim();
    if (!text) {
      return;
    }

    if (!state.currentUser) {
      showLoginError("请先登录后再发送消息。");
      return;
    }

    if (!state.activeSession) {
      await createProxySession();
      if (!state.activeSession) {
        return;
      }
    }

    const optimisticMessage = {
      id: "temp-" + createId(),
      role: "user",
      name: getCurrentUserLabel(),
      content: text,
      createdAt: new Date().toISOString()
    };

    if (!Array.isArray(state.activeSession.messages)) {
      state.activeSession.messages = [];
    }
    state.activeSession.messages.push(optimisticMessage);

    renderProxySession(state.activeSession);

    if (dom.input) {
      dom.input.value = "";
    }
    autoResizeTextarea();

    try {
      state.pending = true;
      updatePendingState(true);
      showTyping();
      setStatus("正在思考...", "connecting");

      const response = await apiRequest("send", "POST", {
        session_id: state.activeSession.id,
        content: text
      });

      state.sessions = Array.isArray(response.sessions) ? response.sessions : [];
      state.activeSession = response.session || state.activeSession;
      renderSessionList();
      renderProxySession(state.activeSession);
      setStatus("在线", "open");
    } catch (error) {
      if (state.activeSession && Array.isArray(state.activeSession.messages)) {
        state.activeSession.messages = state.activeSession.messages.filter(function (message) {
          return message.id !== optimisticMessage.id;
        });
        renderProxySession(state.activeSession);
      }
      addTransientSystemMessage(error.message || "发送失败。");
      setStatus("发送失败", "error");
    } finally {
      state.pending = false;
      updatePendingState(false);
      hideTyping();
      if (dom.input) {
        dom.input.focus();
      }
    }
  }

  function syncView() {
    const loggedIn = !!state.currentUser;

    if (dom.authShell) {
      dom.authShell.classList.toggle("hidden", loggedIn);
    }

    if (dom.chatShell) {
      dom.chatShell.classList.toggle("hidden", !loggedIn);
    }

    if (loggedIn) {
      if (dom.changePasswordLink) {
        dom.changePasswordLink.classList.toggle("hidden", (state.currentUser.authType || "") !== "password");
      }
      if (dom.currentUser) {
        dom.currentUser.textContent = getCurrentUserLabel();
      }
      if (dom.currentUsername) {
        dom.currentUsername.textContent = state.currentUser.username || "-";
      }
      if (dom.currentUserAuthType) {
        dom.currentUserAuthType.textContent = state.currentUser.authType || "-";
      }
      renderSessionList();
      renderProxySession(state.activeSession);
      return;
    }

    updateSessionLabel("-");
    if (dom.sessionCount) {
      dom.sessionCount.textContent = "0";
    }
    if (dom.sessionList) {
      dom.sessionList.innerHTML = "";
    }
    if (dom.messages) {
      dom.messages.innerHTML = "";
    }
    if (dom.currentUserAuthType) {
      dom.currentUserAuthType.textContent = "-";
    }
    if (dom.changePasswordLink) {
      dom.changePasswordLink.classList.add("hidden");
    }
    setSidebarOpen(false);
  }

  function renderSessionList() {
    if (!dom.sessionList) {
      return;
    }

    dom.sessionList.innerHTML = "";
    const sessions = Array.isArray(state.sessions) ? state.sessions : [];

    if (dom.sessionCount) {
      dom.sessionCount.textContent = String(sessions.length);
    }

    if (sessions.length === 0) {
      const empty = document.createElement("div");
      empty.className = "session-empty";
      empty.textContent = "还没有历史会话，点“新建会话”即可开始。";
      dom.sessionList.appendChild(empty);
      return;
    }

    sessions.forEach(function (session) {
      const row = document.createElement("div");
      row.className = "session-row";

      const item = document.createElement("button");
      item.type = "button";
      item.className = "session-item" + (state.activeSession && session.id === state.activeSession.id ? " active" : "");
      item.innerHTML = "<strong>" + escapeHtml(session.title || "新会话") + "</strong>"
        + "<span>消息数：" + escapeHtml(String(session.messageCount || 0)) + "</span>"
        + "<span>更新：" + escapeHtml(formatDateTime(session.updatedAt)) + "</span>";
      item.addEventListener("click", function () {
        loadProxySession(session.id);
      });

      const actionWrap = document.createElement("div");
      actionWrap.className = "session-action-wrap";
      actionWrap.appendChild(createActionMenu({
        triggerLabel: "更多会话操作",
        itemLabel: "删除会话",
        compact: true,
        onSelect: function () {
          deleteProxySession(session.id);
        }
      }));

      row.appendChild(item);
      row.appendChild(actionWrap);
      dom.sessionList.appendChild(row);
    });
  }

  function renderProxySession(session) {
    if (!dom.messages) {
      return;
    }

    dom.messages.innerHTML = "";

    if (!session) {
      updateSessionLabel("-");
      renderEmptyState("Hello, 我能帮你做什么？", "我是你的 Pico 助手，可以帮你处理问题、生成内容和整理思路。", false, true);
      return;
    }

    state.activeSession = session;
    updateSessionLabel(session.picoSessionId || session.id);

    const messages = Array.isArray(session.messages) ? session.messages : [];
    if (messages.length === 0) {
      renderEmptyState("开始一个新的对话", "你可以直接输入内容，整个过程不会刷新页面。", true, true);
      return;
    }

    messages.forEach(function (message) {
      addMessage(
        message.role || "assistant",
        message.name || guessLabelByRole(message.role),
        message.content || "",
        message.messageId || message.id || "",
        message.createdAt || ""
      );
    });
  }

  function renderEmptyState(title, description, compact, showSuggestions) {
    if (!dom.messages) {
      return;
    }

    const wrapper = document.createElement("div");
    wrapper.className = "messages-empty" + (compact ? " compact" : "");

    const logo = document.createElement("div");
    logo.className = "empty-logo";
    logo.innerHTML = "<span></span><span></span><span></span>";
    wrapper.appendChild(logo);

    const heading = document.createElement("strong");
    heading.className = "empty-title";
    heading.textContent = title;
    wrapper.appendChild(heading);

    if (description) {
      const desc = document.createElement("p");
      desc.className = "empty-desc";
      desc.textContent = description;
      wrapper.appendChild(desc);
    }

    if (showSuggestions && Array.isArray(config.suggestions) && config.suggestions.length > 0) {
      const suggestionList = document.createElement("div");
      suggestionList.className = "suggestion-list";

      config.suggestions.forEach(function (text) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "suggestion-card";
        button.innerHTML = "<span class='suggestion-icon'>✦</span><span class='suggestion-text'>" + escapeHtml(text) + "</span><span class='suggestion-arrow'>→</span>";
        button.addEventListener("click", function () {
          if (!dom.input) {
            return;
          }
          dom.input.value = text;
          autoResizeTextarea();
          dom.input.focus();
        });
        suggestionList.appendChild(button);
      });

      wrapper.appendChild(suggestionList);
    }

    dom.messages.appendChild(wrapper);
  }

  async function apiRequest(action, method, data, attachCsrf) {
    const shouldAttachCsrf = attachCsrf !== false && method !== "GET";
    const url = new URL(config.apiEndpoint, window.location.href);
    url.searchParams.set("action", action);

    if (method === "GET" && data) {
      Object.keys(data).forEach(function (key) {
        if (data[key] !== undefined && data[key] !== null) {
          url.searchParams.set(key, data[key]);
        }
      });
    }

    const options = {
      method: method,
      headers: {
        Accept: "application/json"
      }
    };

    if (method !== "GET") {
      options.headers["Content-Type"] = "application/json";
      if (shouldAttachCsrf && state.csrfToken) {
        options.headers["X-CSRF-Token"] = state.csrfToken;
      }
      options.body = JSON.stringify(data || {});
    }

    const response = await fetch(url.toString(), options);
    const payload = await response.json().catch(function () {
      return { ok: false, message: "接口返回不是有效 JSON。" };
    });

    if (!response.ok || !payload.ok) {
      throw new Error(payload.message || "请求失败。");
    }

    return payload;
  }

  function updatePageMeta() {
    dom.pageTitles.forEach(function (node) {
      node.textContent = config.title;
    });
    dom.pageSubtitles.forEach(function (node) {
      node.textContent = config.subtitle;
    });
  }

  function setLoginPending(pending) {
    if (!dom.loginForm) {
      return;
    }

    const button = dom.loginForm.querySelector("button[type='submit']");
    if (button) {
      button.disabled = pending;
      button.textContent = pending ? "登录中..." : "账号密码登录";
    }
  }

  function showLoginError(message) {
    if (!dom.loginError) {
      return;
    }
    dom.loginError.textContent = message;
    dom.loginError.classList.remove("hidden");
  }

  function hideLoginError() {
    if (!dom.loginError) {
      return;
    }
    dom.loginError.textContent = "";
    dom.loginError.classList.add("hidden");
  }

  function updatePendingState(pending) {
    if (dom.input) {
      dom.input.disabled = pending;
    }
    if (dom.sendBtn) {
      dom.sendBtn.disabled = pending;
      dom.sendBtn.textContent = pending ? "发送中..." : "发送消息";
    }
    if (dom.newSessionBtn) {
      dom.newSessionBtn.disabled = pending;
    }
    if (dom.logoutBtn) {
      dom.logoutBtn.disabled = pending;
    }
  }

  function getCurrentUserLabel() {
    if (!state.currentUser) {
      return config.userName;
    }
    return state.currentUser.displayName || state.currentUser.username || config.userName;
  }

  function guessLabelByRole(role) {
    if (role === "user") {
      return getCurrentUserLabel();
    }
    if (role === "system") {
      return "系统";
    }
    return config.assistantName;
  }

  function formatDateTime(value) {
    if (!value) {
      return "刚刚";
    }

    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      return String(value);
    }

    return formatTime(date);
  }

  function addMessage(role, label, text, messageId, createdAt) {
    if (!dom.messages) {
      return null;
    }

    const wrapper = document.createElement("div");
    wrapper.className = "message " + role;
    if (messageId) {
      wrapper.dataset.messageId = messageId;
    }

    const head = document.createElement("div");
    head.className = "message-head";

    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = label + " · " + formatTime(createdAt ? new Date(createdAt) : new Date());
    head.appendChild(meta);

    if (messageId && state.currentUser && state.activeSession) {
      head.appendChild(createActionMenu({
        triggerLabel: "更多消息操作",
        itemLabel: "删除消息",
        compact: true,
        onSelect: function () {
          deleteProxyMessage(messageId);
        }
      }));
    }

    const bubble = document.createElement("div");
    bubble.className = "bubble";
    bubble.innerHTML = "<div class=\"markdown-content\">" + formatText(text) + "</div>";

    wrapper.appendChild(head);
    wrapper.appendChild(bubble);
    dom.messages.appendChild(wrapper);
    dom.messages.scrollTop = dom.messages.scrollHeight;
    return wrapper;
  }

  function addTransientSystemMessage(text) {
    addMessage("system", "系统", text || "发生错误。", "", new Date().toISOString());
  }

  function setStatus(text, statusClass) {
    if (!dom.status) {
      return;
    }

    dom.status.textContent = text;
    dom.status.className = "status-pill " + statusClass;
  }

  function updateSessionLabel(value) {
    if (dom.session) {
      dom.session.textContent = value || "-";
    }
  }

  function showTyping() {
    if (dom.typing) {
      dom.typing.classList.remove("hidden");
    }
  }

  function hideTyping() {
    if (dom.typing) {
      dom.typing.classList.add("hidden");
    }
  }

  function setSidebarOpen(open) {
    state.sidebarOpen = !!open;
    if (dom.sidebar) {
      dom.sidebar.classList.toggle("open", state.sidebarOpen);
    }
    if (dom.sidebarBackdrop) {
      dom.sidebarBackdrop.classList.toggle("visible", state.sidebarOpen);
    }
    document.body.classList.toggle("sidebar-open", state.sidebarOpen);
  }

  function autoResizeTextarea() {
    if (!dom.input) {
      return;
    }

    dom.input.style.height = "auto";
    const next = Math.min(dom.input.scrollHeight, 180);
    dom.input.style.height = Math.max(next, 56) + "px";
  }

  function createActionMenu(options) {
    const menu = document.createElement("div");
    menu.className = "action-menu" + (options && options.compact ? " compact" : "");

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "action-menu-trigger" + (options && options.compact ? " compact" : "");
    trigger.setAttribute("aria-label", options && options.triggerLabel ? options.triggerLabel : "更多操作");
    trigger.setAttribute("aria-haspopup", "menu");
    trigger.setAttribute("aria-expanded", "false");
    trigger.innerHTML = "<span></span><span></span><span></span>";
    trigger.addEventListener("click", function (event) {
      event.stopPropagation();
      toggleActionMenu(menu);
    });

    const panel = document.createElement("div");
    panel.className = "action-menu-panel";
    panel.setAttribute("role", "menu");
    panel.addEventListener("click", function (event) {
      event.stopPropagation();
    });

    const item = document.createElement("button");
    item.type = "button";
    item.className = "action-menu-item danger";
    item.setAttribute("role", "menuitem");
    item.textContent = options && options.itemLabel ? options.itemLabel : "删除";
    item.addEventListener("click", function (event) {
      event.stopPropagation();
      closeAllMenus();
      if (options && typeof options.onSelect === "function") {
        options.onSelect();
      }
    });

    panel.appendChild(item);
    menu.appendChild(trigger);
    menu.appendChild(panel);
    return menu;
  }

  function toggleActionMenu(menu) {
    if (!menu) {
      return;
    }

    const shouldOpen = !menu.classList.contains("open");
    closeAllMenus(menu);
    menu.classList.toggle("open", shouldOpen);

    const trigger = menu.querySelector(".action-menu-trigger");
    if (trigger) {
      trigger.setAttribute("aria-expanded", shouldOpen ? "true" : "false");
    }
  }

  function closeAllMenus(exceptMenu) {
    document.querySelectorAll(".action-menu.open").forEach(function (menu) {
      if (exceptMenu && menu === exceptMenu) {
        return;
      }

      menu.classList.remove("open");
      const trigger = menu.querySelector(".action-menu-trigger");
      if (trigger) {
        trigger.setAttribute("aria-expanded", "false");
      }
    });
  }

  function formatText(text) {
    return renderMarkdown(String(text || ""));
  }

  function renderMarkdown(source) {
    const text = String(source || "").replace(/\r\n?/g, "\n");
    if (!text.trim()) {
      return "";
    }

    const codeBlocks = [];
    const withTokens = text.replace(/```([A-Za-z0-9_+-]*)[ \t]*\n?([\s\S]*?)```/g, function (_, language, code) {
      const token = createMarkdownToken("codeblock", codeBlocks.length);
      codeBlocks.push(renderCodeBlock(code.replace(/\n$/, ""), language));
      return token;
    });

    const rendered = withTokens
      .split(/\n{2,}/)
      .filter(function (block) {
        return block.trim() !== "";
      })
      .map(function (block) {
        return renderMarkdownBlock(block);
      })
      .join("");

    return restoreMarkdownTokens(rendered, "codeblock", codeBlocks);
  }

  function renderMarkdownBlock(block) {
    const trimmed = block.trim();
    if (!trimmed) {
      return "";
    }

    if (isMarkdownToken(trimmed, "codeblock")) {
      return trimmed;
    }

    const lines = block.split("\n").filter(function (line) {
      return line.trim() !== "";
    });

    if (lines.length === 1) {
      const headingMatch = lines[0].match(/^(#{1,6})\s+(.+)$/);
      if (headingMatch) {
        const level = Math.min(headingMatch[1].length, 6);
        return "<h" + level + ">" + renderInlineMarkdown(headingMatch[2]) + "</h" + level + ">";
      }

      if (/^(?:---|\*\*\*|___)$/.test(trimmed)) {
        return "<hr>";
      }
    }

    if (lines.length > 0 && lines.every(function (line) {
      return /^\s*[-*+]\s+/.test(line);
    })) {
      return "<ul>" + lines.map(function (line) {
        return "<li>" + renderInlineMarkdown(line.replace(/^\s*[-*+]\s+/, "")) + "</li>";
      }).join("") + "</ul>";
    }

    if (lines.length > 0 && lines.every(function (line) {
      return /^\s*\d+\.\s+/.test(line);
    })) {
      return "<ol>" + lines.map(function (line) {
        return "<li>" + renderInlineMarkdown(line.replace(/^\s*\d+\.\s+/, "")) + "</li>";
      }).join("") + "</ol>";
    }

    if (lines.length > 0 && lines.every(function (line) {
      return /^\s*>\s?/.test(line);
    })) {
      const quoteText = lines.map(function (line) {
        return line.replace(/^\s*>\s?/, "");
      }).join("\n");
      return "<blockquote>" + renderMarkdown(quoteText) + "</blockquote>";
    }

    return "<p>" + renderInlineMarkdown(block).replace(/\n/g, "<br>") + "</p>";
  }

  function renderInlineMarkdown(source) {
    const preserved = [];
    let text = String(source || "");

    text = text.replace(/`([^`\n]+)`/g, function (_, code) {
      const token = createMarkdownToken("inlinecode", preserved.length);
      preserved.push("<code>" + escapeHtml(code) + "</code>");
      return token;
    });

    text = text.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, function (_, label, url) {
      const safeUrl = sanitizeLinkUrl(url);
      const token = createMarkdownToken("inlinecode", preserved.length);
      if (!safeUrl) {
        preserved.push(escapeHtml(label));
        return token;
      }

      preserved.push(
        "<a href=\"" + escapeHtml(safeUrl) + "\" target=\"_blank\" rel=\"noopener noreferrer\">"
          + escapeHtml(label)
          + "</a>"
      );
      return token;
    });

    text = escapeHtml(text);
    text = text.replace(/~~([^~]+)~~/g, "<del>$1</del>");
    text = text.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    text = text.replace(/__([^_]+)__/g, "<strong>$1</strong>");
    text = text.replace(/(^|[\s(>])\*([^*\n]+)\*(?=[$\s<).,!?:;])/gm, function (_, prefix, content) {
      return prefix + "<em>" + content + "</em>";
    });
    text = text.replace(/(^|[\s(>])_([^_\n]+)_(?=[$\s<).,!?:;])/gm, function (_, prefix, content) {
      return prefix + "<em>" + content + "</em>";
    });

    return restoreMarkdownTokens(text, "inlinecode", preserved);
  }

  function renderCodeBlock(code, language) {
    const lang = String(language || "").trim();
    const langBadge = lang ? "<div class=\"code-block-lang\">" + escapeHtml(lang) + "</div>" : "";
    const className = lang ? " class=\"language-" + escapeHtml(lang) + "\"" : "";
    return "<div class=\"code-block\">" + langBadge + "<pre><code" + className + ">" + escapeHtml(code) + "</code></pre></div>";
  }

  function createMarkdownToken(type, index) {
    return "%%PICO_" + String(type || "token").toUpperCase() + "_" + String(index) + "%%";
  }

  function isMarkdownToken(text, type) {
    const upperType = String(type || "token").toUpperCase();
    const pattern = new RegExp("^%%PICO_" + upperType + "_\\d+%%$");
    return pattern.test(String(text || "").trim());
  }

  function restoreMarkdownTokens(text, type, values) {
    let output = String(text || "");
    (values || []).forEach(function (value, index) {
      const token = createMarkdownToken(type, index);
      output = output.split(token).join(String(value || ""));
    });
    return output;
  }

  function sanitizeLinkUrl(url) {
    const value = String(url || "").trim();
    if (/^(https?:\/\/|mailto:)/i.test(value)) {
      return value;
    }
    return "";
  }

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/\"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatTime(date) {
    if (!(date instanceof Date) || Number.isNaN(date.getTime())) {
      return "--:--:--";
    }

    return date.toLocaleTimeString("zh-CN", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });
  }

  function createId() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
      return window.crypto.randomUUID();
    }

    return "session-" + Date.now() + "-" + Math.random().toString(16).slice(2);
  }
})();