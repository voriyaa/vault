"use strict";

const $ = (id) => document.getElementById(id);

let token = sessionStorage.getItem("vault-token") || "";
let creating = false;   // на экране входа: создаём хранилище или открываем
let currentId = null;   // id открытой записи, null — новая запись
let clipboardTimer = null;

// ---------- запросы к серверу ----------

async function api(method, path, body) {
  const headers = {};
  if (token) headers["X-Vault-Session"] = token;
  if (body !== undefined) headers["Content-Type"] = "application/json";

  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  if (res.status === 401) {
    showLock("Хранилище заблокировано, введите мастер-пароль.");
    throw new Error("locked");
  }

  const isJSON = (res.headers.get("content-type") || "").includes("json");
  const data = isJSON ? await res.json() : null;
  if (!res.ok) throw new Error((data && data.error) || "Ошибка запроса");
  return data;
}

// ---------- экраны ----------

function showLock(message) {
  token = "";
  sessionStorage.removeItem("vault-token");
  currentId = null;
  $("screen-main").classList.add("hidden");
  $("screen-lock").classList.remove("hidden");
  $("master-password").value = "";
  $("master-password-repeat").value = "";
  $("lock-error").textContent = message || "";
  $("master-password").focus();
}

function showMain() {
  $("screen-lock").classList.add("hidden");
  $("screen-main").classList.remove("hidden");
  $("editor").classList.add("hidden");
  $("settings").classList.add("hidden");
  loadRecords();
}

function toast(text) {
  const el = $("toast");
  el.textContent = text;
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 2000);
}

// ---------- вход ----------

async function init() {
  const status = await api("GET", "/api/status");
  creating = !status.has_vault;
  $("lock-hint").textContent = creating
    ? "Хранилище ещё не создано. Придумайте мастер-пароль, он не восстанавливается."
    : "Введите мастер-пароль.";
  $("master-password-repeat").classList.toggle("hidden", !creating);
  $("unlock-button").textContent = creating ? "Создать" : "Открыть";

  if (token && status.unlocked) {
    showMain();
  } else {
    showLock("");
  }
}

async function unlock() {
  const password = $("master-password").value;
  const repeat = $("master-password-repeat").value;
  $("lock-error").textContent = "";

  if (creating && password !== repeat) {
    $("lock-error").textContent = "Пароли не совпадают";
    return;
  }
  try {
    const res = await api("POST", creating ? "/api/create" : "/api/unlock", { password });
    token = res.token;
    sessionStorage.setItem("vault-token", token);
    creating = false;
    $("master-password").value = "";
    $("master-password-repeat").value = "";
    $("master-password-repeat").classList.add("hidden");
    $("unlock-button").textContent = "Открыть";
    $("lock-hint").textContent = "Введите мастер-пароль.";
    showMain();
  } catch (e) {
    if (e.message !== "locked") $("lock-error").textContent = e.message;
  }
}

async function lock() {
  try {
    await api("POST", "/api/lock");
  } catch (e) {
    // даже если запрос не прошёл, интерфейс всё равно закрываем
  }
  showLock("");
}

// ---------- список записей ----------

async function loadRecords() {
  const query = $("search").value.trim();
  const path = "/api/records" + (query ? "?q=" + encodeURIComponent(query) : "");
  let records;
  try {
    records = await api("GET", path);
  } catch (e) {
    return;
  }

  const list = $("records");
  list.textContent = "";
  for (const record of records) {
    const li = document.createElement("li");
    const title = document.createElement("div");
    title.className = "title";
    title.textContent = record.title;        // только текст, разметку не вставляем
    const login = document.createElement("div");
    login.className = "login";
    login.textContent = record.login || "без логина";
    li.append(title, login);
    li.addEventListener("click", () => openRecord(record.id));
    list.append(li);
  }
  $("empty").classList.toggle("hidden", records.length > 0);
}

// ---------- карточка записи ----------

function fillEditor(record) {
  $("field-title").value = record.title || "";
  $("field-login").value = record.login || "";
  $("field-password").value = record.password || "";
  $("field-url").value = record.url || "";
  $("field-note").value = record.note || "";
  $("field-password").type = "password";
  $("toggle-password").textContent = "Показать";
  $("editor-error").textContent = "";
  $("generator").classList.add("hidden");
  $("settings").classList.add("hidden");
  $("editor").classList.remove("hidden");
}

async function openRecord(id) {
  try {
    const record = await api("GET", "/api/records/" + encodeURIComponent(id));
    currentId = id;
    $("editor-title").textContent = "Запись";
    $("delete-record").classList.remove("hidden");
    fillEditor(record);
  } catch (e) {
    if (e.message !== "locked") toast(e.message);
  }
}

function newRecord() {
  currentId = null;
  $("editor-title").textContent = "Новая запись";
  $("delete-record").classList.add("hidden");
  fillEditor({});
  $("field-title").focus();
}

async function saveRecord() {
  const record = {
    title: $("field-title").value,
    login: $("field-login").value,
    password: $("field-password").value,
    url: $("field-url").value,
    note: $("field-note").value,
  };
  try {
    if (currentId) {
      await api("PUT", "/api/records/" + encodeURIComponent(currentId), record);
    } else {
      await api("POST", "/api/records", record);
    }
    $("editor").classList.add("hidden");
    toast("Сохранено");
    loadRecords();
  } catch (e) {
    if (e.message !== "locked") $("editor-error").textContent = e.message;
  }
}

async function deleteRecord() {
  if (!currentId) return;
  if (!confirm("Удалить запись?")) return;
  try {
    await api("DELETE", "/api/records/" + encodeURIComponent(currentId));
    $("editor").classList.add("hidden");
    toast("Удалено");
    loadRecords();
  } catch (e) {
    if (e.message !== "locked") $("editor-error").textContent = e.message;
  }
}

function togglePassword() {
  const field = $("field-password");
  const hidden = field.type === "password";
  field.type = hidden ? "text" : "password";
  $("toggle-password").textContent = hidden ? "Скрыть" : "Показать";
}

// Буфер обмена очищается через 30 секунд: иначе пароль остаётся доступен
// любому приложению, которое читает буфер.
async function copyPassword() {
  const value = $("field-password").value;
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
  } catch (e) {
    toast("Браузер не дал доступ к буферу обмена");
    return;
  }
  toast("Скопировано, очистится через 30 секунд");
  clearTimeout(clipboardTimer);
  clipboardTimer = setTimeout(async () => {
    try {
      const current = await navigator.clipboard.readText();
      if (current === value) await navigator.clipboard.writeText("");
    } catch (e) {
      try { await navigator.clipboard.writeText(""); } catch (e2) { /* ничего */ }
    }
  }, 30000);
}

async function generatePassword() {
  try {
    const res = await api("POST", "/api/generate", {
      length: Number($("gen-length").value),
      upper: $("gen-upper").checked,
      digits: $("gen-digits").checked,
      symbols: $("gen-symbols").checked,
    });
    $("field-password").value = res.password;
    $("field-password").type = "text";
    $("toggle-password").textContent = "Скрыть";
  } catch (e) {
    if (e.message !== "locked") $("editor-error").textContent = e.message;
  }
}

// ---------- настройки ----------

async function openSettings() {
  try {
    const status = await api("GET", "/api/status");
    $("timeout").value = status.timeout_min;
    $("settings-error").textContent = "";
    $("old-password").value = "";
    $("new-password").value = "";
    $("editor").classList.add("hidden");
    $("settings").classList.remove("hidden");
  } catch (e) {
    if (e.message !== "locked") toast(e.message);
  }
}

async function saveTimeout() {
  try {
    await api("POST", "/api/settings", { timeout_min: Number($("timeout").value) });
    toast("Таймаут сохранён");
  } catch (e) {
    if (e.message !== "locked") $("settings-error").textContent = e.message;
  }
}

async function changeMaster() {
  try {
    await api("POST", "/api/master-password", {
      old: $("old-password").value,
      new: $("new-password").value,
    });
    $("old-password").value = "";
    $("new-password").value = "";
    toast("Мастер-пароль изменён");
  } catch (e) {
    if (e.message !== "locked") $("settings-error").textContent = e.message;
  }
}

async function exportVault() {
  try {
    const res = await fetch("/api/export", { headers: { "X-Vault-Session": token } });
    if (res.status === 401) {
      showLock("Хранилище заблокировано, введите мастер-пароль.");
      return;
    }
    if (!res.ok) throw new Error("не удалось выгрузить копию");
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "vault-backup.dat";
    link.click();
    URL.revokeObjectURL(url);
    toast("Копия выгружена");
  } catch (e) {
    $("settings-error").textContent = e.message;
  }
}

// ---------- события ----------

$("unlock-button").addEventListener("click", unlock);
$("master-password").addEventListener("keydown", (e) => { if (e.key === "Enter") unlock(); });
$("master-password-repeat").addEventListener("keydown", (e) => { if (e.key === "Enter") unlock(); });

$("lock-button").addEventListener("click", lock);
$("add-button").addEventListener("click", newRecord);
$("settings-button").addEventListener("click", openSettings);

let searchTimer = null;
$("search").addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(loadRecords, 150);
});

$("save-record").addEventListener("click", saveRecord);
$("delete-record").addEventListener("click", deleteRecord);
$("close-editor").addEventListener("click", () => $("editor").classList.add("hidden"));
$("toggle-password").addEventListener("click", togglePassword);
$("copy-password").addEventListener("click", copyPassword);
$("generate-password").addEventListener("click", () => $("generator").classList.toggle("hidden"));
$("gen-run").addEventListener("click", generatePassword);

$("save-timeout").addEventListener("click", saveTimeout);
$("change-password").addEventListener("click", changeMaster);
$("export").addEventListener("click", exportVault);
$("close-settings").addEventListener("click", () => $("settings").classList.add("hidden"));

// Сервер может закрыть хранилище сам по таймауту, поэтому интерфейс
// периодически проверяет состояние.
setInterval(async () => {
  if (!token) return;
  try {
    const status = await api("GET", "/api/status");
    if (!status.unlocked) showLock("Хранилище заблокировано по таймауту.");
  } catch (e) { /* уже показали экран входа */ }
}, 15000);

init();
