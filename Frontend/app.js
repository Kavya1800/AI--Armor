const API_BASE = "http://localhost:8000";

let currentUser = {
  username: "",
  password: ""
};

let currentFile = null;

// ====================================================
// DOM Elements
// ====================================================

const authScreen = document.getElementById("auth-screen");
const mainApp = document.getElementById("main-app");
const userDisplay = document.getElementById("user-display");

// ====================================================
// AUTH HEADER
// ====================================================

function getAuthHeaders() {
  const credentials = btoa(`${currentUser.username}:${currentUser.password}`);
  return {
    Authorization: `Basic ${credentials}`
  };
}

// ====================================================
// VIEW HANDLING
// ====================================================

function setActiveNav(id) {
  document.querySelectorAll(".nav-link").forEach(link => {
    link.classList.remove("active");
  });
  const nav = document.getElementById(id);
  if (nav) nav.classList.add("active");
}

function hideAllViews() {
  document.getElementById("view-dashboard").classList.add("hidden");
  document.getElementById("view-scan").classList.add("hidden");
  document.getElementById("view-audit").classList.add("hidden");
}

function showDashboard() {
  hideAllViews();
  document.getElementById("view-dashboard").classList.remove("hidden");
  setActiveNav("nav-dashboard");
  loadDashboard();
}

function showScan() {
  hideAllViews();
  document.getElementById("view-scan").classList.remove("hidden");
  setActiveNav("nav-scan");
}

function showAudit() {
  hideAllViews();
  document.getElementById("view-audit").classList.remove("hidden");
  setActiveNav("nav-audit");
  loadAuditLogs();
}

// ====================================================
// LOGIN / REGISTER TABS
// ====================================================

document.getElementById("tab-login").addEventListener("click", () => {
  document.getElementById("login-form").classList.remove("hidden");
  document.getElementById("register-form").classList.add("hidden");
  document.querySelectorAll(".tab-btn").forEach(btn => btn.classList.remove("active"));
  document.getElementById("tab-login").classList.add("active");
});

document.getElementById("tab-register").addEventListener("click", () => {
  document.getElementById("login-form").classList.add("hidden");
  document.getElementById("register-form").classList.remove("hidden");
  document.querySelectorAll(".tab-btn").forEach(btn => btn.classList.remove("active"));
  document.getElementById("tab-register").classList.add("active");
});

// ====================================================
// LOGIN
// ====================================================

document.getElementById("login-btn").addEventListener("click", async () => {
  const username = document.getElementById("login-username").value.trim();
  const password = document.getElementById("login-password").value.trim();

  if (!username || !password) {
    alert("Please enter username and password");
    return;
  }

  currentUser = { username, password };

  try {
    const res = await fetch(`${API_BASE}/audit-log`, {
      headers: getAuthHeaders()
    });

    if (!res.ok) {
      alert("Invalid username or password");
      return;
    }

    authScreen.classList.add("hidden");
    mainApp.classList.remove("hidden");
    userDisplay.textContent = username;

    showDashboard();

  } catch (err) {
    console.error(err);
    alert("Cannot connect to backend. Is FastAPI running?");
  }
});

// ====================================================
// REGISTER
// ====================================================

document.getElementById("register-btn").addEventListener("click", async () => {
  const username = document.getElementById("reg-username").value.trim();
  const password = document.getElementById("reg-password").value.trim();

  if (!username || !password) {
    alert("Fill all fields");
    return;
  }

  try {
    const res = await fetch(`${API_BASE}/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password })
    });

    const data = await res.json();
    if (!res.ok) {
      alert(data.detail || "Registration failed");
      return;
    }

    alert("Account created successfully");
    document.getElementById("tab-login").click();
    document.getElementById("login-username").value = username;
    document.getElementById("login-password").value = password;
  } catch (err) {
    console.error(err);
    alert("Registration failed");
  }
});

// ====================================================
// DASHBOARD
// ====================================================

async function loadDashboard() {
  try {
    const res = await fetch(`${API_BASE}/audit-log`, {
      headers: getAuthHeaders()
    });

    const logs = await res.json();

    // Update Total Scans (New Dashboard)
    document.getElementById("stat-scans").textContent = logs.length;

    // Optional: You can add more stats later if needed
    console.log(`Loaded ${logs.length} scan records`);

  } catch (err) {
    console.error(err);
  }
}

// ====================================================
// FILE UPLOAD & SCAN (Unchanged)
// ====================================================

const dropZone = document.getElementById("drop-zone");
const fileInput = document.getElementById("file-input");

dropZone.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", e => e.target.files[0] && setFile(e.target.files[0]));
dropZone.addEventListener("dragover", e => e.preventDefault());
dropZone.addEventListener("drop", e => {
  e.preventDefault();
  if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]);
});

function setFile(file) {
  currentFile = file;
  document.getElementById("selected-file").hidden = false;
  document.getElementById("file-name-display").textContent = file.name;
}

// Scan Button
document.getElementById("btn-scan").addEventListener("click", async () => {
  if (!currentFile) {
    alert("Select file first");
    return;
  }

  const loader = document.getElementById("loader");
  loader.hidden = false;
  document.getElementById("results").hidden = true;

  const formData = new FormData();
  formData.append("file", currentFile);

  try {
    const res = await fetch(`${API_BASE}/scan`, {
      method: "POST",
      body: formData,
      headers: getAuthHeaders()
    });

    const data = await res.json();
    loader.hidden = true;
    renderResults(data);
    await loadDashboard(); // Refresh dashboard stats
  } catch (err) {
    loader.hidden = true;
    alert("Scan failed");
  }
});

// Results & Report functions remain the same
function renderResults(data) { /* ... your existing renderResults function ... */ }
document.getElementById("btn-report").addEventListener("click", async () => { /* ... your existing report function ... */ });

// ====================================================
// AUDIT LOGS
// ====================================================

async function loadAuditLogs() {
  const tbody = document.getElementById("audit-body");
  tbody.innerHTML = "<tr><td colspan='4'>Loading...</td></tr>";

  try {
    const res = await fetch(`${API_BASE}/audit-log`, { headers: getAuthHeaders() });
    const logs = await res.json();

    if (!logs.length) {
      tbody.innerHTML = `<tr><td colspan="4">No scans available</td></tr>`;
      return;
    }

    tbody.innerHTML = logs.map(log => `
      <tr>
        <td>${new Date(log.timestamp).toLocaleString()}</td>
        <td>${log.filename}</td>
        <td>${log.vuln_count}</td>
        <td>${log.policy_status}</td>
      </tr>
    `).join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="4">Failed to load logs</td></tr>`;
  }
}

// ====================================================
// NAVIGATION (Updated for New Dashboard)
// ====================================================

document.getElementById("nav-dashboard").addEventListener("click", e => {
  e.preventDefault();
  showDashboard();
});

document.getElementById("nav-scan").addEventListener("click", e => {
  e.preventDefault();
  showScan();
});

document.getElementById("nav-audit").addEventListener("click", e => {
  e.preventDefault();
  showAudit();
});

// New Beautiful Dashboard Buttons
document.getElementById("new-scan-btn").addEventListener("click", () => {
  showScan();
});

document.getElementById("view-logs-btn").addEventListener("click", () => {
  showAudit();
});

// Logout
document.getElementById("nav-logout").addEventListener("click", e => {
  e.preventDefault();
  currentUser = { username: "", password: "" };
  authScreen.classList.remove("hidden");
  mainApp.classList.add("hidden");
});

// Initialize
console.log("AI-Armor Dashboard JS Loaded Successfully");