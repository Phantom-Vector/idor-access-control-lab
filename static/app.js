// Mini-Shop Lab frontend logic.
// Talks to the Flask backend purely via fetch() + JSON, using a JWT
// stored in memory (not localStorage, to keep this demo simple and avoid
// token leakage into browser storage dumps).

let authToken = null;
let currentUsername = null;

const loginView = document.getElementById("loginView");
const dashboardView = document.getElementById("dashboardView");
const loginError = document.getElementById("loginError");
const welcomeUser = document.getElementById("welcomeUser");
const myOrderBox = document.getElementById("myOrderBox");
const orderResult = document.getElementById("orderResult");
const modeBadge = document.getElementById("modeBadge");
const logoutBtn = document.getElementById("logoutBtn");
const labTitle = document.getElementById("labTitle");
const labCategory = document.getElementById("labCategory");
const labDescription = document.getElementById("labDescription");
const labStatus = document.getElementById("labStatus");
const solvedBanner = document.getElementById("solvedBanner");
const resetBtn = document.getElementById("resetBtn");

async function loadMode() {
  try {
    const res = await fetch("/api/mode");
    const data = await res.json();
    modeBadge.textContent = data.vuln_mode ? "VULNERABLE MODE" : "FIXED MODE";
    modeBadge.className = "badge " + (data.vuln_mode ? "badge-vuln" : "badge-fixed");
  } catch (e) {
    modeBadge.textContent = "";
  }
}

async function refreshLabStatus() {
  try {
    const res = await fetch("/api/lab-status");
    const data = await res.json();

    labTitle.textContent = data.title;
    labCategory.textContent = data.category.toUpperCase();
    labDescription.textContent = data.description;

    if (data.solved) {
      labStatus.textContent = "SOLVED";
      labStatus.className = "lab-status solved";
      solvedBanner.classList.remove("hidden");
    } else {
      labStatus.textContent = "NOT SOLVED";
      labStatus.className = "lab-status unsolved";
      solvedBanner.classList.add("hidden");
    }
  } catch (e) {
    labTitle.textContent = "Mini-Shop Lab";
  }
}

resetBtn.addEventListener("click", async () => {
  await fetch("/api/reset-lab", { method: "POST" });
  refreshLabStatus();
});

function renderOrder(container, order) {
  container.innerHTML = `
    <div class="order-box">
      <div><strong>Order ID:</strong> ${order.id}</div>
      <div><strong>Item:</strong> ${order.item}</div>
      <div><strong>Amount:</strong> ${order.amount}</div>
      <div><strong>Shipping address:</strong> ${order.address}</div>
      <div><strong>Owner (internal user ID):</strong> ${order.owner_id}</div>
    </div>
  `;
}

function renderError(container, message, status) {
  container.innerHTML = `<div class="error">(${status}) ${message}</div>`;
}

document.getElementById("loginBtn").addEventListener("click", async () => {
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;
  loginError.textContent = "";

  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();

    if (!res.ok) {
      loginError.textContent = data.error || "Login failed";
      return;
    }

    authToken = data.token;
    currentUsername = data.user.username;
    welcomeUser.textContent = currentUsername;

    loginView.classList.add("hidden");
    dashboardView.classList.remove("hidden");
    logoutBtn.classList.remove("hidden");

    // Load the logged-in user's own order
    const myOrderRes = await fetch("/api/my-order", {
      headers: { "Authorization": "Bearer " + authToken },
    });
    const myOrderData = await myOrderRes.json();
    if (myOrderRes.ok) {
      renderOrder(myOrderBox, myOrderData);
    } else {
      myOrderBox.textContent = "No order found for your account.";
    }
  } catch (err) {
    loginError.textContent = "Network error contacting the API.";
  }
});

document.getElementById("lookupBtn").addEventListener("click", async () => {
  const orderId = document.getElementById("orderIdInput").value.trim();
  if (!orderId) return;

  try {
    const res = await fetch(`/api/orders/${orderId}`, {
      headers: { "Authorization": "Bearer " + authToken },
    });
    const data = await res.json();

    if (res.ok) {
      renderOrder(orderResult, data);
      refreshLabStatus(); // check whether this request just solved the lab
    } else {
      renderError(orderResult, data.error || "Request failed", res.status);
    }
  } catch (err) {
    renderError(orderResult, "Network error", "-");
  }
});

logoutBtn.addEventListener("click", () => {
  authToken = null;
  currentUsername = null;
  dashboardView.classList.add("hidden");
  logoutBtn.classList.add("hidden");
  loginView.classList.remove("hidden");
  document.getElementById("username").value = "";
  document.getElementById("password").value = "";
  myOrderBox.innerHTML = "";
  orderResult.innerHTML = "";
});

loadMode();
refreshLabStatus();
