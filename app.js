"use strict";

/* Nourish — static single-page app.
   All data is stored in this browser (localStorage). No server, no tracking. */

/* Accounts, sessions and data are saved in this browser only (localStorage). */
const ACCOUNTS_KEY = "nourish.accounts.v1";
const SESSION_KEY = "nourish.session.v1";
const DATA_PREFIX = "nourish.data.";
const LEGACY_KEY = "nourish.static.v1"; // the old built-in profile; deleted on load
const MIN_PASSWORD = 8;
const GOOGLE_CLIENT_ID = (document.querySelector('meta[name="google-signin-client_id"]')?.content || "").trim();

const MEALS = [
  ["breakfast", "Breakfast", "🌅"],
  ["morning_snack", "Morning snack", "🍎"],
  ["lunch", "Lunch", "☀️"],
  ["evening_snack", "Evening snack", "🥜"],
  ["dinner", "Dinner", "🌙"],
  ["other", "Other", "🍽️"],
];
const MEAL_LABEL = Object.fromEntries(MEALS.map(([k, label]) => [k, label]));

const MICRO_META = {
  vitA: { label: "Vitamin A", unit: "µg", dv: 900 },
  vitB1: { label: "Vitamin B1", unit: "mg", dv: 1.2 },
  vitB2: { label: "Vitamin B2", unit: "mg", dv: 1.3 },
  vitB3: { label: "Vitamin B3", unit: "mg", dv: 16 },
  vitB6: { label: "Vitamin B6", unit: "mg", dv: 1.7 },
  vitB12: { label: "Vitamin B12", unit: "µg", dv: 2.4 },
  vitC: { label: "Vitamin C", unit: "mg", dv: 90 },
  vitD: { label: "Vitamin D", unit: "µg", dv: 20 },
  vitE: { label: "Vitamin E", unit: "mg", dv: 15 },
  vitK: { label: "Vitamin K", unit: "µg", dv: 120 },
  calcium: { label: "Calcium", unit: "mg", dv: 1300 },
  iron: { label: "Iron", unit: "mg", dv: 18 },
  magnesium: { label: "Magnesium", unit: "mg", dv: 420 },
  potassium: { label: "Potassium", unit: "mg", dv: 4700 },
  zinc: { label: "Zinc", unit: "mg", dv: 11 },
  phosphorus: { label: "Phosphorus", unit: "mg", dv: 1250 },
};

const EXERCISES = {
  walk: { name: "Walk", met: 3.5 },
  run: { name: "Run", met: 8 },
  cycle: { name: "Cycle", met: 6 },
  gym: { name: "Strength training", met: 5 },
  yoga: { name: "Yoga", met: 2.8 },
  sport: { name: "Sport", met: 6.5 },
  other: { name: "Other", met: 4 },
};

let CATALOG = [];
let BY_SLUG = new Map();
let EXTRA = new Map(); // foods found in the worldwide database during this session
let db = null; // loaded after sign-in

/* ---------- storage ---------- */

/* A new account starts with no personal details. The values below are neutral
   starting points, and the profile page asks the user to replace them. */
function defaultDB() {
  return {
    profile: {
      name: "",
      age: 30,
      gender: "other",
      heightCm: 170,
      weightKg: 70,
      targetWeightKg: 70,
      activityLevel: "light",
      fitnessGoal: "maintain",
      dietPreference: "none",
      wakeTime: "07:00",
      sleepTime: "23:00",
      waterGoalMl: 0,
      completedAt: null,
    },
    diary: {},
    plans: [],
    chat: [],
    favourites: [],
  };
}

function load(accountId) {
  try {
    const raw = localStorage.getItem(DATA_PREFIX + accountId + ".v1");
    if (!raw) return defaultDB();
    const parsed = JSON.parse(raw);
    const base = defaultDB();
    return {
      profile: { ...base.profile, ...(parsed.profile || {}) },
      diary: parsed.diary || {},
      plans: Array.isArray(parsed.plans) ? parsed.plans : [],
      chat: Array.isArray(parsed.chat) ? parsed.chat : [],
      favourites: Array.isArray(parsed.favourites) ? parsed.favourites.filter((f) => f && f.slug && f.per100) : [],
    };
  } catch {
    return defaultDB();
  }
}

function save() {
  const id = currentAccountId();
  if (!id) return;
  try {
    localStorage.setItem(DATA_PREFIX + id + ".v1", JSON.stringify(db));
  } catch {
    toast("Could not save — this browser's storage may be full.");
  }
}

/* ---------- accounts, saved in this browser only ---------- */

function readAccounts() {
  try {
    const raw = localStorage.getItem(ACCOUNTS_KEY);
    const parsed = raw ? JSON.parse(raw) : null;
    return Array.isArray(parsed && parsed.accounts) ? parsed.accounts : [];
  } catch {
    return [];
  }
}

function writeAccounts(accounts) {
  localStorage.setItem(ACCOUNTS_KEY, JSON.stringify({ accounts }));
}

function currentAccountId() {
  try {
    return localStorage.getItem(SESSION_KEY) || null;
  } catch {
    return null;
  }
}

function currentAccount() {
  const id = currentAccountId();
  if (!id) return null;
  return readAccounts().find((a) => a.id === id) || null;
}

function randomSalt() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Only used when the browser hides Web Crypto (for example on a file:// page).
function fallbackHash(text) {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  let out = "";
  for (let i = 0; i < 8; i++) {
    h ^= i;
    h = Math.imul(h, 16777619);
    out += (h >>> 0).toString(16).padStart(8, "0");
  }
  return out;
}

async function hashPassword(password, salt) {
  if (!(window.crypto && crypto.subtle)) return fallbackHash(salt + "|" + password);
  try {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: enc.encode(salt), iterations: 150000, hash: "SHA-256" },
      key,
      256
    );
    return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch {
    return fallbackHash(salt + "|" + password);
  }
}

// The old version of the app shipped with one filled-in profile. Remove it once and for good.
function removeLegacyData() {
  try {
    localStorage.removeItem(LEGACY_KEY);
  } catch {
    // Storage may be blocked. Nothing else can be done.
  }
}

/* ---------- sign in and create account screens ---------- */

let authMode = "signin";

function authMessage(text) {
  const node = document.getElementById("auth-message");
  if (node) node.textContent = text;
}

function renderAuth(mode) {
  if (mode) authMode = mode;
  document.body.classList.add("auth-mode");
  closeSheet();
  const signup = authMode === "signup";
  $("#app").innerHTML = `
  <section class="auth-wrap">
    <div class="card card-pad auth-card">
      <div class="brand"><span class="brand-mark" aria-hidden="true">N</span><span>Nourish</span></div>
      <h1 class="h1 mt24">${signup ? "Create your account" : "Sign in"}</h1>
      <p class="muted mt8">${signup
        ? "Your account keeps your own diary, targets and favourites separate from other people who use this browser."
        : "Sign in to open your own diary, targets and favourites."}</p>
      <div class="auth-google mt16">
        <div id="google-button"></div>
        <p class="tiny muted mt8" id="google-note" hidden></p>
      </div>
      <div class="auth-or" id="auth-or"><span>or use email and password</span></div>
      <form class="mt16" onsubmit="${signup ? "signUp" : "signIn"}(event)" novalidate>
        ${signup ? `<label class="field" for="auth-name">Name</label>
        <input id="auth-name" autocomplete="name" maxlength="60" />` : ""}
        <label class="field" for="auth-email">Email</label>
        <input id="auth-email" type="email" autocomplete="username" placeholder="you@gmail.com" />
        <label class="field" for="auth-password">Password</label>
        <input id="auth-password" type="password" autocomplete="${signup ? "new-password" : "current-password"}" />
        ${signup ? `<label class="field" for="auth-confirm">Repeat password</label>
        <input id="auth-confirm" type="password" autocomplete="new-password" />
        <p class="tiny muted mt8">Use at least ${MIN_PASSWORD} characters. Do not reuse a password from another site.</p>` : ""}
        <button class="btn btn-primary btn-block mt16" type="submit">${signup ? "Create account" : "Sign in"}</button>
        <p class="small mt12" id="auth-message" role="alert"></p>
      </form>
      <p class="small mt16">${signup ? "Already have an account?" : "New here?"}
        <button class="link-btn" onclick="${signup ? "showSignIn()" : "showSignUp()"}">${signup ? "Sign in" : "Create an account"}</button>
      </p>
      ${isInstalled() ? "" : `<div class="auth-app mt16">
        <button class="btn btn-block" type="button" onclick="installApp()">📱 Get the mobile app</button>
        <p class="tiny muted mt8">Adds Nourish to your phone's home screen. It then opens full screen and works without a connection. It is a web app, not in the App Store or Play Store.</p>
      </div>`}
      <p class="tiny muted mt16">Accounts are saved in this browser only. There is no server, so anyone who can use this browser's saved data can still read it. Do not keep sensitive information here.</p>
    </div>
  </section>`;
  $("#avatar").textContent = "?";
  document.title = signup ? "Nourish — Create account" : "Nourish — Sign in";
  window.scrollTo({ top: 0 });
  const first = signup ? $("#auth-name") : $("#auth-email");
  if (first) first.focus();
  initGoogleButton();
}

/* ---------- Continue with Google ---------- */

let googleScriptPromise = null;

function loadGoogleScript() {
  if (window.google && google.accounts && google.accounts.id) return Promise.resolve();
  if (!googleScriptPromise) {
    googleScriptPromise = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = "https://accounts.google.com/gsi/client";
      script.async = true;
      script.defer = true;
      script.onload = () => resolve();
      script.onerror = () => reject(new Error("Google script did not load"));
      document.head.appendChild(script);
    });
    googleScriptPromise.catch(() => {
      googleScriptPromise = null;
    });
  }
  return googleScriptPromise;
}

function googleNotReady(text) {
  const note = document.getElementById("google-note");
  if (note) {
    note.hidden = false;
    note.textContent = text;
  }
  const divider = document.getElementById("auth-or");
  if (divider) divider.hidden = true;
}

async function initGoogleButton() {
  const holder = document.getElementById("google-button");
  if (!holder) return;
  if (!GOOGLE_CLIENT_ID || /YOUR_CLIENT_ID/i.test(GOOGLE_CLIENT_ID)) {
    googleNotReady("You can use your Gmail address with a password below. The Google sign-in button is not set up on this site yet.");
    return;
  }
  try {
    await loadGoogleScript();
    if (!document.getElementById("google-button")) return; // the screen changed while loading
    google.accounts.id.initialize({
      client_id: GOOGLE_CLIENT_ID,
      callback: handleGoogleCredential,
      auto_select: false,
      ux_mode: "popup",
    });
    const width = Math.max(200, Math.min(360, Math.round(holder.getBoundingClientRect().width) || 320));
    google.accounts.id.renderButton(holder, {
      type: "standard",
      theme: "outline",
      size: "large",
      text: "continue_with",
      shape: "rectangular",
      logo_alignment: "left",
      width,
    });
  } catch {
    googleNotReady("Google sign-in could not load. Check your connection, or use email and password.");
  }
}

// The ID token is read here to learn which Google account just signed in.
// The site has no server, so the signature is not checked; only the browser uses it.
function decodeJwtPayload(token) {
  try {
    const part = String(token || "").split(".")[1];
    if (!part) return null;
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(part.length / 4) * 4, "=");
    const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

function handleGoogleCredential(response) {
  const payload = decodeJwtPayload(response && response.credential);
  if (!payload || !payload.sub || !payload.email) {
    return authMessage("Google did not return an email address. Try another account.");
  }
  if (payload.aud && GOOGLE_CLIENT_ID && payload.aud !== GOOGLE_CLIENT_ID) {
    return authMessage("That Google login was not issued for this site. Ask the site owner to check the client ID.");
  }
  const email = String(payload.email).toLowerCase();
  const name = String(payload.name || email.split("@")[0]).slice(0, 60);
  const accounts = readAccounts();
  let account = accounts.find((a) => a.googleSub === payload.sub) || accounts.find((a) => a.email === email);
  if (account) {
    if (!account.googleSub) {
      account.googleSub = payload.sub;
      account.googleLinkedAt = new Date().toISOString();
      writeAccounts(accounts);
    }
    localStorage.setItem(SESSION_KEY, account.id);
    db = load(account.id);
    document.body.classList.remove("auth-mode");
    if (!location.hash) location.hash = "#/dashboard";
    route();
    toast(`Welcome back, ${account.name}`);
    return;
  }
  account = {
    id: uid(),
    name,
    email,
    googleSub: payload.sub,
    createdAt: new Date().toISOString(),
  };
  accounts.push(account);
  try {
    writeAccounts(accounts);
  } catch {
    return authMessage("This browser could not save the account. Check that storage is allowed.");
  }
  localStorage.setItem(SESSION_KEY, account.id);
  db = defaultDB();
  db.profile.name = name;
  save();
  document.body.classList.remove("auth-mode");
  location.hash = "#/profile";
  route();
  toast("Signed in with Google. Set your details to get targets that fit you.");
}

function showSignUp() {
  renderAuth("signup");
}

function showSignIn() {
  renderAuth("signin");
}

async function signUp(event) {
  event.preventDefault();
  const name = ($("#auth-name").value || "").trim();
  const email = ($("#auth-email").value || "").trim().toLowerCase();
  const password = $("#auth-password").value;
  const confirm = $("#auth-confirm").value;
  if (!name) return authMessage("Enter your name.");
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return authMessage("Enter a valid email address.");
  if (password.length < MIN_PASSWORD) return authMessage(`Use at least ${MIN_PASSWORD} characters for the password.`);
  if (password !== confirm) return authMessage("The two passwords do not match.");
  const accounts = readAccounts();
  if (accounts.some((a) => a.email === email)) {
    return authMessage("This browser already has an account with that email. Sign in instead.");
  }
  const salt = randomSalt();
  const hash = await hashPassword(password, salt);
  const account = { id: uid(), name, email, salt, hash, createdAt: new Date().toISOString() };
  accounts.push(account);
  try {
    writeAccounts(accounts);
  } catch {
    return authMessage("This browser could not save the account. Check that storage is allowed.");
  }
  localStorage.setItem(SESSION_KEY, account.id);
  db = defaultDB();
  db.profile.name = name;
  save();
  document.body.classList.remove("auth-mode");
  location.hash = "#/profile";
  route();
  toast("Account created. Set your details to get targets that fit you.");
}

async function signIn(event) {
  event.preventDefault();
  const email = ($("#auth-email").value || "").trim().toLowerCase();
  const password = $("#auth-password").value;
  const account = readAccounts().find((a) => a.email === email);
  if (!account) return authMessage("No account with that email in this browser. Create one first.");
  const hash = await hashPassword(password, account.salt);
  if (hash !== account.hash) return authMessage("That password is not correct.");
  localStorage.setItem(SESSION_KEY, account.id);
  db = load(account.id);
  document.body.classList.remove("auth-mode");
  if (!location.hash) location.hash = "#/dashboard";
  route();
  toast(`Welcome back, ${account.name}`);
}

function signOut() {
  if (!confirm("Sign out? Your saved data stays in this browser and comes back when you sign in again.")) return;
  try {
    localStorage.removeItem(SESSION_KEY);
  } catch {
    // Nothing else can be done.
  }
  db = null;
  if (location.hash !== "#/dashboard") location.hash = "#/dashboard";
  renderAuth("signin");
  toast("Signed out");
}

/* ---------- helpers ---------- */

const $ = (sel, root = document) => root.querySelector(sel);
const clamp = (n, min, max) => Math.min(max, Math.max(min, n));
const round = (n, d = 0) => {
  const f = 10 ** d;
  return Math.round(n * f) / f;
};
const num = (v, fallback = 0) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
};
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (n) => Math.round(n).toLocaleString("en-IN");
const uid = () => (crypto.randomUUID ? crypto.randomUUID() : "id-" + Math.random().toString(36).slice(2) + Date.now());

function dateKey(d = new Date()) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}
function parseKey(key) {
  const [y, m, d] = key.split("-").map(Number);
  return new Date(y, m - 1, d);
}
function addDays(key, delta) {
  const d = parseKey(key);
  d.setDate(d.getDate() + delta);
  return dateKey(d);
}
function prettyDate(key) {
  return parseKey(key).toLocaleDateString(undefined, { weekday: "long", month: "long", day: "numeric" });
}
function shortDate(key) {
  return parseKey(key).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}
function timeKey(d = new Date()) {
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}
function minutesFromTime(t) {
  const [h, m] = String(t || "00:00").split(":").map(Number);
  return h * 60 + (m || 0);
}
function durationLabel(min) {
  const h = Math.floor(min / 60);
  const m = Math.round(min % 60);
  if (!h) return `${m}m`;
  return m ? `${h}h ${m}m` : `${h}h`;
}

function toast(message) {
  const node = $("#toast");
  node.textContent = message;
  node.classList.add("show");
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => node.classList.remove("show"), 2600);
}

/* ---------- nutrition maths ---------- */

function suggestedWaterMl(profile) {
  const bonus = profile.activityLevel === "active" || profile.activityLevel === "very_active" ? 400 : profile.activityLevel === "moderate" ? 250 : 0;
  return Math.round(clamp(profile.weightKg * 32 + bonus, 1800, 4000) / 50) * 50;
}

function sleepTarget(profile) {
  let minutes = minutesFromTime(profile.wakeTime) - minutesFromTime(profile.sleepTime);
  if (minutes <= 0) minutes += 1440;
  return clamp(minutes, 360, 660);
}

function computeTargets(profile) {
  const w = profile.weightKg;
  const h = profile.heightCm;
  const a = profile.age;
  const male = 10 * w + 6.25 * h - 5 * a + 5;
  const female = 10 * w + 6.25 * h - 5 * a - 161;
  const bmr = profile.gender === "male" ? male : profile.gender === "female" ? female : (male + female) / 2;
  const factor =
    profile.activityLevel === "sedentary" ? 1.2
    : profile.activityLevel === "light" ? 1.375
    : profile.activityLevel === "moderate" ? 1.55
    : profile.activityLevel === "active" ? 1.725
    : 1.9;
  const tdee = bmr * factor;
  const adjust =
    profile.fitnessGoal === "lose" ? -400
    : profile.fitnessGoal === "gain" ? 300
    : profile.fitnessGoal === "muscle" ? 200
    : profile.fitnessGoal === "fitness" ? 100
    : 0;
  const calories = Math.max(1200, Math.round((tdee + adjust) / 10) * 10);
  const proteinPerKg =
    profile.fitnessGoal === "muscle" ? 2
    : profile.fitnessGoal === "lose" ? 1.8
    : profile.fitnessGoal === "gain" ? 1.7
    : profile.fitnessGoal === "fitness" ? 1.6
    : profile.fitnessGoal === "maintain" ? 1.4
    : 1.2;
  const protein = Math.round(w * proteinPerKg);
  const fat = Math.round((calories * 0.28) / 9);
  const carbs = Math.max(50, Math.round((calories - protein * 4 - fat * 9) / 4));
  return {
    calories,
    protein,
    fat,
    carbohydrates: carbs,
    fiber: Math.round((calories / 1000) * 14),
    sugarMax: Math.round((calories * 0.1) / 4),
    saturatedFatMax: Math.round((calories * 0.07) / 9),
    sodiumMax: 2300,
    waterMl: profile.waterGoalMl > 0 ? profile.waterGoalMl : suggestedWaterMl(profile),
    sleepMin: sleepTarget(profile),
    steps: profile.fitnessGoal === "fitness" || profile.fitnessGoal === "lose" ? 10000 : profile.activityLevel === "sedentary" ? 7000 : 8000,
    bmr: Math.round(bmr),
    tdee: Math.round(tdee),
  };
}

function microPercent(key, amount) {
  const meta = MICRO_META[key];
  if (!meta || !amount) return 0;
  return Math.round((amount / meta.dv) * 100);
}

function scaleFood(food, grams) {
  const f = grams / 100;
  const macros = {};
  for (const [k, v] of Object.entries(food.per100)) macros[k] = v * f;
  const micros = {};
  for (const [k, v] of Object.entries(food.micros || {})) micros[k] = v * f;
  return { macros, micros };
}

function foodRating(food) {
  const m = food.per100;
  const isProduce = food.category === "Fruit" || food.category === "Vegetable";
  let score = 55;
  if (isProduce) score += 10;
  else if (["Grains", "Protein", "Dairy", "Nuts & Seeds"].includes(food.category)) score += 7;
  score += Math.min(20, m.fiber * 4);
  score += Math.min(15, m.protein * 0.8);
  const microCount = Object.entries(food.micros || {}).filter(([k, v]) => v && microPercent(k, v) >= 10).length;
  score += Math.min(12, microCount * 2);
  score -= Math.min(20, Math.max(0, m.sugar - (isProduce ? 14 : 6)) * 1.1);
  score -= Math.min(18, Math.max(0, m.saturatedFat - 2) * 2.4);
  score -= Math.min(15, Math.max(0, m.sodium - 200) * 0.025);
  score -= Math.min(12, Math.max(0, m.calories - 350) * 0.03);
  if (food.tags.includes("fried")) score -= 8;
  if (food.tags.includes("sugary")) score -= 5;
  if (food.tags.includes("processed")) score -= 4;
  const finalScore = Math.round(clamp(score, 5, 98));
  const stars = finalScore >= 85 ? 5 : finalScore >= 70 ? 4 : finalScore >= 50 ? 3 : finalScore >= 32 ? 2 : 1;
  return { score: finalScore, stars, label: ["", "Poor", "Limit", "Moderate", "Good", "Excellent"][stars] };
}

function foodHighlights(food) {
  const m = food.per100;
  const out = [];
  if (m.protein >= 12) out.push("High in protein");
  else if (m.protein >= 6) out.push("Some protein");
  if (m.fiber >= 7) out.push("High in fiber");
  else if (m.fiber >= 3.5) out.push("Good source of fiber");
  if (m.sugar >= 20) out.push("High in sugar");
  else if (m.sugar >= 10 && !food.tags.includes("sugary")) out.push("Moderate sugar");
  if (m.saturatedFat >= 5) out.push("High in saturated fat");
  if (m.sodium >= 600) out.push("High in sodium");
  if (m.calories <= 80) out.push("Low in calories");
  else if (m.calories >= 350) out.push("Calorie-dense");
  if (food.tags.includes("whole-grain")) out.push("Whole grain");
  if (food.micros.omega3 || food.tags.includes("omega-3")) out.push("Omega-3 source");
  return [...new Set(out)].slice(0, 4);
}

function foodBenefits(food) {
  const m = food.per100;
  const out = [];
  if (m.fiber >= 7) out.push("High fiber supports digestion, steady blood sugar and a healthy gut.");
  else if (m.fiber >= 3.5) out.push("A useful fiber contribution for digestion and fullness.");
  if (m.protein >= 20) out.push("Very high protein — helpful for muscle repair and staying full.");
  else if (m.protein >= 10) out.push("A solid protein source for muscle repair and satiety.");
  const strong = Object.entries(food.micros || {}).filter(([k, v]) => microPercent(k, v) >= 25);
  for (const [k] of strong.slice(0, 3)) {
    const meta = MICRO_META[k];
    if (meta) out.push(`A good source of ${meta.label.toLowerCase()} (${meta.dv ? "notable" : ""} amount per 100 g).`);
  }
  if (food.category === "Fruit" || food.category === "Vegetable") out.push("Whole produce adds water, fiber and micronutrients with few calories.");
  if (!out.length) out.push("A straightforward food that fits a balanced day in sensible portions.");
  return out.slice(0, 4);
}

function foodConcerns(food) {
  const m = food.per100;
  const out = [];
  if (m.sugar >= 20) out.push("High sugar — treat it as an occasional food rather than a staple.");
  if (m.saturatedFat >= 5) out.push("High saturated fat — keep the portion modest.");
  if (m.sodium >= 600) out.push("High sodium — balance it with lower-salt meals that day.");
  if (m.calories >= 350) out.push("Calorie-dense, so portion size matters more than usual.");
  if (food.tags.includes("fried")) out.push("Fried foods add fat and calories without much extra nutrition.");
  if (food.tags.includes("processed")) out.push("Ultra-processed — fine occasionally, not a daily base.");
  if (food.allergens.length) out.push(`Contains: ${food.allergens.join(", ")}.`);
  return out.slice(0, 4);
}

function goalFit(food) {
  const m = food.per100;
  const goal = db.profile.fitnessGoal;
  if (goal === "lose") return m.protein >= 10 && m.calories <= 250 ? "Great for a deficit — protein-rich and light." : m.calories >= 350 ? "Fits a deficit only in a small portion." : "Fine in a measured portion.";
  if (goal === "muscle") return m.protein >= 15 ? "Good fit for muscle gain." : "Add a protein source alongside it.";
  if (goal === "gain") return m.calories >= 250 ? "Useful calorie density for a surplus." : "Pair with more calorie-dense foods.";
  if (goal === "fitness") return m.carbohydrates >= 20 ? "Useful fuel around training." : "Works as part of a balanced plate.";
  return "Fits a balanced, whole-food day.";
}

function alternativesFor(food, limit = 4) {
  return CATALOG.filter((f) => f.category === food.category && f.slug !== food.slug)
    .map((f) => ({ food: f, score: foodRating(f).score }))
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((x) => x.food);
}

/* ---------- diary state ---------- */

function dayState(date) {
  const day = db.diary[date] || { food: [], water: [], exercise: [], sleep: null };
  const macros = { calories: 0, protein: 0, carbohydrates: 0, fat: 0, saturatedFat: 0, fiber: 0, sugar: 0, sodium: 0 };
  const micros = {};
  for (const e of day.food) {
    for (const k of Object.keys(macros)) macros[k] += num(e[k]);
    for (const [k, v] of Object.entries(e.micros || {})) micros[k] = (micros[k] || 0) + v;
  }
  const waterMl = day.water.reduce((s, w) => s + num(w.amountMl), 0);
  const exerciseMin = day.exercise.reduce((s, e) => s + num(e.durationMin), 0);
  const caloriesBurned = day.exercise.reduce((s, e) => s + num(e.caloriesBurned), 0);
  const steps = day.exercise.reduce((s, e) => s + num(e.steps), 0);
  return { date, ...day, macros, micros, waterMl, exerciseMin, caloriesBurned, steps };
}

function ensureDay(date) {
  if (!db.diary[date]) db.diary[date] = { food: [], water: [], exercise: [], sleep: null };
  return db.diary[date];
}

function loggedDates() {
  return Object.keys(db.diary)
    .filter((d) => db.diary[d].food.length || db.diary[d].water.length || db.diary[d].exercise.length || db.diary[d].sleep)
    .sort();
}

function healthScore(day, targets) {
  const kcalPct = targets.calories ? (day.macros.calories / targets.calories) * 100 : 0;
  const nutrition = clamp(kcalPct <= 110 ? kcalPct : Math.max(0, 100 - (kcalPct - 110)), 0, 100);
  const protein = clamp((day.macros.protein / targets.protein) * 100, 0, 100);
  const hydration = clamp((day.waterMl / targets.waterMl) * 100, 0, 100);
  const movement = clamp(Math.max(day.exerciseMin / 30, day.steps / targets.steps) * 100, 0, 100);
  const sleep = clamp((day.sleep ? day.sleep.durationMin / targets.sleepMin : 0) * 100, 0, 100);
  const week = [...Array(7)].map((_, i) => addDays(day.date, -i));
  const consistency = (week.filter((d) => (db.diary[d]?.food.length || 0) > 0).length / 7) * 100;
  const parts = [
    { label: "Nutrition", value: Math.round(nutrition), weight: 0.3 },
    { label: "Protein", value: Math.round(protein), weight: 0.15 },
    { label: "Hydration", value: Math.round(hydration), weight: 0.15 },
    { label: "Exercise", value: Math.round(movement), weight: 0.15 },
    { label: "Sleep", value: Math.round(sleep), weight: 0.15 },
    { label: "Consistency", value: Math.round(consistency), weight: 0.1 },
  ];
  const score = Math.round(parts.reduce((s, p) => s + p.value * p.weight, 0));
  return { score, parts };
}

/* ---------- food entries ---------- */

function addFood(food, grams, quantity, serving, meal, date) {
  const { macros, micros } = scaleFood(food, grams);
  const day = ensureDay(date);
  day.food.push({
    id: uid(),
    slug: food.slug,
    name: food.name,
    emoji: food.emoji,
    meal,
    grams,
    quantity,
    serving,
    time: timeKey(),
    ...Object.fromEntries(Object.entries(macros).map(([k, v]) => [k, round(v, 1)])),
    micros: Object.fromEntries(Object.entries(micros).map(([k, v]) => [k, round(v, 2)])),
  });
  save();
  toast(`${food.emoji} ${food.name} added to ${MEAL_LABEL[meal].toLowerCase()}`);
}

/* ---------- rendering ---------- */

function ring(pct, color, label, sub) {
  const r = 70;
  const c = 2 * Math.PI * r;
  const value = clamp(pct, 0, 100);
  return `
    <div class="ring-wrap">
      <svg width="168" height="168" viewBox="0 0 168 168" aria-hidden="true">
        <circle cx="84" cy="84" r="${r}" fill="none" stroke="#edf3f0" stroke-width="12" />
        <circle cx="84" cy="84" r="${r}" fill="none" stroke="${color}" stroke-width="12" stroke-linecap="round"
          stroke-dasharray="${c}" stroke-dashoffset="${c - (value / 100) * c}" />
      </svg>
      <div class="ring-center"><strong>${label}</strong><span class="tiny muted">${sub}</span></div>
    </div>`;
}

function progress(value, max, cls = "") {
  const pct = max > 0 ? clamp((value / max) * 100, 0, 100) : 0;
  return `<div class="progress ${cls}"><span style="width:${pct}%"></span></div>`;
}

function greeting() {
  const h = new Date().getHours();
  if (h < 12) return "Good morning";
  if (h < 17) return "Good afternoon";
  return "Good evening";
}

function bars(rows, key, target, cls = "") {
  const max = Math.max(target, ...rows.map((r) => r[key]), 1);
  return `
    <div class="bars">
      ${rows.map((r) => {
        const h = Math.max(3, Math.round((r[key] / max) * 100));
        return `<div class="bar-col" title="${esc(r.label)}: ${fmt(r[key])}">
          <div class="bar-track"><div class="bar-fill ${cls}" style="height:${h}%"></div></div>
          <span class="bar-label">${esc(r.label)}</span>
        </div>`;
      }).join("")}
    </div>`;
}

function lastDays(n, end = dateKey()) {
  return [...Array(n)].map((_, i) => {
    const key = addDays(end, -(n - 1 - i));
    return { key, ...dayState(key) };
  });
}

/* ---------- views ---------- */

function viewDashboard() {
  const today = dateKey();
  const day = dayState(today);
  const t = computeTargets(db.profile);
  const score = healthScore(day, t);
  const week = lastDays(7).map((d) => ({ label: parseKey(d.key).toLocaleDateString(undefined, { weekday: "short" }), calories: Math.round(d.macros.calories), key: d.key }));
  const recent = recentFoods(6);
  const remaining = Math.max(0, t.calories - day.macros.calories);

  const mealBlocks = MEALS.map(([key, label, emoji]) => {
    const entries = day.food.filter((e) => e.meal === key);
    if (!entries.length) return "";
    const kcal = entries.reduce((s, e) => s + e.calories, 0);
    return `<div class="meal-block">
      <div class="meal-head"><span class="h3">${emoji} ${label}</span><span class="small muted">${fmt(kcal)} kcal</span></div>
      ${entries.map((e) => entryRow(e, today)).join("")}
    </div>`;
  }).join("");

  return `
  <section class="install-banner" id="install-banner" hidden>
    <span class="install-banner-icon" aria-hidden="true">📲</span>
    <div class="install-banner-body">
      <p class="h3">Use Nourish as an app</p>
      <p class="small muted mt8" id="install-banner-text">Install it on this phone or computer. It then opens full screen and works without a connection.</p>
    </div>
    <div class="install-banner-actions">
      <button class="btn btn-primary btn-sm" id="install-banner-btn" onclick="installApp()">Install</button>
      <button class="icon-btn" onclick="dismissInstallBanner()" aria-label="Hide the install suggestion">✕</button>
    </div>
  </section>

  <section class="mt16">
    <p class="eyebrow">${prettyDate(today)}</p>
    <h1 class="h1 mt8">${greeting()}, ${esc(db.profile.name || "there")}</h1>
    <p class="muted mt8">Here's your health snapshot for today.</p>
  </section>

  <section class="grid g4 mt24">
    <a class="card card-pad" href="#/food">
      <div class="stat-label">Add food</div>
      <div class="h3 mt8">Search &amp; log</div>
      <p class="small muted mt8">80 reference foods</p>
    </a>
    <a class="card card-pad" href="#/scan">
      <div class="stat-label">Scan food</div>
      <div class="h3 mt8">Use a photo</div>
      <p class="small muted mt8">Identify, then confirm</p>
    </a>
    <button class="card card-pad" style="text-align:left" onclick="quickWater(250)">
      <div class="stat-label">Add water</div>
      <div class="h3 mt8">${(day.waterMl / 1000).toFixed(2)} / ${(t.waterMl / 1000).toFixed(1)} L</div>
      <p class="small muted mt8">+250 ml</p>
    </button>
    <a class="card card-pad" href="#/sleep">
      <div class="stat-label">Log sleep</div>
      <div class="h3 mt8">${day.sleep ? durationLabel(day.sleep.durationMin) : "Add last night"}</div>
      <p class="small muted mt8">${day.sleep ? "Quality " + day.sleep.quality + "/5" : "Bedtime & wake time"}</p>
    </a>
  </section>

  <section class="grid g2 mt24">
    <div class="card card-pad">
      <div class="row between">
        <div>
          <h2 class="h2">Health score</h2>
          <p class="small muted">Informational wellness score</p>
        </div>
        <span class="tag ${score.score >= 70 ? "good" : score.score >= 45 ? "" : "warn"}">${score.score >= 70 ? "On track" : score.score >= 45 ? "Building" : "No data yet"}</span>
      </div>
      <div class="row mt16" style="gap:24px;flex-wrap:wrap">
        ${ring(score.score, "#0f9d72", String(score.score), "of 100")}
        <div class="stack" style="flex:1;min-width:190px">
          ${score.parts.map((p) => `
            <div>
              <div class="row between small"><span>${p.label}</span><span class="muted">${p.value}</span></div>
              ${progress(p.value, 100)}
            </div>`).join("")}
        </div>
      </div>
      <p class="tiny muted mt16">Based on nutrition, protein, hydration, movement, sleep and consistency. Not a medical assessment.</p>
    </div>

    <div class="card card-pad">
      <div class="row between">
        <div>
          <h2 class="h2">Today's nutrition</h2>
          <p class="small muted">${fmt(day.macros.calories)} of ${fmt(t.calories)} kcal</p>
        </div>
        <a class="btn btn-sm" href="#/diary">Diary</a>
      </div>
      <div class="row mt16" style="gap:22px;flex-wrap:wrap">
        ${ring(t.calories ? (day.macros.calories / t.calories) * 100 : 0, "#0f9d72", `${fmt(day.macros.calories)}`, "kcal today")}
        <div class="stack" style="flex:1;min-width:190px">
          ${macroRow("Protein", day.macros.protein, t.protein)}
          ${macroRow("Carbs", day.macros.carbohydrates, t.carbohydrates)}
          ${macroRow("Fat", day.macros.fat, t.fat)}
          ${macroRow("Fiber", day.macros.fiber, t.fiber)}
          <div class="row between small"><span class="muted">Sugar</span><span>${fmt(day.macros.sugar)} g</span></div>
          <div class="row between small"><span class="muted">Sodium</span><span>${fmt(day.macros.sodium)} mg</span></div>
        </div>
      </div>
      <div class="row between small mt16">
        <span class="muted">${fmt(remaining)} kcal remaining</span>
        <span class="muted">~${fmt(day.caloriesBurned)} kcal burned</span>
      </div>
    </div>
  </section>

  <section class="grid g4 mt24">
    <a class="card card-pad" href="#/water">
      <div class="stat-label">Water</div>
      <div class="stat-value mt8">${(day.waterMl / 1000).toFixed(2)} L</div>
      <p class="small muted">of ${(t.waterMl / 1000).toFixed(1)} L</p>
      <div class="mt12">${progress(day.waterMl, t.waterMl, "water")}</div>
    </a>
    <a class="card card-pad" href="#/exercise">
      <div class="stat-label">Exercise</div>
      <div class="stat-value mt8">${fmt(day.exerciseMin)} min</div>
      <p class="small muted">~${fmt(day.caloriesBurned)} kcal burned</p>
      <div class="mt12">${progress(day.exerciseMin, 30, "exercise")}</div>
    </a>
    <a class="card card-pad" href="#/sleep">
      <div class="stat-label">Sleep</div>
      <div class="stat-value mt8">${day.sleep ? durationLabel(day.sleep.durationMin) : "—"}</div>
      <p class="small muted">target ${durationLabel(t.sleepMin)}</p>
      <div class="mt12">${progress(day.sleep ? day.sleep.durationMin : 0, t.sleepMin, "sleep")}</div>
    </a>
    <a class="card card-pad" href="#/exercise">
      <div class="stat-label">Steps</div>
      <div class="stat-value mt8">${day.steps ? fmt(day.steps) : "—"}</div>
      <p class="small muted">goal ${fmt(t.steps)} (manual)</p>
      <div class="mt12">${progress(day.steps, t.steps)}</div>
    </a>
  </section>

  <section class="card card-pad mt24">
    <div class="row between">
      <div>
        <h2 class="h2">Today's meals</h2>
        <p class="small muted">${day.food.length ? `${day.food.length} item${day.food.length === 1 ? "" : "s"} logged` : "Nothing logged yet"}</p>
      </div>
      <a class="btn btn-sm btn-primary" href="#/food">Add food</a>
    </div>
    ${mealBlocks || `<div class="empty">
        <div class="big">🍽️</div>
        <p class="h3">Your food diary is empty</p>
        <p class="small muted mt8">Search a food or scan a photo — calories, protein and micronutrients update instantly.</p>
        <a class="btn btn-primary mt16" href="#/food">Add your first meal</a>
      </div>`}
  </section>

  <section class="grid g2 mt24">
    <div class="card card-pad">
      <div class="row between">
        <div><h2 class="h2">This week</h2><p class="small muted">Calories logged per day</p></div>
        <a class="btn btn-sm" href="#/history">Trends</a>
      </div>
      <div class="mt16">${bars(week, "calories", t.calories)}</div>
    </div>
    <div class="card card-pad">
      <h2 class="h2">Smart nudges</h2>
      <p class="small muted">From today's logged data</p>
      <div class="stack mt16">
        ${nudges(day, t).map((n) => `<div class="list-row"><div><p class="h3">${esc(n.title)}</p><p class="small muted">${esc(n.body)}</p></div></div>`).join("")}
      </div>
    </div>
  </section>

  ${recent.length ? `<section class="card card-pad mt24">
    <h2 class="h2">Add again</h2>
    <p class="small muted">One tap to log your usual servings</p>
    <div class="pill-row mt16">
      ${recent.map((f) => `<button class="chip" onclick="openFood('${f.slug}')">${f.emoji} ${esc(f.name)} · ${fmt((f.per100.calories * (f._grams || 100)) / 100)} kcal</button>`).join("")}
    </div>
  </section>` : ""}

  <p class="tiny muted mt24 center">General wellness guidance only — not medical advice. Estimated nutrition may vary with recipe, brand and portion.</p>`;
}

function macroRow(label, value, target) {
  return `<div>
    <div class="row between small"><span>${label}</span><span class="muted">${fmt(value)} / ${fmt(target)} g</span></div>
    ${progress(value, target)}
  </div>`;
}

function entryRow(e, date) {
  return `<div class="entry">
    <div class="food-emoji">${e.emoji || "🍽️"}</div>
    <div style="flex:1;min-width:0">
      <div class="food-name">${esc(e.name)}</div>
      <div class="food-meta">${esc(e.serving)} · ${fmt(e.calories)} kcal · ${round(e.protein, 1)} g protein</div>
    </div>
    <button class="icon-btn" aria-label="Remove ${esc(e.name)}" onclick="deleteFood('${date}','${e.id}')">✕</button>
  </div>`;
}

function recentFoods(limit) {
  const counts = new Map();
  for (let i = 0; i < 21; i++) {
    const key = addDays(dateKey(), -i);
    for (const e of db.diary[key]?.food || []) {
      if (!e.slug) continue;
      const prev = counts.get(e.slug) || { count: 0, grams: e.grams };
      counts.set(e.slug, { count: prev.count + 1, grams: e.grams });
    }
  }
  return [...counts.entries()]
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, limit)
    .map(([slug, info]) => {
      const food = BY_SLUG.get(slug);
      return food ? { ...food, _grams: info.grams } : null;
    })
    .filter(Boolean);
}

/* ---------- favourites ---------- */

function isFavourite(slug) {
  return db.favourites.some((f) => f.slug === slug);
}

function favouriteFoods() {
  return db.favourites.map((f) => BY_SLUG.get(f.slug) || EXTRA.get(f.slug) || f);
}

function toggleFavourite(slug) {
  const food = lookupFood(slug) || db.favourites.find((f) => f.slug === slug);
  if (!food) return;
  if (isFavourite(slug)) {
    db.favourites = db.favourites.filter((f) => f.slug !== slug);
    save();
    toast(`${food.name} removed from favourites`);
  } else {
    db.favourites.unshift({ ...food, savedAt: new Date().toISOString() });
    save();
    toast(`${food.emoji} ${food.name} saved — one tap to log next time`);
  }
  refreshFavouriteUI(slug);
}

function refreshFavouriteUI(slug) {
  const btn = document.getElementById("fav-toggle");
  if (btn) {
    const saved = isFavourite(slug);
    btn.innerHTML = saved ? "★ Favourite — tap to remove" : "☆ Save as favourite";
    btn.setAttribute("aria-label", saved ? "Remove from favourites" : "Save as favourite");
  }
  const holder = document.getElementById("fav-holder");
  if (holder) holder.innerHTML = favouritesSection();
}

function favouritesSection() {
  const favs = favouriteFoods();
  if (!favs.length) return "";
  return `<section class="card card-pad mt16">
    <div class="row between wrap-gap">
      <div>
        <h2 class="h2">Your favourites</h2>
        <p class="small muted">One tap logs your usual serving</p>
      </div>
      <p class="tiny muted">${favs.length} saved</p>
    </div>
    <div class="mt12">
      ${favs.map((f) => {
        const serving = f.servings[0] || { label: "100 g", grams: 100 };
        return `<div class="fav-row">
          <button class="fav-main" onclick="openFood('${f.slug}')">
            <span class="food-emoji">${f.emoji}</span>
            <span style="min-width:0">
              <span class="food-name">${esc(f.name)}</span>
              <span class="food-meta" style="display:block">${esc(serving.label)} · ${fmt((f.per100.calories * serving.grams) / 100)} kcal</span>
            </span>
          </button>
          <button class="btn btn-sm btn-primary" onclick="logFavourite('${f.slug}')" aria-label="Log ${esc(f.name)} to ${MEAL_LABEL[mealForNow()].toLowerCase()}">Log</button>
        </div>`;
      }).join("")}
    </div>
  </section>`;
}

function logFavourite(slug) {
  const food = lookupFood(slug);
  if (!food) return;
  const serving = food.servings[0] || { label: "100 g", grams: 100 };
  addFood(food, serving.grams, 1, serving.label, mealForNow(), dateKey());
  refreshFavouriteUI(slug);
}

/* Log the same meal again today, from a past day. */
function repeatMeal(date, meal) {
  const today = dateKey();
  if (date === today) return toast("Open a past day to repeat a meal.");
  const source = (db.diary[date]?.food || []).filter((e) => e.meal === meal);
  if (!source.length) return toast("That meal has no items to copy.");
  const day = ensureDay(today);
  let added = 0;
  let skipped = 0;
  for (const entry of source) {
    const already = day.food.some(
      (e) => e.meal === meal && e.slug === entry.slug && e.grams === entry.grams && e.serving === entry.serving
    );
    if (already) {
      skipped++;
      continue;
    }
    day.food.push({ ...entry, id: uid(), meal, time: timeKey() });
    added++;
  }
  save();
  if (!added) return toast("Already logged today — nothing copied.");
  toast(`Logged ${added} item${added === 1 ? "" : "s"} in ${MEAL_LABEL[meal].toLowerCase()}${skipped ? ` · skipped ${skipped} already there` : ""}`);
}

function nudges(day, t) {
  const out = [];
  if (!day.food.length) out.push({ title: "Start with your first meal", body: "Log breakfast or scan a photo to see your calories, protein and micronutrients update instantly." });
  if (day.waterMl < t.waterMl * 0.7) out.push({ title: `${((t.waterMl - day.waterMl) / 1000).toFixed(1)} L of water remaining`, body: "Keep a bottle nearby and use the quick-add buttons to track each glass." });
  if (day.macros.protein < t.protein * 0.6 && day.food.length) out.push({ title: "Protein is running low", body: "Add dal, eggs, paneer, curd, tofu or chicken to close the gap." });
  if (!day.sleep) out.push({ title: "No sleep logged", body: "Add last night's bedtime and wake time so your score is complete." });
  if (!day.exerciseMin) out.push({ title: "A short walk counts", body: "15–20 minutes of movement improves your score without any special setup." });
  if (!out.length) out.push({ title: "Nicely balanced day", body: "You've covered the basics — keep portions and hydration steady through the evening." });
  return out.slice(0, 3);
}

function viewDiary() {
  const date = queryGet("date") || dateKey();
  const day = dayState(date);
  const t = computeTargets(db.profile);
  const isToday = date === dateKey();

  const blocks = MEALS.map(([key, label, emoji]) => {
    const entries = day.food.filter((e) => e.meal === key);
    const kcal = entries.reduce((s, e) => s + e.calories, 0);
    return `<div class="meal-block">
      <div class="meal-head">
        <span class="h3">${emoji} ${label}</span>
        <span class="small muted">${fmt(kcal)} kcal</span>
      </div>
      ${entries.length ? entries.map((e) => entryRow(e, date)).join("") : `<p class="small muted mt8">Nothing logged</p>`}
      <div class="pill-row mt8">
        <button class="btn btn-sm" onclick="openFoodPicker('${key}','${date}')">+ Add to ${label.toLowerCase()}</button>
        ${entries.length && !isToday ? `<button class="btn btn-sm" onclick="repeatMeal('${date}','${key}')">↺ Log again today</button>` : ""}
      </div>
    </div>`;
  }).join("");

  const microKeys = Object.keys(MICRO_META);
  const micros = microKeys.filter((k) => (day.micros[k] || 0) > 0).sort((a, b) => microPercent(b, day.micros[b]) - microPercent(a, day.micros[a]));

  return `
  <section class="mt16">
    <p class="eyebrow">Food diary</p>
    <h1 class="h1 mt8">Your day, meal by meal</h1>
    <p class="muted mt8">Log what you ate, revisit your usual meals, and see how the day adds up against your targets.</p>
  </section>

  <section class="card card-pad mt24">
    <div class="row between wrap-gap">
      <div class="row">
        <input type="date" aria-label="Pick a date" value="${date}" max="${dateKey()}" onchange="location.hash='#/diary?date=' + this.value" style="width:auto" />
        <button class="btn btn-sm" onclick="location.hash='#/diary'">Today</button>
      </div>
      <a class="btn btn-primary btn-sm" href="#/food">Add food</a>
    </div>
    <p class="small muted mt12">${prettyDate(date)}${isToday ? " · Today" : ""}</p>
    <div class="grid g4 mt16">
      <div><div class="stat-label">Calories</div><div class="h3 mt8">${fmt(day.macros.calories)} / ${fmt(t.calories)}</div></div>
      <div><div class="stat-label">Protein</div><div class="h3 mt8">${fmt(day.macros.protein)} / ${fmt(t.protein)} g</div></div>
      <div><div class="stat-label">Carbs</div><div class="h3 mt8">${fmt(day.macros.carbohydrates)} g</div></div>
      <div><div class="stat-label">Fat</div><div class="h3 mt8">${fmt(day.macros.fat)} g</div></div>
    </div>
  </section>

  <section class="card card-pad mt16">
    ${blocks}
  </section>

  <section class="grid g2 mt24">
    <div class="card card-pad">
      <h2 class="h2">Micronutrients</h2>
      <p class="small muted">% of adult daily value from today's food</p>
      ${micros.length ? `<div class="stack mt16">
        ${micros.map((k) => {
          const pct = microPercent(k, day.micros[k]);
          return `<div>
            <div class="row between small"><span>${MICRO_META[k].label}</span><span class="muted">${pct}%</span></div>
            ${progress(pct, 100)}
          </div>`;
        }).join("")}
      </div>` : `<p class="small muted mt16">Log food to see vitamins and minerals.</p>`}
    </div>
    <div class="card card-pad">
      <h2 class="h2">Water, movement &amp; sleep</h2>
      <div class="stack mt16">
        <div class="row between"><span>💧 Water</span><span class="small">${(day.waterMl / 1000).toFixed(2)} L of ${(t.waterMl / 1000).toFixed(1)} L</span></div>
        ${progress(day.waterMl, t.waterMl, "water")}
        <div class="row between"><span>🏃 Movement</span><span class="small">${fmt(day.exerciseMin)} min · ${fmt(day.steps)} steps</span></div>
        ${progress(day.exerciseMin, 30, "exercise")}
        <div class="row between"><span>😴 Sleep</span><span class="small">${day.sleep ? durationLabel(day.sleep.durationMin) : "not logged"}</span></div>
        ${progress(day.sleep ? day.sleep.durationMin : 0, t.sleepMin, "sleep")}
      </div>
      <div class="pill-row mt16">
        <a class="chip" href="#/water">Water</a>
        <a class="chip" href="#/exercise">Exercise</a>
        <a class="chip" href="#/sleep">Sleep</a>
      </div>
    </div>
  </section>

  <p class="tiny muted mt24 center">Nutrition values are reference estimates per 100 g/100 ml, not laboratory measurements.</p>`;
}

function viewFood() {
  const cats = ["All", ...new Set(CATALOG.map((f) => f.category))];
  const activeCat = queryGet("cat") || "All";
  const sort = queryGet("sort") || "relevance";
  const q = queryGet("q") || "";
  let list = CATALOG.filter((f) => (activeCat === "All" ? true : f.category === activeCat));
  if (q) {
    const needle = q.toLowerCase();
    list = list.filter((f) => `${f.name} ${f.description} ${f.category} ${f.tags.join(" ")}`.toLowerCase().includes(needle));
  }
  if (sort === "rating") list = [...list].sort((a, b) => foodRating(b).score - foodRating(a).score);
  if (sort === "kcal") list = [...list].sort((a, b) => a.per100.calories - b.per100.calories);

  return `
  <section class="mt16">
    <p class="eyebrow">Nutrition database</p>
    <h1 class="h1 mt8">Food search</h1>
    <p class="muted mt8">Look up any food in the reference catalog, see what it does for your goals, and log a portion in seconds.</p>
  </section>

  <section class="mt24">
    <input class="search" id="food-search" type="search" placeholder="Search 80 reference foods or millions of products worldwide…" value="${esc(q)}" oninput="searchFoods(this.value)" />
    <div class="pill-row mt16">
      ${cats.map((c) => `<button class="chip ${c === activeCat ? "active" : ""}" onclick="setCat('${esc(c)}')">${esc(c)}</button>`).join("")}
    </div>
    <div class="pill-row mt12">
      ${[["relevance", "Relevance"], ["rating", "Rating"], ["kcal", "Low kcal"]].map(([k, label]) => `<button class="chip ${sort === k ? "active" : ""}" onclick="setSort('${k}')">${label}</button>`).join("")}
    </div>
  </section>

  <div id="fav-holder">${favouritesSection()}</div>

  <section class="card card-pad mt16">
    <div class="row between">
      <p class="small muted"><strong id="food-count">${list.length}</strong> foods</p>
      <p class="tiny muted">Ratings are nutritional estimates, not medical grades.</p>
    </div>
    <div class="food-list mt16" id="food-list">
      ${list.map((f) => foodCard(f)).join("")}
    </div>
  </section>

  <section class="card card-pad mt16" id="worldwide-section" style="display:none">
    <div class="row between wrap-gap">
      <h2 class="h2">Worldwide foods</h2>
      <p class="tiny muted">Open Food Facts</p>
    </div>
    <div class="food-list mt16" id="worldwide-list" style="grid-template-columns:1fr"></div>
    <p class="tiny muted mt12" id="worldwide-note"></p>
  </section>

  <p class="tiny muted mt24 center">Reference averages per 100 g/100 ml from USDA &amp; IFCT-style tables; worldwide results come from Open Food Facts contributors. Actual values vary with recipe, brand and portion.</p>`;
}

function foodCard(f) {
  const rating = foodRating(f);
  const highlights = foodHighlights(f).slice(0, 2);
  const serving = f.servings[0];
  return `<button class="food-card" onclick="openFood('${f.slug}')">
    <span class="food-emoji">${f.emoji}</span>
    <span style="flex:1;min-width:0;text-align:left">
      <span class="food-name">${esc(f.name)}</span>
      <span class="food-meta" style="display:block">${esc(serving.label)} · ${fmt((f.per100.calories * serving.grams) / 100)} kcal</span>
      <span class="pill-row mt8">${highlights.map((h) => `<span class="tag ${/High in protein|fiber|Low in/.test(h) ? "good" : /sugar|sodium|saturated/.test(h) ? "warn" : ""}">${h}</span>`).join("")}</span>
    </span>
    <span style="text-align:right;flex:0 0 auto">
      <span class="stars">${"★".repeat(rating.stars)}${"☆".repeat(5 - rating.stars)}</span>
      <span class="tiny muted" style="display:block">${rating.label}</span>
    </span>
  </button>`;
}

function viewHistory() {
  const range = num(queryGet("range"), 7) === 30 ? 30 : 7;
  const rows = lastDays(range).reverse();
  const t = computeTargets(db.profile);
  const logged = rows.filter((r) => r.food.length);
  const avgCalories = logged.length ? logged.reduce((s, r) => s + r.macros.calories, 0) / logged.length : 0;
  const chartRows = [...lastDays(range)].map((d) => ({
    label: parseKey(d.key).toLocaleDateString(undefined, { weekday: "short" }),
    calories: Math.round(d.macros.calories),
    key: d.key,
  }));

  return `
  <section class="mt16">
    <p class="eyebrow">History &amp; insights</p>
    <h1 class="h1 mt8">Your trends</h1>
    <p class="muted mt8">See how your nutrition, water, movement and sleep change over days and weeks — and what stays consistent.</p>
  </section>

  <section class="card card-pad mt24">
    <div class="row between wrap-gap">
      <div class="pill-row">
        <button class="chip ${range === 7 ? "active" : ""}" onclick="location.hash='#/history?range=7'">Last 7 days</button>
        <button class="chip ${range === 30 ? "active" : ""}" onclick="location.hash='#/history?range=30'">Last 30 days</button>
      </div>
      <p class="small muted">${logged.length} day${logged.length === 1 ? "" : "s"} logged</p>
    </div>
    <div class="grid g4 mt16">
      <div><div class="stat-label">Avg calories</div><div class="h3 mt8">${fmt(avgCalories)}</div></div>
      <div><div class="stat-label">Avg protein</div><div class="h3 mt8">${fmt(logged.length ? logged.reduce((s, r) => s + r.macros.protein, 0) / logged.length : 0)} g</div></div>
      <div><div class="stat-label">Avg water</div><div class="h3 mt8">${((logged.length ? logged.reduce((s, r) => s + r.waterMl, 0) / logged.length : 0) / 1000).toFixed(2)} L</div></div>
      <div><div class="stat-label">Avg sleep</div><div class="h3 mt8">${(() => { const withSleep = logged.filter((r) => r.sleep); return withSleep.length ? durationLabel(withSleep.reduce((s, r) => s + r.sleep.durationMin, 0) / withSleep.length) : "—"; })()}</div></div>
    </div>
    <div class="mt24">${bars(chartRows, "calories", t.calories)}</div>
  </section>

  <section class="card card-pad mt16">
    <h2 class="h2">Food history</h2>
    <p class="small muted">Daily totals against your targets</p>
    <div class="scroll-x mt16">
      <table>
        <thead><tr><th>Date</th><th>Calories</th><th>Protein</th><th>Carbs</th><th>Fat</th><th>Water</th><th>Exercise</th><th>Sleep</th><th>Score</th></tr></thead>
        <tbody>
          ${rows.map((r) => {
            const s = healthScore(r, t);
            return `<tr>
              <td>${shortDate(r.key)}</td>
              <td>${r.macros.calories ? fmt(r.macros.calories) : "—"}</td>
              <td>${r.macros.calories ? round(r.macros.protein, 0) + " g" : "—"}</td>
              <td>${r.macros.calories ? round(r.macros.carbohydrates, 0) + " g" : "—"}</td>
              <td>${r.macros.calories ? round(r.macros.fat, 0) + " g" : "—"}</td>
              <td>${r.waterMl ? (r.waterMl / 1000).toFixed(2) + " L" : "—"}</td>
              <td>${r.exerciseMin ? fmt(r.exerciseMin) + " min" : "—"}</td>
              <td>${r.sleep ? durationLabel(r.sleep.durationMin) : "—"}</td>
              <td>${r.food.length || r.waterMl || r.sleep ? s.score : "—"}</td>
            </tr>`;
          }).join("")}
        </tbody>
      </table>
    </div>
  </section>`;
}

function viewPlan() {
  const plans = [...db.plans].sort((a, b) => a.date.localeCompare(b.date));
  const upcoming = plans.filter((p) => p.date >= dateKey());
  const past = plans.filter((p) => p.date < dateKey());

  return `
  <section class="mt16">
    <p class="eyebrow">Planning</p>
    <h1 class="h1 mt8">Health plan</h1>
    <p class="muted mt8">Sketch out tomorrow or the next few weeks: meals, movement, water and wind-down times.</p>
  </section>

  <section class="card card-pad mt24">
    <h2 class="h2">Plan a day</h2>
    <div class="field-row mt16">
      <div><label class="field" for="plan-date">Date</label><input id="plan-date" type="date" value="${addDays(dateKey(), 1)}" min="${dateKey()}" /></div>
      <div><label class="field" for="plan-water">Water goal (ml)</label><input id="plan-water" type="number" min="500" max="5000" step="50" value="${computeTargets(db.profile).waterMl}" /></div>
    </div>
    <div class="mt12"><label class="field" for="plan-breakfast">Breakfast</label><input id="plan-breakfast" placeholder="e.g. Oats with banana and curd" /></div>
    <div class="grid g2 mt12">
      <div><label class="field" for="plan-lunch">Lunch</label><input id="plan-lunch" placeholder="e.g. Dal, rice and salad" /></div>
      <div><label class="field" for="plan-dinner">Dinner</label><input id="plan-dinner" placeholder="e.g. Paneer bhurji and roti" /></div>
    </div>
    <div class="field-row mt12">
      <div><label class="field" for="plan-snacks">Snacks</label><input id="plan-snacks" placeholder="Fruit, nuts, chaas" /></div>
      <div><label class="field" for="plan-exercise">Movement</label><input id="plan-exercise" placeholder="e.g. 30 min brisk walk" /></div>
    </div>
    <div class="field-row mt12">
      <div><label class="field" for="plan-sleep-start">Bedtime</label><input id="plan-sleep-start" type="time" value="${db.profile.sleepTime}" /></div>
      <div><label class="field" for="plan-sleep-end">Wake time</label><input id="plan-sleep-end" type="time" value="${db.profile.wakeTime}" /></div>
    </div>
    <div class="mt12"><label class="field" for="plan-goals">Goals for the day</label><input id="plan-goals" placeholder="e.g. Hit protein, walk after lunch" /></div>
    <button class="btn btn-primary mt16" onclick="savePlan()">Save plan</button>
  </section>

  <section class="card card-pad mt24">
    <h2 class="h2">Upcoming plans</h2>
    <p class="small muted">${upcoming.length ? `${upcoming.length} scheduled` : "Nothing planned yet"}</p>
    ${upcoming.length ? upcoming.map(planCard).join("") : `<p class="small muted mt16">Plan tomorrow's meals, a walk and your bedtime so the day has a shape.</p>`}
  </section>

  ${past.length ? `<section class="card card-pad mt16">
    <h2 class="h2">Earlier plans</h2>
    ${past.slice(-5).reverse().map(planCard).join("")}
  </section>` : ""}`;
}

function planCard(p) {
  return `<div class="list-row" style="align-items:flex-start">
    <div style="flex:1">
      <p class="h3">${prettyDate(p.date)}</p>
      <p class="small muted mt8">${[p.meals.breakfast && "🌅 " + esc(p.meals.breakfast), p.meals.lunch && "☀️ " + esc(p.meals.lunch), p.meals.dinner && "🌙 " + esc(p.meals.dinner), p.meals.snacks && "🥜 " + esc(p.meals.snacks)].filter(Boolean).join(" · ") || "No meals noted"}</p>
      <p class="tiny muted mt8">${[p.exercise && "🏃 " + esc(p.exercise), p.waterMl && "💧 " + (p.waterMl / 1000).toFixed(1) + " L", p.sleepStart && "😴 " + p.sleepStart + "–" + p.sleepEnd, p.goals && "🎯 " + esc(p.goals)].filter(Boolean).join(" · ")}</p>
    </div>
    <button class="icon-btn" aria-label="Delete plan" onclick="deletePlan('${p.id}')">✕</button>
  </div>`;
}

function viewAssistant() {
  const day = dayState(dateKey());
  const t = computeTargets(db.profile);
  const suggestions = ["How can I increase my protein intake?", "What should I eat for dinner?", "What am I missing in my diet today?", "How much water should I drink?"];

  return `
  <section class="mt16">
    <p class="eyebrow">Your health assistant</p>
    <h1 class="h1 mt8">Ask about your day</h1>
    <p class="muted mt8">Answers use your logged food, water, movement and sleep. General wellness guidance only — not medical advice.</p>
  </section>

  <section class="card card-pad mt24">
    <div class="row between">
      <div><h2 class="h2">Built-in analysis</h2><p class="small muted">Running on your logged data in this browser</p></div>
      <button class="btn btn-sm" onclick="clearChat()">Clear</button>
    </div>
    <div class="honest mt16">This static version runs entirely in your browser, so replies come from a built-in nutrition engine — not a cloud AI model. Your data never leaves this device.</div>

    <div class="stack mt16" id="chat-log">
      ${db.chat.length ? db.chat.map(chatBubble).join("") : `<div class="empty"><div class="big">💬</div><p class="h3">Ask your first question</p><p class="small muted mt8">Try one of the prompts below to see how your day is shaping up.</p></div>`}
    </div>

    <form class="mt16" onsubmit="sendChat(event)">
      <label class="field" for="chat-input">Your question</label>
      <textarea id="chat-input" placeholder="e.g. What should I eat for dinner?" maxlength="1000"></textarea>
      <div class="row between mt8">
        <span class="tiny muted">Enter sends · Shift + Enter adds a line</span>
        <button class="btn btn-primary btn-sm" type="submit">Send</button>
      </div>
    </form>
  </section>

  <section class="grid g2 mt24">
    <div class="card card-pad">
      <h2 class="h2">Try asking</h2>
      <div class="stack mt16">
        ${suggestions.map((s) => `<button class="chip" style="text-align:left" onclick="askSuggestion('${esc(s)}')">${esc(s)}</button>`).join("")}
      </div>
    </div>
    <div class="card card-pad">
      <h2 class="h2">What I can see</h2>
      <p class="small muted">Data used to answer</p>
      <div class="stack mt16">
        <div class="row between small"><span>Calories today</span><span>${fmt(day.macros.calories)} / ${fmt(t.calories)}</span></div>
        <div class="row between small"><span>Protein</span><span>${fmt(day.macros.protein)} / ${fmt(t.protein)} g</span></div>
        <div class="row between small"><span>Water</span><span>${(day.waterMl / 1000).toFixed(2)} / ${(t.waterMl / 1000).toFixed(2)} L</span></div>
        <div class="row between small"><span>Exercise</span><span>${fmt(day.exerciseMin)} min</span></div>
        <div class="row between small"><span>Sleep</span><span>${day.sleep ? durationLabel(day.sleep.durationMin) : "—"}</span></div>
      </div>
      <p class="tiny muted mt16">I use only what you log here. I don't have access to medical records or devices.</p>
    </div>
  </section>`;
}

function chatBubble(m) {
  const mine = m.role === "user";
  return `<div style="align-self:${mine ? "flex-end" : "flex-start"};max-width:92%">
    <div style="background:${mine ? "var(--brand)" : "#f6faf8"};color:${mine ? "#fff" : "var(--ink)"};border:1px solid ${mine ? "transparent" : "var(--line)"};border-radius:16px;padding:12px 14px;white-space:pre-wrap;font-size:14px">${esc(m.content)}</div>
  </div>`;
}

function viewScan() {
  return `
  <section class="mt16">
    <p class="eyebrow">Food scanner</p>
    <h1 class="h1 mt8">Scan your meal</h1>
    <p class="muted mt8">Choose a photo and the food-recognition model runs right here in your browser — nothing is uploaded. Review the suggestion, then pick the exact food to log.</p>
  </section>

  <section class="grid g2 mt24">
    <div class="card card-pad">
      <h2 class="h2">Photo</h2>
      <p class="small muted">Open the camera to take a photo, or pick one you already have</p>
      <div class="photo-drop mt16" id="photo-drop">
        <p class="h3">📷 No photo selected</p>
        <p class="small mt8">JPG, PNG or WebP · stays on this device</p>
        ${photoPickerHTML(false)}
        <p class="tiny muted mt8">The camera opens on a phone or tablet that has one. On a computer, both buttons open your files.</p>
      </div>
      <div class="mt16" id="scan-actions" style="display:none">
        <button class="btn btn-primary btn-block" id="scan-run" onclick="recognisePhoto()">Recognise food</button>
        <p class="tiny muted mt8" id="scan-status"></p>
      </div>
      <div class="mt16" id="scan-results"></div>
    </div>

    <div class="card card-pad">
      <h2 class="h2">Or search any food</h2>
      <p class="small muted">80 reference foods plus the Open Food Facts product database.</p>
      <input class="search mt12" type="search" placeholder="Search foods and products worldwide…" oninput="scanSearch(this.value)" />
      <div class="food-list mt12" id="scan-list" style="grid-template-columns:1fr;max-height:300px;overflow:auto">
        ${CATALOG.slice(0, 8).map((f) => foodCard(f)).join("")}
      </div>
      <div class="mt12" id="scan-worldwide" style="display:none">
        <p class="tiny muted" id="scan-worldwide-note"></p>
        <div class="food-list mt8" id="scan-worldwide-list" style="grid-template-columns:1fr;max-height:300px;overflow:auto"></div>
      </div>
    </div>
  </section>

  <p class="tiny muted mt24 center">The on-device model recognises 101 common dishes and cannot measure portions or ingredients. Its suggestions are a starting point you always review and correct — not a measurement or medical advice.</p>`;
}

function viewWater() {
  const date = dateKey();
  const day = dayState(date);
  const t = computeTargets(db.profile);
  const rows = lastDays(14).map((d) => ({ label: shortDate(d.key).split(" ")[1], waterMl: Math.round(d.waterMl), key: d.key }));

  return `
  <section class="mt16">
    <p class="eyebrow">Hydration</p>
    <h1 class="h1 mt8">Water</h1>
    <p class="muted mt8">Small, frequent glasses beat one big bottle at the end of the day.</p>
  </section>

  <section class="card card-pad mt24">
    <div class="row between wrap-gap">
      <div>
        <p class="stat-label">Today</p>
        <p class="stat-value mt8">${(day.waterMl / 1000).toFixed(2)} L</p>
        <p class="small muted">of ${(t.waterMl / 1000).toFixed(2)} L goal</p>
      </div>
      ${ring(t.waterMl ? (day.waterMl / t.waterMl) * 100 : 0, "#2ba3dc", `${Math.round((day.waterMl / t.waterMl) * 100)}%`, "of goal")}
    </div>
    <div class="pill-row mt16">
      <button class="btn" onclick="quickWater(250)">+250 ml</button>
      <button class="btn" onclick="quickWater(500)">+500 ml</button>
      <button class="btn" onclick="quickWater(750)">+750 ml</button>
      <button class="btn" onclick="customWater()">Custom</button>
      <button class="btn btn-danger btn-sm" onclick="removeLastWater()">Undo last</button>
    </div>
    <div class="mt16">${progress(day.waterMl, t.waterMl, "water")}</div>
    <p class="small muted mt8">${day.water.length} ${day.water.length === 1 ? "glass" : "glasses"} logged today</p>
  </section>

  <section class="card card-pad mt24">
    <h2 class="h2">Last 14 days</h2>
    <div class="mt16">${bars(rows, "waterMl", t.waterMl, "water")}</div>
  </section>

  <section class="card card-pad mt16">
    <h2 class="h2">Daily goal</h2>
    <div class="row mt12" style="gap:10px;flex-wrap:wrap">
      <input id="water-goal" type="number" min="1000" max="5000" step="50" value="${db.profile.waterGoalMl}" style="max-width:180px" />
      <button class="btn btn-sm" onclick="saveWaterGoal()">Save goal</button>
    </div>
    <p class="tiny muted mt12">Suggested from your weight and activity: ${(suggestedWaterMl(db.profile) / 1000).toFixed(2)} L.</p>
  </section>`;
}

function viewSleep() {
  const date = queryGet("date") || dateKey();
  const day = dayState(date);
  const existing = day.sleep;
  const recent = lastDays(7).filter((d) => d.sleep);
  const avg = recent.length ? recent.reduce((s, d) => s + d.sleep.durationMin, 0) / recent.length : 0;
  const t = computeTargets(db.profile);

  return `
  <section class="mt16">
    <p class="eyebrow">Rest &amp; recovery</p>
    <h1 class="h1 mt8">Sleep</h1>
    <p class="muted mt8">Log bedtime and wake time — Nourish never reads your device's sleep data automatically.</p>
  </section>

  <section class="grid g3 mt24">
    <div class="card card-pad"><div class="stat-label">Last night</div><div class="stat-value mt8">${existing ? durationLabel(existing.durationMin) : "—"}</div><p class="small muted">${existing ? "Quality " + existing.quality + "/5" : "Not logged"}</p></div>
    <div class="card card-pad"><div class="stat-label">7-day average</div><div class="stat-value mt8">${avg ? durationLabel(avg) : "—"}</div><p class="small muted">${recent.length} night${recent.length === 1 ? "" : "s"} logged</p></div>
    <div class="card card-pad"><div class="stat-label">Target</div><div class="stat-value mt8">${durationLabel(t.sleepMin)}</div><p class="small muted">from your routine</p></div>
  </section>

  <section class="card card-pad mt24">
    <div class="row between wrap-gap">
      <h2 class="h2">${existing ? "Edit sleep" : "Log sleep"}</h2>
      <input type="date" aria-label="Sleep date" value="${date}" max="${dateKey()}" onchange="location.hash='#/sleep?date=' + this.value" style="width:auto" />
    </div>
    <div class="grid g2 mt16">
      <div><label class="field" for="sleep-start">Bedtime</label><input id="sleep-start" type="time" value="${existing ? existing.sleepStart : db.profile.sleepTime}" /></div>
      <div><label class="field" for="sleep-end">Wake time</label><input id="sleep-end" type="time" value="${existing ? existing.sleepEnd : db.profile.wakeTime}" /></div>
    </div>
    <div class="mt12">
      <label class="field" for="sleep-quality">Quality (1–5)</label>
      <select id="sleep-quality">
        ${[5, 4, 3, 2, 1].map((q) => `<option value="${q}" ${existing && existing.quality === q ? "selected" : ""}>${q} — ${["", "Poor", "Restless", "Okay", "Good", "Great"][q]}</option>`).join("")}
      </select>
    </div>
    <div class="pill-row mt16">
      <button class="btn btn-primary" onclick="saveSleep('${date}')">Save sleep</button>
      <button class="btn" onclick="resetSleep('${date}')">Reset to routine</button>
      ${existing ? `<button class="btn btn-danger" onclick="deleteSleep('${date}')">Delete</button>` : ""}
    </div>
    <p class="tiny muted mt12">Duration is calculated across midnight. Shift work and naps aren't modelled.</p>
  </section>

  <section class="card card-pad mt16">
    <h2 class="h2">Recent nights</h2>
    ${recent.length ? recent.slice().reverse().map((d) => `<div class="list-row"><div style="flex:1"><p class="h3">${shortDate(d.key)}</p><p class="small muted">${d.sleep.sleepStart} → ${d.sleep.sleepEnd} · quality ${d.sleep.quality}/5</p></div><span>${durationLabel(d.sleep.durationMin)}</span></div>`).join("") : `<p class="small muted mt12">No nights logged yet.</p>`}
  </section>`;
}

function viewExercise() {
  const date = dateKey();
  const day = dayState(date);
  return `
  <section class="mt16">
    <p class="eyebrow">Movement</p>
    <h1 class="h1 mt8">Exercise</h1>
    <p class="muted mt8">Log sessions and walks manually. Nourish does not read device step data automatically.</p>
  </section>

  <section class="grid g3 mt24">
    <div class="card card-pad"><div class="stat-label">Today</div><div class="stat-value mt8">${fmt(day.exerciseMin)} min</div><p class="small muted">${day.exercise.length} session${day.exercise.length === 1 ? "" : "s"}</p></div>
    <div class="card card-pad"><div class="stat-label">Burned</div><div class="stat-value mt8">~${fmt(day.caloriesBurned)}</div><p class="small muted">kcal (estimate)</p></div>
    <div class="card card-pad"><div class="stat-label">Steps</div><div class="stat-value mt8">${day.steps ? fmt(day.steps) : "—"}</div><p class="small muted">manual entries only</p></div>
  </section>

  <section class="card card-pad mt24">
    <h2 class="h2">Log a session</h2>
    <div class="grid g2 mt16">
      <div><label class="field" for="ex-type">Activity</label>
        <select id="ex-type">${Object.entries(EXERCISES).map(([k, v]) => `<option value="${k}">${v.name}</option>`).join("")}</select>
      </div>
      <div><label class="field" for="ex-duration">Duration (minutes)</label><input id="ex-duration" type="number" min="1" max="600" value="30" /></div>
    </div>
    <div class="grid g2 mt12">
      <div><label class="field" for="ex-intensity">Intensity</label>
        <select id="ex-intensity"><option value="low">Low</option><option value="moderate" selected>Moderate</option><option value="high">High</option></select>
      </div>
      <div><label class="field" for="ex-steps">Steps (optional)</label><input id="ex-steps" type="number" min="0" max="100000" placeholder="e.g. 4000" /></div>
    </div>
    <button class="btn btn-primary mt16" onclick="addExercise()">Add session</button>
    <p class="tiny muted mt12">Calories burned are a rough MET-based estimate, not a measurement.</p>
  </section>

  <section class="card card-pad mt16">
    <h2 class="h2">Today's sessions</h2>
    ${day.exercise.length ? day.exercise.map((e) => `<div class="list-row"><div style="flex:1"><p class="h3">${esc(e.exerciseName)}</p><p class="small muted">${e.durationMin} min · ${e.intensity}${e.steps ? " · " + fmt(e.steps) + " steps" : ""} · ${e.time}</p></div><span class="small">~${fmt(e.caloriesBurned)} kcal</span><button class="icon-btn" aria-label="Delete session" onclick="deleteExercise('${e.id}')">✕</button></div>`).join("") : `<p class="small muted mt12">No sessions logged yet.</p>`}
  </section>`;
}

function viewProfile() {
  const p = db.profile;
  const account = currentAccount();
  const t = computeTargets(p);
  const option = (value, current, label) => `<option value="${value}" ${value === current ? "selected" : ""}>${label}</option>`;
  return `
  <section class="mt16">
    <p class="eyebrow">Personal settings</p>
    <h1 class="h1 mt8">Your profile</h1>
    <p class="muted mt8">These details power calorie, protein and water targets. Update them whenever your routine changes.</p>
  </section>

  <section class="card card-pad mt24">
    <div class="grid g2">
      <div><label class="field" for="profile-name">Name</label><input id="profile-name" value="${esc(p.name)}" maxlength="60" /></div>
      <div><label class="field" for="profile-age">Age</label><input id="profile-age" type="number" min="13" max="100" value="${p.age}" /></div>
    </div>
    <div class="grid g3 mt12">
      <div><label class="field" for="profile-height">Height (cm)</label><input id="profile-height" type="number" min="120" max="230" value="${p.heightCm}" /></div>
      <div><label class="field" for="profile-weight">Weight (kg)</label><input id="profile-weight" type="number" min="30" max="250" step="0.1" value="${p.weightKg}" /></div>
      <div><label class="field" for="profile-target">Target weight (kg)</label><input id="profile-target" type="number" min="30" max="250" step="0.1" value="${p.targetWeightKg}" /></div>
    </div>
    <div class="grid g3 mt12">
      <div><label class="field" for="profile-gender">Gender</label><select id="profile-gender">${option("male", p.gender, "Male")}${option("female", p.gender, "Female")}${option("other", p.gender, "Prefer not to say")}</select></div>
      <div><label class="field" for="profile-activity">Activity level</label><select id="profile-activity">${option("sedentary", p.activityLevel, "Sedentary")}${option("light", p.activityLevel, "Lightly active")}${option("moderate", p.activityLevel, "Moderately active")}${option("active", p.activityLevel, "Very active")}${option("very_active", p.activityLevel, "Athlete")}</select></div>
      <div><label class="field" for="profile-goal">Goal</label><select id="profile-goal">${option("lose", p.fitnessGoal, "Lose weight")}${option("maintain", p.fitnessGoal, "Maintain weight")}${option("gain", p.fitnessGoal, "Gain weight")}${option("muscle", p.fitnessGoal, "Build muscle")}${option("health", p.fitnessGoal, "Improve general health")}${option("fitness", p.fitnessGoal, "Improve fitness")}</select></div>
    </div>
    <div class="grid g3 mt12">
      <div><label class="field" for="profile-diet">Diet preference</label><select id="profile-diet">${option("none", p.dietPreference, "No preference")}${option("vegetarian", p.dietPreference, "Vegetarian")}${option("vegan", p.dietPreference, "Vegan")}${option("eggetarian", p.dietPreference, "Eggetarian")}${option("non_vegetarian", p.dietPreference, "Non-vegetarian")}</select></div>
      <div><label class="field" for="profile-wake">Wake time</label><input id="profile-wake" type="time" value="${p.wakeTime}" /></div>
      <div><label class="field" for="profile-sleep">Sleep time</label><input id="profile-sleep" type="time" value="${p.sleepTime}" /></div>
    </div>
    <div class="row mt16" style="gap:10px;flex-wrap:wrap">
      <button class="btn btn-primary" onclick="saveProfile()">Save changes</button>
      <span class="small muted">Targets update instantly</span>
    </div>
    ${p.completedAt ? "" : `<div class="honest mt16">These are starting values, not your details. Change your age, height and weight, then press Save changes, so your targets fit you.</div>`}
  </section>

  <section class="card card-pad mt24">
    <h2 class="h2">Your targets</h2>
    <p class="small muted">Estimated from your profile — not a prescription</p>
    <div class="grid g4 mt16">
      ${[["Calories", fmt(t.calories) + " kcal"], ["Protein", fmt(t.protein) + " g"], ["Carbs", fmt(t.carbohydrates) + " g"], ["Fat", fmt(t.fat) + " g"], ["Fiber", fmt(t.fiber) + " g"], ["Water", (t.waterMl / 1000).toFixed(2) + " L"], ["Sleep", durationLabel(t.sleepMin)], ["Steps", fmt(t.steps)]].map(([label, value]) => `<div class="card" style="box-shadow:none"><div class="card-pad"><div class="stat-label">${label}</div><div class="h3 mt8">${value}</div></div></div>`).join("")}
    </div>
    <p class="tiny muted mt12">BMR ≈ ${fmt(t.bmr)} kcal · TDEE ≈ ${fmt(t.tdee)} kcal. These are estimates from standard equations.</p>
  </section>

  <section class="card card-pad mt16">
    <h2 class="h2">Account</h2>
    <p class="small muted mt8">Signed in as <strong>${esc(account ? account.email : "")}</strong>${account && account.googleSub ? " with Google" : " with an email and password"}. Your diary, targets and favourites are saved under this account in this browser only.</p>
    <div class="pill-row mt16">
      <button class="btn" onclick="signOut()">Sign out</button>
    </div>
  </section>

  <section class="card card-pad mt16">
    <h2 class="h2">Your data</h2>
    <p class="small muted mt8">This account's data is stored in this browser only. Nothing is uploaded.</p>
    <div class="pill-row mt16">
      <button class="btn" onclick="exportData()">Export JSON</button>
      <button class="btn btn-danger" onclick="resetAll()">Delete this account's data</button>
    </div>
  </section>

  <section class="card card-pad mt16" id="install-card">
    <h2 class="h2">Install the app</h2>
    <p class="small muted mt8">Add Nourish to your home screen. It then opens full screen like a normal app, and your saved foods work without a connection.</p>
    <div class="pill-row mt16"><button class="btn btn-primary" onclick="installApp()">Install Nourish</button></div>
    <p class="tiny muted mt12" id="install-note">${installNote()}</p>
  </section>

  <section class="card card-pad mt16">
    <h2 class="h2">Privacy &amp; medical disclaimer</h2>
    <p class="small muted mt8">Nourish is a personal wellness tool. Nutrition values are reference estimates; calorie burn and health scores are approximations. Nothing here is medical advice, diagnosis or treatment. For anything involving pregnancy, an eating disorder, medication, a medical condition or severe symptoms, speak with a qualified healthcare professional.</p>
  </section>`;
}

/* ---------- install as a mobile app ---------- */

let installPrompt = null;

// Offline support and updates for the installed app. Needs https or a local server.
if ("serviceWorker" in navigator) {
  const canUse = location.protocol === "https:" || ["localhost", "127.0.0.1"].includes(location.hostname);
  if (canUse) {
    window.addEventListener("load", async () => {
      try {
        // updateViaCache: "none" means the browser always checks sw.js itself.
        const reg = await navigator.serviceWorker.register("sw.js", { updateViaCache: "none" });
        reg.update();
      } catch {
        // No offline support. The site still works online.
      }
    });

    // Tell the user when new files have arrived, so old screens are not trusted.
    let hadWorker = Boolean(navigator.serviceWorker.controller);
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (!hadWorker) {
        hadWorker = true;
        return;
      }
      toast("App updated. Reload to see the new version.");
    });
  }
}

window.addEventListener("beforeinstallprompt", (event) => {
  event.preventDefault();
  installPrompt = event;
  const note = document.getElementById("install-note");
  if (note) note.textContent = "Ready to install on this device.";
  refreshInstallBanner();
});

window.addEventListener("appinstalled", () => {
  toast("Nourish is installed.");
  refreshInstallBanner();
});

function isInstalled() {
  return window.matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
}

function installNote() {
  if (isInstalled()) return "Nourish is installed on this device.";
  return "On iPhone or iPad: tap Share, then Add to Home Screen. On Android: open the browser menu, then Install app.";
}

/* Suggest the app on the home page. The user does not have to open settings. */
const INSTALL_HIDE_KEY = "nourish.install.hiddenAt";
const INSTALL_HIDE_DAYS = 30;

function isAppleMobile() {
  return /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
}

function installBannerHidden() {
  if (isInstalled()) return true;
  try {
    const at = Number(localStorage.getItem(INSTALL_HIDE_KEY) || 0);
    return Boolean(at) && Date.now() - at < INSTALL_HIDE_DAYS * 864e5;
  } catch {
    return false;
  }
}

function refreshInstallBanner() {
  const banner = document.getElementById("install-banner");
  if (!banner) return;
  banner.hidden = installBannerHidden();
  if (banner.hidden) return;
  const button = document.getElementById("install-banner-btn");
  if (button) button.textContent = installPrompt ? "Install" : "How to install";
  const text = document.getElementById("install-banner-text");
  if (text) {
    text.textContent = installPrompt
      ? "Add Nourish to your home screen or desktop. It then opens full screen and works without a connection."
      : isAppleMobile()
        ? "On iPhone or iPad: tap Share, then Add to Home Screen."
        : "Add Nourish to your home screen or desktop. Tap below for the steps.";
  }
}

function dismissInstallBanner() {
  try {
    localStorage.setItem(INSTALL_HIDE_KEY, String(Date.now()));
  } catch {
    // Storage may be full or blocked. The banner still hides for this visit.
  }
  const banner = document.getElementById("install-banner");
  if (banner) banner.hidden = true;
  toast(`Install suggestion hidden for ${INSTALL_HIDE_DAYS} days.`);
}

function installApp() {
  if (isInstalled()) {
    toast("Nourish is already installed.");
    return;
  }
  if (installPrompt) {
    installPrompt.prompt();
    installPrompt.userChoice.then((choice) => {
      if (choice.outcome === "accepted") {
        toast("Installing Nourish…");
        const banner = document.getElementById("install-banner");
        if (banner) banner.hidden = true;
      }
      installPrompt = null;
    });
    return;
  }
  openSheet("Install Nourish", `
    <p class="small muted">This browser does not offer a one-tap install. Add the app by hand:</p>
    <div class="list-row mt16"><span>📱</span><div><div class="h3">iPhone or iPad</div><p class="small muted">Open this page in Safari, tap the Share button, then tap “Add to Home Screen”.</p></div></div>
    <div class="list-row"><span>🤖</span><div><div class="h3">Android</div><p class="small muted">Open this page in Chrome, tap the three-dot menu, then tap “Install app” or “Add to Home screen”.</p></div></div>
    <div class="list-row"><span>💻</span><div><div class="h3">Computer</div><p class="small muted">In Chrome or Edge, look for the install icon in the address bar.</p></div></div>
    <p class="honest mt16">Nourish is a web app. It is not in the App Store or Play Store.</p>`);
}

/* ---------- interactions ---------- */

function openSheet(title, body) {
  $("#overlay").innerHTML = `<div class="sheet-backdrop" onclick="if(event.target===this)closeSheet()">
    <div class="sheet" role="dialog" aria-modal="true" aria-label="${esc(title)}">
      <div class="sheet-head"><h2 class="h2">${esc(title)}</h2><button class="close-x" onclick="closeSheet()" aria-label="Close">✕</button></div>
      ${body}
    </div>
  </div>`;
  document.body.style.overflow = "hidden";
}

function closeSheet() {
  $("#overlay").innerHTML = "";
  document.body.style.overflow = "";
}

let pendingMeal = null;
let pendingDate = null;

function openFoodPicker(meal, date) {
  pendingMeal = meal;
  pendingDate = date;
  openSheet("Add to " + MEAL_LABEL[meal], `
    <input class="search" id="picker-search" type="search" placeholder="Search foods and products worldwide…" oninput="pickerSearch(this.value)" />
    ${favouriteFoods().length ? `<p class="tiny muted mt16">Your favourites</p>
      <div class="food-list mt8" style="grid-template-columns:1fr">${favouriteFoods().map(foodCard).join("")}</div>
      <p class="tiny muted mt16">Reference foods</p>` : ""}
    <div class="food-list mt16" id="picker-list" style="grid-template-columns:1fr;max-height:40vh;overflow:auto">
      ${CATALOG.slice(0, 10).map((f) => foodCard(f)).join("")}
    </div>
    <div class="mt16" id="picker-worldwide" style="display:none">
      <p class="tiny muted" id="picker-worldwide-note"></p>
      <div class="food-list mt8" id="picker-worldwide-list" style="grid-template-columns:1fr;max-height:40vh;overflow:auto"></div>
    </div>`);
}

function pickerSearch(value) {
  const needle = value.toLowerCase();
  const list = CATALOG.filter((f) => f.name.toLowerCase().includes(needle)).slice(0, 20);
  $("#picker-list").innerHTML = list.length ? list.map((f) => foodCard(f)).join("") : `<p class="small muted">No reference foods match that search.</p>`;
  debounceWorldwide(value, { list: "picker-worldwide-list", section: "picker-worldwide", note: "picker-worldwide-note" });
}

function scanSearch(value) {
  const needle = value.toLowerCase();
  const list = CATALOG.filter((f) => f.name.toLowerCase().includes(needle)).slice(0, 20);
  $("#scan-list").innerHTML = list.length ? list.map((f) => foodCard(f)).join("") : `<p class="small muted">No reference foods match that search.</p>`;
  debounceWorldwide(value, { list: "scan-worldwide-list", section: "scan-worldwide", note: "scan-worldwide-note" });
}

/* ---------- worldwide food database (Open Food Facts, no key needed) ---------- */

const OFF_ENDPOINT = "https://search.openfoodfacts.org/search";
const OFF_FIELDS = "code,product_name,brands,quantity,serving_size,nutriments,image_front_small_url,allergens_tags";
const WORLD_CACHE = new Map();
const worldTimers = new Map();
const worldSeq = new Map();

function lookupFood(slug) {
  return BY_SLUG.get(slug) || EXTRA.get(slug) || null;
}

function offNumber(value) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

function offServing(text) {
  const m = String(text || "").match(/([\d.]+)\s*(g|gram|grams|ml|millilitre|milliliter|cl)/i);
  if (!m) return null;
  let grams = Number(m[1]);
  if (!(grams >= 5 && grams <= 2000)) return null;
  if (/^cl$/i.test(m[2])) grams *= 10;
  const ml = /ml|liter/i.test(m[2]);
  return { label: `${Math.round(grams)} ${ml ? "ml" : "g"}`, grams: Math.round(grams) };
}

function offToFood(hit) {
  const name = String(hit.product_name || "").trim();
  const code = String(hit.code || "").replace(/\D/g, "");
  if (!name || !code) return null;
  const n = hit.nutriments || {};
  let kcal = offNumber(n["energy-kcal_100g"]);
  if (!kcal) {
    const kj = offNumber(n["energy-kj_100g"]) || offNumber(n.energy_100g);
    if (kj) kcal = kj / 4.184;
  }
  if (!kcal || kcal > 950) return null; // skip incomplete or nonsense rows
  const brands = (Array.isArray(hit.brands) ? hit.brands : String(hit.brands || "").split(","))
    .map((b) => String(b).trim().replace(/^[a-z]{2}:/, ""))
    .filter(Boolean);
  const brand = brands[0] || "";
  const serving = offServing(hit.serving_size);
  const salt = offNumber(n.salt_100g) || offNumber(n.sodium_100g) * 2.5;
  return {
    slug: "off-" + code,
    name: brand ? `${name} — ${brand}` : name,
    category: "Packaged food",
    emoji: "🏷️",
    description: ["Open Food Facts product", hit.quantity, brand].filter(Boolean).join(" · "),
    dietClass: "brand product",
    tags: ["worldwide"],
    per100: {
      calories: Math.round(kcal),
      protein: offNumber(n.proteins_100g),
      carbohydrates: offNumber(n.carbohydrates_100g),
      fat: offNumber(n.fat_100g),
      saturatedFat: offNumber(n["saturated-fat_100g"]),
      fiber: offNumber(n.fiber_100g),
      sugar: offNumber(n.sugars_100g),
      sodium: Math.round(salt * 400),
    },
    micros: {},
    servings: serving && serving.grams !== 100 ? [serving, { label: "100 g", grams: 100 }] : [{ label: "100 g", grams: 100 }],
    allergens: (hit.allergens_tags || []).map((a) => String(a).replace(/^[a-z]{2}:/, "")).slice(0, 5),
    notes: "",
    source: "Open Food Facts",
    remote: true,
  };
}

async function searchWorldwide(query) {
  const q = String(query || "").trim();
  if (q.length < 2) return [];
  const key = q.toLowerCase();
  if (WORLD_CACHE.has(key)) return WORLD_CACHE.get(key);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15000);
  try {
    const url = `${OFF_ENDPOINT}?q=${encodeURIComponent(q)}&page_size=24&fields=${OFF_FIELDS}`;
    const res = await fetch(url, { signal: ctrl.signal });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = await res.json();
    const seen = new Set();
    const foods = [];
    for (const hit of data.hits || []) {
      const food = offToFood(hit);
      if (!food || seen.has(food.slug)) continue;
      seen.add(food.slug);
      foods.push(food);
    }
    WORLD_CACHE.set(key, foods);
    return foods;
  } catch {
    return null; // null = the request failed; [] = nothing matched
  } finally {
    clearTimeout(timer);
  }
}

function debounceWorldwide(query, ids) {
  const key = ids.list;
  clearTimeout(worldTimers.get(key));
  worldTimers.set(key, setTimeout(() => runWorldwide(query, ids), 350));
}

async function runWorldwide(query, ids) {
  const list = document.getElementById(ids.list);
  const section = document.getElementById(ids.section);
  const note = document.getElementById(ids.note);
  if (!list || !section) return;
  const q = String(query || "").trim();
  if (q.length < 2) {
    section.style.display = "none";
    list.innerHTML = "";
    if (note) note.textContent = "";
    return;
  }
  const seq = (worldSeq.get(ids.list) || 0) + 1;
  worldSeq.set(ids.list, seq);
  section.style.display = "";
  list.innerHTML = `<p class="small muted">Searching Open Food Facts for “${esc(q)}”…</p>`;
  if (note) note.textContent = "";
  const foods = await searchWorldwide(q);
  if (worldSeq.get(ids.list) !== seq || !document.getElementById(ids.list)) return;
  if (foods === null) {
    list.innerHTML = `<p class="small muted">Couldn't reach Open Food Facts just now. Check your connection and try again — the reference foods above still work offline.</p>`;
    return;
  }
  foods.forEach((f) => EXTRA.set(f.slug, f));
  list.innerHTML = foods.length
    ? foods.map(foodCard).join("")
    : `<p class="small muted">No packaged products matched “${esc(q)}”. Try a shorter word or the brand name.</p>`;
  if (note) note.textContent = foods.length ? `${foods.length} product${foods.length === 1 ? "" : "s"} from Open Food Facts. Values are per 100 g/100 ml as entered by contributors — check the label.` : "";
}

function openFood(slug) {
  const food = lookupFood(slug);
  if (!food) return;
  const rating = foodRating(food);
  const defaultServing = food.servings[0] || { label: "100 g", grams: 100 };
  const meal = pendingMeal || mealForNow();
  const date = pendingDate || dateKey();
  window._openFood = food.slug;
  openSheet(food.name, `
    <div class="row">
      <div class="food-emoji" style="width:56px;height:56px;font-size:28px">${food.emoji}</div>
      <div><p class="tiny muted">${esc(food.category)} · ${esc(food.dietClass.replace("_", " "))}</p><p class="stars">${"★".repeat(rating.stars)}${"☆".repeat(5 - rating.stars)} <span class="tiny muted">${rating.label} · ${rating.score}/100</span></p></div>
    </div>
    <p class="small muted mt12">${esc(food.description)}</p>
    ${isFavourite(food.slug)
      ? `<button class="btn btn-sm mt12" id="fav-toggle" onclick="toggleFavourite('${food.slug}')" aria-label="Remove from favourites">★ Favourite — tap to remove</button>`
      : `<button class="btn btn-sm mt12" id="fav-toggle" onclick="toggleFavourite('${food.slug}')" aria-label="Save as favourite">☆ Save as favourite</button>`}

    <div class="pill-row mt12">${foodHighlights(food).map((h) => `<span class="tag ${/High in protein|fiber|Low in|Whole|Omega/.test(h) ? "good" : "warn"}">${h}</span>`).join("")}</div>

    <div class="grid g2 mt16">
      <div class="card" style="box-shadow:none"><div class="card-pad"><p class="tiny muted">Per 100 g</p><p class="h3 mt8">${fmt(food.per100.calories)} kcal</p><p class="small muted">${round(food.per100.protein, 1)} P · ${round(food.per100.carbohydrates, 1)} C · ${round(food.per100.fat, 1)} F</p></div></div>
      <div class="card" style="box-shadow:none"><div class="card-pad"><p class="tiny muted">Fiber / sugar / sodium</p><p class="h3 mt8">${round(food.per100.fiber, 1)} g</p><p class="small muted">${round(food.per100.sugar, 1)} g sugar · ${fmt(food.per100.sodium)} mg sodium</p></div></div>
    </div>

    <div class="mt16">
      <p class="h3">Portion</p>
      <div class="pill-row mt8">
        ${food.servings.map((s) => `<button class="chip" onclick="setServing(this, ${s.grams})" data-grams="${s.grams}">${esc(s.label)} · ${fmt((food.per100.calories * s.grams) / 100)} kcal</button>`).join("")}
        <button class="chip" onclick="setServing(this, 100)" data-grams="100">100 g</button>
      </div>
      <div class="field-row mt12">
        <div><label class="field" for="add-grams">Grams</label><input id="add-grams" type="number" min="1" max="2000" value="${defaultServing.grams}" oninput="updatePreview('${food.slug}')" /></div>
        <div><label class="field" for="add-qty">Servings</label><input id="add-qty" type="number" min="0.1" max="20" step="0.1" value="1" oninput="updatePreview('${food.slug}')" /></div>
      </div>
      <div class="field-row mt12">
        <div><label class="field" for="add-meal">Meal</label><select id="add-meal">${MEALS.map(([k, label]) => `<option value="${k}" ${k === meal ? "selected" : ""}>${label}</option>`).join("")}</select></div>
        <div><label class="field" for="add-date">Date</label><input id="add-date" type="date" value="${date}" max="${dateKey()}" /></div>
      </div>
      <div class="honest mt12" id="add-preview">${previewText(food, defaultServing.grams, 1)}</div>
      <button class="btn btn-primary btn-block mt16" onclick="confirmAdd('${food.slug}')">Add to diary</button>
    </div>

    <div class="mt24">
      <p class="h3">Why it's rated this way</p>
      <div class="stack mt8">
        ${foodBenefits(food).map((b) => `<p class="small"><span style="color:var(--brand-dark)">✓</span> ${esc(b)}</p>`).join("")}
        ${foodConcerns(food).map((b) => `<p class="small"><span style="color:#a32a44">!</span> ${esc(b)}</p>`).join("")}
      </div>
      <p class="small muted mt12">${esc(goalFit(food))}</p>
    </div>

    ${alternativesFor(food, 3).length ? `<div class="mt24">
      <p class="h3">Similar options</p>
      <div class="pill-row mt8">${alternativesFor(food, 3).map((a) => `<button class="chip" onclick="openFood('${a.slug}')">${a.emoji} ${esc(a.name)}</button>`).join("")}</div>
    </div>` : ""}

    <p class="tiny muted mt16">${esc(food.source)}. Brand, recipe and cooking method change the real values.</p>
  `);
}

function previewText(food, grams, qty) {
  const totalGrams = grams * qty;
  const { macros } = scaleFood(food, totalGrams);
  return `This portion: <strong>${fmt(macros.calories)} kcal</strong> · ${round(macros.protein, 1)} g protein · ${round(macros.carbohydrates, 1)} g carbs · ${round(macros.fat, 1)} g fat · ${fmt(totalGrams)} g total`;
}

function updatePreview(slug) {
  const food = lookupFood(slug);
  const grams = num($("#add-grams").value, 100);
  const qty = num($("#add-qty").value, 1);
  $("#add-preview").innerHTML = previewText(food, grams, qty);
}

function setServing(btn, grams) {
  $("#add-grams").value = grams;
  if (window._openFood) updatePreview(window._openFood);
}

function confirmAdd(slug) {
  const food = lookupFood(slug);
  if (!food) return;
  const grams = clamp(num($("#add-grams").value, 100), 1, 2000);
  const qty = clamp(num($("#add-qty").value, 1), 0.1, 20);
  const meal = $("#add-meal").value;
  const date = $("#add-date").value || dateKey();
  const servingLabel = food.servings.find((s) => s.grams === grams)?.label || `${grams} g`;
  addFood(food, grams * qty, qty, qty === 1 ? servingLabel : `${qty} × ${servingLabel}`, meal, date);
  pendingMeal = null;
  pendingDate = null;
  closeSheet();
  if (location.hash.startsWith("#/diary")) render();
  if (location.hash.startsWith("#/dashboard") || location.hash === "" ) render();
}

function mealForNow() {
  const h = new Date().getHours();
  if (h < 10) return "breakfast";
  if (h < 12) return "morning_snack";
  if (h < 15) return "lunch";
  if (h < 18) return "evening_snack";
  return "dinner";
}

function quickWater(amount) {
  const day = ensureDay(dateKey());
  day.water.push({ id: uid(), amountMl: amount, time: timeKey() });
  save();
  toast(`+${amount} ml water`);
  render();
}

function customWater() {
  openSheet("Add water", `
    <label class="field" for="water-custom">Amount (ml)</label>
    <input id="water-custom" type="number" min="50" max="3000" step="50" value="300" />
    <button class="btn btn-primary btn-block mt16" onclick="(function(){const v=Math.max(50,Math.min(3000,Number(document.getElementById('water-custom').value)||300));closeSheet();quickWater(v);})()">Add water</button>`);
}

function removeLastWater() {
  const day = db.diary[dateKey()];
  if (!day || !day.water.length) return toast("No water logged today");
  day.water.pop();
  save();
  toast("Removed last glass");
  render();
}

function saveWaterGoal() {
  const v = clamp(num($("#water-goal").value, 2550), 1000, 5000);
  db.profile.waterGoalMl = Math.round(v / 50) * 50;
  save();
  toast("Water goal updated");
  render();
}

function saveSleep(date) {
  const start = $("#sleep-start").value || "23:00";
  const end = $("#sleep-end").value || "07:00";
  const quality = clamp(num($("#sleep-quality").value, 3), 1, 5);
  let duration = minutesFromTime(end) - minutesFromTime(start);
  if (duration <= 0) duration += 1440;
  ensureDay(date).sleep = { sleepStart: start, sleepEnd: end, durationMin: duration, quality };
  save();
  toast(`Sleep saved — ${durationLabel(duration)}`);
  render();
}

function resetSleep(date) {
  $("#sleep-start").value = db.profile.sleepTime;
  $("#sleep-end").value = db.profile.wakeTime;
  toast("Routine times loaded — press Save sleep");
}

function deleteSleep(date) {
  if (db.diary[date]) db.diary[date].sleep = null;
  save();
  toast("Sleep entry removed");
  render();
}

function addExercise() {
  const type = $("#ex-type").value;
  const minutes = clamp(num($("#ex-duration").value, 30), 1, 600);
  const intensity = $("#ex-intensity").value;
  const steps = num($("#ex-steps").value, 0);
  const mult = intensity === "low" ? 0.75 : intensity === "high" ? 1.25 : 1;
  const calories = Math.round(((EXERCISES[type]?.met || 4) * mult * 3.5 * db.profile.weightKg) / 200 * minutes);
  ensureDay(dateKey()).exercise.push({
    id: uid(),
    exerciseType: type,
    exerciseName: EXERCISES[type]?.name || "Exercise",
    durationMin: minutes,
    intensity,
    steps: steps || null,
    caloriesBurned: calories,
    time: timeKey(),
  });
  save();
  toast(`Logged ${minutes} min — ~${calories} kcal`);
  render();
}

function deleteExercise(id) {
  const day = db.diary[dateKey()];
  if (!day) return;
  day.exercise = day.exercise.filter((e) => e.id !== id);
  save();
  toast("Session removed");
  render();
}

function deleteFood(date, id) {
  const day = db.diary[date];
  if (!day) return;
  day.food = day.food.filter((e) => e.id !== id);
  save();
  toast("Entry removed");
  render();
}

function savePlan() {
  const date = $("#plan-date").value || addDays(dateKey(), 1);
  const plan = {
    id: uid(),
    date,
    meals: {
      breakfast: $("#plan-breakfast").value.trim(),
      lunch: $("#plan-lunch").value.trim(),
      dinner: $("#plan-dinner").value.trim(),
      snacks: $("#plan-snacks").value.trim(),
    },
    exercise: $("#plan-exercise").value.trim(),
    waterMl: clamp(num($("#plan-water").value, 2500), 500, 5000),
    sleepStart: $("#plan-sleep-start").value,
    sleepEnd: $("#plan-sleep-end").value,
    goals: $("#plan-goals").value.trim(),
  };
  db.plans = db.plans.filter((p) => p.date !== date);
  db.plans.push(plan);
  save();
  toast("Plan saved");
  render();
}

function deletePlan(id) {
  db.plans = db.plans.filter((p) => p.id !== id);
  save();
  toast("Plan removed");
  render();
}

function saveProfile() {
  const p = db.profile;
  p.name = ($("#profile-name").value || "Friend").slice(0, 60);
  p.age = clamp(num($("#profile-age").value, p.age), 13, 100);
  p.heightCm = clamp(num($("#profile-height").value, p.heightCm), 120, 230);
  p.weightKg = clamp(num($("#profile-weight").value, p.weightKg), 30, 250);
  p.targetWeightKg = clamp(num($("#profile-target").value, p.weightKg), 30, 250);
  p.gender = $("#profile-gender").value;
  p.activityLevel = $("#profile-activity").value;
  p.fitnessGoal = $("#profile-goal").value;
  p.dietPreference = $("#profile-diet").value;
  p.wakeTime = $("#profile-wake").value || "07:00";
  p.sleepTime = $("#profile-sleep").value || "23:00";
  p.completedAt = new Date().toISOString();
  save();
  toast("Profile saved");
  render();
}

function exportData() {
  const blob = new Blob([JSON.stringify(db, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `nourish-export-${dateKey()}.json`;
  a.click();
  URL.revokeObjectURL(url);
  toast("Export downloaded");
}

function resetAll() {
  if (!confirm("Delete this account's data from this browser? Your sign-in stays, but the diary, plans, chat and favourites are removed. This cannot be undone.")) return;
  const account = currentAccount();
  db = defaultDB();
  if (account) db.profile.name = account.name;
  db.profile.completedAt = account ? new Date().toISOString() : null;
  save();
  toast("This account's data deleted");
  render();
}

/* ---------- assistant ---------- */

function sendChat(event) {
  event.preventDefault();
  const input = $("#chat-input");
  const message = input.value.trim();
  if (!message) return;
  const answer = answerQuestion(message);
  db.chat.push({ role: "user", content: message, createdAt: new Date().toISOString() });
  db.chat.push({ role: "assistant", content: answer, createdAt: new Date().toISOString(), source: "local" });
  db.chat = db.chat.slice(-40);
  save();
  render();
}

function askSuggestion(question) {
  const answer = answerQuestion(question);
  db.chat.push({ role: "user", content: question, createdAt: new Date().toISOString() });
  db.chat.push({ role: "assistant", content: answer, createdAt: new Date().toISOString(), source: "local" });
  db.chat = db.chat.slice(-40);
  save();
  render();
}

function clearChat() {
  db.chat = [];
  save();
  toast("Conversation cleared");
  render();
}

function answerQuestion(question) {
  const q = question.toLowerCase();
  const day = dayState(dateKey());
  const t = computeTargets(db.profile);
  const m = day.macros;
  const proteinLeft = Math.max(0, t.protein - m.protein);
  const topFoods = [...CATALOG].filter((f) => foodRating(f).score >= 70).sort((a, b) => b.per100.protein - a.per100.protein);

  if (/(protein|muscle)/.test(q)) {
    const picks = topFoods.slice(0, 4).map((f) => `• ${f.emoji} ${f.name} — ${round(f.per100.protein, 0)} g protein per 100 g`).join("\n");
    return `You've logged ${round(m.protein, 0)} g of protein today, which is ${t.protein ? Math.round((m.protein / t.protein) * 100) : 0}% of your ${t.protein} g target.\nThat leaves about ${round(proteinLeft, 0)} g to go.\n\nIdeas that fit your profile:\n${picks}\n\nSpreading protein across meals is usually easier than getting it all at dinner.`;
  }
  if (/(water|hydrat|drink)/.test(q)) {
    return `Your goal is ${(t.waterMl / 1000).toFixed(1)} L today, and you've logged ${(day.waterMl / 1000).toFixed(2)} L.\n\nA practical pattern: one glass on waking, one with each meal, and one between meals. That covers most of the goal without thinking about it.\n\nWater needs rise with heat, exercise and high-sodium meals. Thirst and pale-yellow urine are reasonable everyday guides.`;
  }
  if (/(dinner|what should i eat|meal idea|hungry)/.test(q)) {
    const remaining = Math.max(0, t.calories - m.calories);
    const picks = topFoods.slice(0, 3).map((f) => `• ${f.emoji} ${f.name}`).join("\n");
    return `You have about ${fmt(remaining)} kcal and ${round(proteinLeft, 0)} g protein left in your budget.\n\nA dinner shaped around that:\n• A palm-sized protein (dal, paneer, chicken, fish, eggs or tofu)\n• A fist of vegetables\n• A cupped-hand portion of rice or roti\n\nOptions from the catalog:\n${picks}\n\nKeep it simple — a repeatable dinner beats a perfect one you skip.`;
  }
  if (/(missing|what am i|nutrient|vitamin|micro)/.test(q)) {
    const gaps = Object.entries(MICRO_META).filter(([k]) => (day.micros[k] || 0) < MICRO_META[k].dv * 0.25).slice(0, 4).map(([k, meta]) => meta.label);
    return `Here's where today is light so far (${healthScore(day, t).score}/100 overall):\n\n• Protein: ${round(m.protein, 0)} g of ${t.protein} g\n• Fiber: ${round(m.fiber, 0)} g of ${t.fiber} g\n• Water: ${(day.waterMl / 1000).toFixed(2)} L of ${(t.waterMl / 1000).toFixed(2)} L\n${gaps.length ? `• Micronutrients below 25% DV: ${gaps.join(", ")}\n` : ""}\nFix the easiest one first rather than all of them at once.`;
  }
  if (/(sugar|sweet|craving)/.test(q)) {
    return `You've had ${round(m.sugar, 0)} g of sugar today against a ${t.sugarMax} g guideline.\n\nIf cravings hit, reach for fruit with fiber, curd with a little honey, or a few nuts — they're satisfying without a blood-sugar spike. Keep sweets as an occasional pleasure, not a daily habit.`;
  }
  if (/(sleep|tired|rest)/.test(q)) {
    return day.sleep
      ? `You slept ${durationLabel(day.sleep.durationMin)} at quality ${day.sleep.quality}/5, against a ${durationLabel(t.sleepMin)} target.\n\nA steady bedtime and a dim, screen-light last 30 minutes help more than any supplement. If you're consistently short, move bedtime 15 minutes earlier for a week rather than aiming for a big jump.`
      : `No sleep is logged yet, so I can't compare against your target of ${durationLabel(t.sleepMin)}.\n\nLog last night's bedtime and wake time and I'll tell you how it compares. A consistent wake time is the single most useful anchor.`;
  }
  if (/(exercise|workout|walk|steps|move)/.test(q)) {
    return `You've logged ${fmt(day.exerciseMin)} minutes of movement today (${fmt(day.steps)} steps).\n\nIf that's short of 30 minutes, a brisk 15-minute walk after your next meal closes most of the gap and helps digestion. Strength work 2–3 times a week is the other high-value habit.`;
  }
  if (/(calorie|kcal|deficit|surplus|weight)/.test(q)) {
    const diff = m.calories - t.calories;
    return `You've eaten ${fmt(m.calories)} kcal against a ${fmt(t.calories)} target — ${diff >= 0 ? `${fmt(diff)} over` : `${fmt(-diff)} under`}.\n\nYour estimated maintenance is about ${fmt(t.tdee)} kcal (BMR ≈ ${fmt(t.bmr)}). For ${db.profile.fitnessGoal === "lose" ? "fat loss" : db.profile.fitnessGoal === "gain" || db.profile.fitnessGoal === "muscle" ? "gaining" : "maintenance"}, consistency across the week matters far more than any single day.`;
  }
  return `Here's your day so far:\n\n• Calories: ${fmt(m.calories)} of ${fmt(t.calories)} kcal\n• Protein: ${round(m.protein, 0)} of ${t.protein} g\n• Carbs: ${round(m.carbohydrates, 0)} of ${t.carbohydrates} g\n• Fat: ${round(m.fat, 0)} of ${t.fat} g\n• Water: ${(day.waterMl / 1000).toFixed(2)} of ${(t.waterMl / 1000).toFixed(2)} L\n• Movement: ${fmt(day.exerciseMin)} min\n• Sleep: ${day.sleep ? durationLabel(day.sleep.durationMin) : "not logged"}\n\nAsk me about protein, water, dinner ideas, sugar, sleep or what you might be missing.`;
}

/* ---------- photo preview ---------- */

let scanPhotoFile = null;
let scanPipePromise = null;

const SCAN_MODEL = "onnx-community/swin-finetuned-food101-ONNX";
const SCAN_CATALOG_MATCH = {
  pizza: "pizza",
  french_fries: "french-fries",
  omelette: "omelette",
  sushi: "sushi",
  ice_cream: "ice-cream",
};

// Two ways in: the camera, and files that are already on the device.
function photoPickerHTML(again) {
  return `
    <div class="photo-actions mt16">
      <label class="btn btn-primary btn-block" for="photo-camera">${again ? "Take another photo" : "Take a photo"}</label>
      <input class="photo-input" id="photo-camera" type="file" accept="image/*" capture="environment" onchange="previewPhoto(this)" />
      <label class="btn btn-block mt8" for="photo-gallery">${again ? "Choose another photo" : "Choose from gallery"}</label>
      <input class="photo-input" id="photo-gallery" type="file" accept="image/*" onchange="previewPhoto(this)" />
    </div>`;
}

function previewPhoto(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  scanPhotoFile = file;
  const reader = new FileReader();
  reader.onload = () => {
    $("#photo-drop").innerHTML = `<img src="${reader.result}" alt="Selected meal photo" /><p class="small mt12">${esc(file.name || "Photo selected")} · stays on this device</p>${photoPickerHTML(true)}`;
    const actions = $("#scan-actions");
    if (actions) actions.style.display = "";
    const results = $("#scan-results");
    if (results) results.innerHTML = "";
    const status = $("#scan-status");
    if (status) status.textContent = "";
  };
  reader.readAsDataURL(file);
}

function cleanLabel(label) {
  return String(label || "")
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/^./, (c) => c.toUpperCase());
}

async function loadScanModel(status) {
  if (!scanPipePromise) {
    scanPipePromise = (async () => {
      const mod = await import("https://cdn.jsdelivr.net/npm/@huggingface/transformers@3.7.6");
      mod.env.allowLocalModels = false;
      mod.env.useBrowserCache = true;
      const pipe = await mod.pipeline("image-classification", SCAN_MODEL, {
        dtype: "q8",
        progress_callback: (p) => {
          if (!status) return;
          if (p && p.status === "progress" && Number.isFinite(p.progress)) {
            status.textContent = `Downloading the recognition model (${p.file || "model"}) — ${Math.round(p.progress)}%. One-time download, cached after that.`;
          } else if (p && p.status === "ready") {
            status.textContent = "Model ready. Analysing your photo…";
          }
        },
      });
      return { mod, pipe };
    })();
    scanPipePromise.catch(() => { scanPipePromise = null; });
  }
  return scanPipePromise;
}

async function recognisePhoto() {
  const btn = $("#scan-run");
  const status = $("#scan-status");
  const box = $("#scan-results");
  if (!scanPhotoFile || !box) return;
  if (btn) btn.disabled = true;
  box.innerHTML = "";
  try {
    if (status) status.textContent = "Loading the recognition model…";
    const { mod, pipe } = await loadScanModel(status);
    if (status) status.textContent = "Analysing your photo…";
    const image = await mod.RawImage.fromBlob(scanPhotoFile);
    const predictions = await pipe(image, { top_k: 5 });
    showScanResults(Array.isArray(predictions) ? predictions : [predictions]);
    if (status) status.textContent = "Pick the closest match to see nutrition, then log the portion you actually ate.";
  } catch (err) {
    if (status) status.textContent = "";
    box.innerHTML = `<div class="honest">Recognition couldn't run here: ${esc(String((err && err.message) || err)).slice(0, 220)}. Check your connection, or search for the food on the right.</div>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

function showScanResults(predictions) {
  const box = $("#scan-results");
  if (!box) return;
  if (!predictions.length) {
    box.innerHTML = `<div class="honest">No food recognised in that photo. Try a closer, well-lit shot of the plate — or search for the food on the right.</div>`;
    return;
  }
  box.innerHTML = `<p class="small"><strong>What it might be</strong></p>
    <div class="food-list mt12" style="grid-template-columns:1fr">
      ${predictions.map((p, i) => {
        const label = String(p.label || "");
        const matchSlug = SCAN_CATALOG_MATCH[label];
        const match = matchSlug ? BY_SLUG.get(matchSlug) : null;
        const action = match ? `openFood('${match.slug}')` : `scanLookup('${esc(label)}')`;
        return `<button class="food-card" onclick="${action}">
          <span class="food-emoji">${match ? match.emoji : "🍽️"}</span>
          <span style="flex:1;min-width:0;text-align:left">
            <span class="food-name">${esc(cleanLabel(label))}</span>
            <span class="food-meta" style="display:block">${match ? `Closest reference food · ${esc(match.name)}` : "Tap to find nutrition"}</span>
          </span>
          <span style="text-align:right;flex:0 0 auto"><strong>${Number(p.score || 0) * 100 >= 1 ? Math.round(Number(p.score) * 100) + "%" : (Number(p.score || 0) * 100).toFixed(1) + "%"}</strong>${i === 0 ? `<span class="tiny muted" style="display:block">top match</span>` : ""}</span>
        </button>`;
      }).join("")}
    </div>
    <div class="mt16" id="scan-match"></div>`;
}

function scanLookup(term) {
  const box = $("#scan-match");
  if (!box) return;
  const needle = String(term || "").toLowerCase();
  const words = needle.split(" ").filter((w) => w.length >= 4);
  const local = CATALOG.filter((f) => {
    const hay = `${f.name} ${f.description} ${f.tags.join(" ")}`.toLowerCase();
    return hay.includes(needle) || words.some((w) => hay.includes(w));
  }).slice(0, 4);
  box.innerHTML = `<p class="small"><strong>Nutrition for “${esc(cleanLabel(term))}”</strong></p>
    ${local.length ? `<p class="tiny muted mt12">Reference foods</p><div class="food-list mt8" style="grid-template-columns:1fr">${local.map(foodCard).join("")}</div>` : ""}
    <div class="mt12" id="scan-match-world" style="display:none">
      <p class="tiny muted" id="scan-match-note"></p>
      <div class="food-list mt8" id="scan-match-list" style="grid-template-columns:1fr;max-height:320px;overflow:auto"></div>
    </div>`;
  debounceWorldwide(cleanLabel(term), { list: "scan-match-list", section: "scan-match-world", note: "scan-match-note" });
}

/* ---------- routing ---------- */

function queryGet(key) {
  const hash = location.hash || "";
  const idx = hash.indexOf("?");
  if (idx === -1) return "";
  return new URLSearchParams(hash.slice(idx + 1)).get(key) || "";
}

function searchFoods(value) {
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  if (value) params.set("q", value); else params.delete("q");
  history.replaceState(null, "", "#/food" + (params.toString() ? "?" + params : ""));
  const needle = value.toLowerCase();
  let list = CATALOG.filter((f) => (queryGet("cat") && queryGet("cat") !== "All" ? f.category === queryGet("cat") : true));
  if (needle) list = list.filter((f) => `${f.name} ${f.description} ${f.category} ${f.tags.join(" ")}`.toLowerCase().includes(needle));
  $("#food-count").textContent = list.length;
  $("#food-list").innerHTML = list.length ? list.map(foodCard).join("") : `<p class="small muted">No reference foods match that search${needle ? " — worldwide products are searched below" : ""}.</p>`;
  debounceWorldwide(value, { list: "worldwide-list", section: "worldwide-section", note: "worldwide-note" });
}

function setCat(cat) {
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  if (cat === "All") params.delete("cat"); else params.set("cat", cat);
  location.hash = "#/food" + (params.toString() ? "?" + params : "");
}

function setSort(sort) {
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  params.set("sort", sort);
  location.hash = "#/food?" + params;
}

function route() {
  if (!currentAccount()) {
    renderAuth();
    return;
  }
  const hash = location.hash || "#/dashboard";
  const path = hash.slice(2).split("?")[0] || "dashboard";
  const map = {
    dashboard: viewDashboard,
    diary: viewDiary,
    food: viewFood,
    history: viewHistory,
    plan: viewPlan,
    assistant: viewAssistant,
    scan: viewScan,
    water: viewWater,
    sleep: viewSleep,
    exercise: viewExercise,
    profile: viewProfile,
  };
  const view = map[path] || viewDashboard;
  $("#app").innerHTML = view();
  refreshInstallBanner();
  document.querySelectorAll("[data-nav]").forEach((a) => {
    a.classList.toggle("active", a.getAttribute("data-nav") === path);
  });
  $("#avatar").textContent = (db.profile.name || "U").trim().charAt(0).toUpperCase() || "U";
  document.title = `Nourish — ${path === "dashboard" ? "Home" : path.charAt(0).toUpperCase() + path.slice(1)}`;
  if (path === "food" && queryGet("q")) searchFoods(queryGet("q"));
  window.scrollTo({ top: 0, behavior: "instant" in window ? "instant" : "auto" });
}

function render() {
  route();
}

window.addEventListener("hashchange", () => {
  closeSheet();
  pendingMeal = null;
  pendingDate = null;
  route();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeSheet();
});

/* expose handlers used in inline HTML */
Object.assign(window, {
  openFood, closeSheet, openFoodPicker, pickerSearch, scanSearch, scanLookup, setServing, updatePreview,
  recognisePhoto,
  confirmAdd, quickWater, customWater, removeLastWater, saveWaterGoal, saveSleep, resetSleep,
  deleteSleep, addExercise, deleteExercise, deleteFood, savePlan, deletePlan, saveProfile,
  exportData, resetAll, sendChat, askSuggestion, clearChat, previewPhoto, searchFoods, setCat, setSort,
  installApp, dismissInstallBanner, toggleFavourite, logFavourite, repeatMeal,
  signIn, signUp, signOut, showSignIn, showSignUp, handleGoogleCredential,
});

/* ---------- boot ---------- */

async function boot() {
  removeLegacyData();
  try {
    const res = await fetch("foods.json");
    const data = await res.json();
    CATALOG = data.foods;
    BY_SLUG = new Map(CATALOG.map((f) => [f.slug, f]));
  } catch {
    CATALOG = [];
  }
  const account = currentAccount();
  if (!account) {
    renderAuth("signin");
    return;
  }
  db = load(account.id);
  // Saved foods must open again after a reload, even if the catalog failed.
  for (const f of db.favourites) {
    if (f && f.slug && !BY_SLUG.has(f.slug)) EXTRA.set(f.slug, f);
  }
  if (!location.hash) location.hash = "#/dashboard";
  route();
}

boot();
