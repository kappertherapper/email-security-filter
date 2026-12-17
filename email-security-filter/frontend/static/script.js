// The webmail page: folders, opening emails, the analysis popup and the test tools.
//
// SAFETY NOTE: emails come from strangers (maybe attackers). That is why we
// always use .textContent (never .innerHTML) to put email text on the page.
// Then a <script> hidden in an email is shown as plain text and never runs.

let allEmails = [];
let currentFolder = "inbox";
let openEmail = null; // the email that is open right now

const FOLDER_NAMES = { inbox: "Inbox", flagged: "Flagged", quarantine: "Quarantine" };
const VERDICT_TEXT = {
  deliver: "Looks safe",
  flag: "Suspicious",
  quarantine: "Dangerous",
};
const AVATAR_COLOURS = ["#1a73e8", "#e8710a", "#188038", "#9334e6", "#d93025", "#12838e"];

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
function makeElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function show(id) { document.getElementById(id).classList.remove("hidden"); }
function hide(id) { document.getElementById(id).classList.add("hidden"); }

// "DHL Express <info@parcel-info.net>" -> "DHL Express"
function senderName(from) {
  const name = from.split("<")[0].replace(/"/g, "").trim();
  return name || from;
}

function makeAvatar(email) {
  const avatar = makeElement("div", "avatar", senderName(email.from)[0].toUpperCase());
  avatar.style.background = AVATAR_COLOURS[email.id % AVATAR_COLOURS.length];
  return avatar;
}

// Did the agent give the answer we expected for this test email?
function agentWasRight(email) {
  return email.label === email.test_label;
}

// Every /api/ call sends the access key. We ask for it once and keep it for this browser tab only.
async function callApi(url, options) {
  for (let attempt = 0; attempt < 2; attempt++) {
    let key = "";
    try { key = sessionStorage.getItem("accessKey") || ""; } catch (error) {}
    const response = await fetch(url, { ...options, headers: { ...(options.headers || {}), "X-Access-Key": key } });
    if (response.status !== 401) return response.json();
    let typed = null;
    try { typed = window.prompt("Access key for SafeMail (ask the person who started the server):"); } catch (error) {}
    if (!typed) break;
    try { sessionStorage.setItem("accessKey", typed); } catch (error) {}
  }
  return { error: "Access key missing or wrong." };
}

function postJson(url, data) {
  return callApi(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data || {}),
  });
}

// ---------------------------------------------------------------------------
// 1. Folders and the email list
// ---------------------------------------------------------------------------
async function loadEmails() {
  const emails = await callApi("/api/emails", {});
  allEmails = Array.isArray(emails) ? emails : [];
  showFolder(currentFolder);
}

function showFolder(folder) {
  currentFolder = folder;
  document.getElementById("folder-title").textContent = FOLDER_NAMES[folder];

  // Sidebar: highlight the open folder and show how many emails each has.
  for (const link of document.querySelectorAll(".folder-link")) {
    const name = link.dataset.folder;
    link.classList.toggle("active", name === folder);
    link.querySelector(".count").textContent = allEmails.filter((e) => e.folder === name).length;
  }

  const list = document.getElementById("email-list");
  list.innerHTML = "";
  const emails = allEmails.filter((e) => e.folder === folder);

  if (emails.length === 0) {
    list.appendChild(makeElement("div", "empty", "No emails in this folder."));
  }

  for (const email of emails) {
    const row = makeElement("div", "email-row");
    row.appendChild(makeAvatar(email));
    row.appendChild(makeElement("span", "row-sender", senderName(email.from)));

    const preview = makeElement("span", "row-preview");
    preview.appendChild(makeElement("b", "", email.subject));
    preview.appendChild(makeElement("span", "small-grey", "  " + email.body.replace(/\n/g, " ")));
    row.appendChild(preview);

    // After analysis: show the score, and ✅/❌ if the agent was right
    if (email.verdict) {
      row.appendChild(makeElement("span", "chip chip-" + email.verdict, email.score + "/10"));
      row.appendChild(makeElement("span", "", agentWasRight(email) ? "✅" : "❌"));
    }

    row.appendChild(makeElement("span", "row-date", email.date));
    row.onclick = () => showEmail(email);
    list.appendChild(row);
  }

  show("list-view");
  hide("email-view");
}

// ---------------------------------------------------------------------------
// 2. One opened email
// ---------------------------------------------------------------------------
function showEmail(email) {
  openEmail = email;
  if (email.id !== chatEmailId) hide("chat-panel"); // the chat belongs to one email

  document.getElementById("email-subject").textContent = email.subject;
  document.getElementById("email-from").textContent = email.from;
  document.getElementById("email-reply-to").textContent = email.reply_to ? "Reply-To: " + email.reply_to : "";
  document.getElementById("email-date").textContent = email.date;
  document.getElementById("email-avatar").replaceWith(Object.assign(makeAvatar(email), { id: "email-avatar" }));

  const body = document.getElementById("email-body");
  body.innerHTML = "";
  body.appendChild(makeElement("p", "body-text", email.body));

  // Links are shown but NOT clickable, so nobody visits a phishing site by accident.
  for (const link of email.links || []) {
    const fakeLink = makeElement("span", "fake-link", link.text);
    fakeLink.title = "Really goes to: " + link.url;
    body.appendChild(fakeLink);
  }
  if ((email.links || []).length > 0) {
    body.appendChild(makeElement("div", "small-grey", "Hover a link to see where it really goes. Links can't be clicked here."));
  }

  hide("list-view");
  show("email-view");
}

// ---------------------------------------------------------------------------
// 3. The analysis popup
// ---------------------------------------------------------------------------
async function analyseOpenEmail() {
  const content = document.getElementById("popup-content");
  content.innerHTML = "";
  content.appendChild(makeElement("div", "loading", "Checking this email... (a few seconds)"));
  show("analysis-popup");

  let data;
  try {
    data = await postJson("/api/analyse/" + openEmail.id);
  } catch (error) {
    content.innerHTML = "";
    content.appendChild(makeElement("div", "error", "Could not reach the server. Is web.py running?"));
    return;
  }

  // Update our copy of the email with the new result
  openEmail.verdict = data.verdict;
  openEmail.folder = data.folder;
  openEmail.score = data.score;
  openEmail.label = data.label;

  content.innerHTML = "";
  content.appendChild(makeVerdictBox(data));
  content.appendChild(makeTestCheck(openEmail));
  if (data.rejected) {
    // The input check stopped this email, so no agent looked at it
    content.appendChild(makeElement("div", "error", data.rejected));
    return;
  }
  content.appendChild(makeSenderLinkCard(data.agents.sender_link));
  content.appendChild(makeContentCard(data.agents.content));
  content.appendChild(makeSteganographyCard(data.agents.steganography));
}

// The big box at the top: the decision + buttons to act on it
function makeVerdictBox(data) {
  const box = makeElement("div", "verdict-box verdict-" + data.verdict);
  box.appendChild(makeElement("div", "verdict-title", VERDICT_TEXT[data.verdict] + "  ·  score " + openEmail.score + "/10"));

  if (data.model_unavailable) {
    box.appendChild(makeElement("p", "", "The AI model was not available, so the agents could not finish. A human should check this email."));
  } else if (Object.values(data.agents).some((agent) => agent.label === "needs_review")) {
    // An AI answer was broken or the AI was down -> that agent gives score 5, never "safe"
    box.appendChild(makeElement("p", "", "One of the AI answers couldn't be used, so to be safe a human should check this email."));
  }

  if (data.verdict === "quarantine") {
    box.appendChild(makeElement("p", "", "This email scored 7 or more, so it was moved to Quarantine automatically."));
  } else if (openEmail.folder === "quarantine") {
    // Analysed again, now with a lower score. Code never takes emails OUT of quarantine by itself.
    box.appendChild(makeElement("p", "", "This email is still in Quarantine from an earlier check. Only you can take it out."));
  } else if (data.verdict === "flag") {
    box.appendChild(makeElement("p", "", "This email looks a bit suspicious. Do you want to flag it?"));
  } else {
    box.appendChild(makeElement("p", "", "Nothing scary found. It can stay in your inbox."));
  }

  // Buttons: the user decides where the email goes (only these three folders exist)
  const buttons = makeElement("div", "verdict-buttons");
  const choices = [
    ["flagged", data.verdict === "flag" ? "Yes, flag it" : "Flag"],
    ["quarantine", "Quarantine"],
    ["inbox", data.verdict === "flag" ? "No, keep in inbox" : "Move to inbox"],
  ];
  for (const [folder, text] of choices) {
    if (folder === openEmail.folder) continue; // no button for the folder it's already in
    const button = makeElement("button", "soft-button", text);
    button.onclick = () => moveOpenEmail(folder, box);
    buttons.appendChild(button);
  }
  box.appendChild(buttons);
  return box;
}

async function moveOpenEmail(folder, box) {
  const request = { folder: folder };
  if (openEmail.folder === "quarantine") {
    // Out of quarantine: ask the user, then get a one-time token from the server
    if (!window.confirm("Take this email out of Quarantine? Only do this if you are sure it is safe.")) return;
    const ticket = await postJson("/api/move-token/" + openEmail.id, { folder: folder });
    request.token = ticket.token;
  }
  const data = await postJson("/api/move/" + openEmail.id, request);
  if (data.error) {
    box.appendChild(makeElement("p", "error", data.error));
    return;
  }
  openEmail.folder = folder;
  box.querySelector(".verdict-buttons").replaceChildren(
    makeElement("b", "", "✔ Moved to " + FOLDER_NAMES[folder])
  );
}

// Small line that tells you if the filter got this test email right
// (deliver = legitimate, flag = spam, quarantine = phishing)
function makeTestCheck(email) {
  const right = agentWasRight(email);
  return makeElement(
    "div",
    "test-check " + (right ? "test-right" : "test-wrong"),
    (right ? "✅ " : "❌ ") + "Test: this email is really '" + email.test_label +
      "', the filter treated it as '" + email.label + "'"
  );
}

// The top of every agent card: name, label, score bar and the AI's reasons
function makeAgentCard(title, result) {
  const card = makeElement("div", "agent-card");

  const header = makeElement("div", "agent-header");
  header.appendChild(makeElement("h3", "", title + "  ·  " + result.score + "/10"));
  header.appendChild(makeElement("span", "label label-" + result.label, result.label.replace("_", " ")));
  card.appendChild(header);

  // Score bar: 0 = safe (green), 10 = dangerous (red)
  const bar = makeElement("div", "score-bar");
  const fill = makeElement("div", "score-fill");
  fill.style.width = result.score * 10 + "%";
  fill.style.background = result.score >= 7 ? "#d93025" : result.score >= 4 ? "#f9ab00" : "#188038";
  bar.appendChild(fill);
  card.appendChild(bar);

  card.appendChild(makeElement("h4", "", "What the AI said"));
  card.appendChild(makeList(result.reasons, "The AI gave no reasons."));
  return card;
}

// Content agent: reads the wording
function makeContentCard(result) {
  const card = makeAgentCard("Content Agent", result);
  if (result.confidence !== undefined) {
    card.appendChild(makeElement("div", "small-grey", "The AI was " + result.confidence + "% sure (turned into a 0-10 risk score)."));
  }
  return card;
}

// Steganography agent: hidden data found by code, explained by the AI
function makeSteganographyCard(result) {
  const card = makeAgentCard("Steganography Agent", result);
  card.appendChild(makeElement("h4", "", "What the code found (no AI)"));
  const findings = (result.findings || []).map((f) => f.where + ": " + f.note + " (" + f.count + "x)");
  card.appendChild(makeList(findings, "No hidden data found", "warning"));
  if (result.location && result.location !== "none") {
    card.appendChild(makeElement("div", "small-grey", "Where: " + result.location));
  }
  return card;
}

// Sender & Link agent: sender and links, checked by code, judged by the AI
function makeSenderLinkCard(result) {
  const facts = result.facts; // what the CODE found
  const card = makeAgentCard("Sender & Link Agent", result);

  card.appendChild(makeElement("h4", "", "What the code found (no AI)"));
  card.appendChild(makeList(facts.warnings, "No warnings", "warning"));

  const table = makeElement("table", "facts-table");
  addRow(table, "Sender domain", facts.sender_domain);
  addRow(table, "Claims to be", facts.claimed_brand || "no known brand");
  if (facts.claimed_brand) {
    addRow(table, "Official domains", facts.brand_official_domains.join(", "));
    addRow(table, "Sender is official?", facts.sender_matches_brand ? "yes" : "no");
  }
  if (facts.sender_lookalike_of) addRow(table, "Looks like", facts.sender_lookalike_of);
  if (facts.known_campaigns.length > 0) addRow(table, "Known campaign", facts.known_campaigns.join(", "));
  if (facts.reply_to_domain) {
    addRow(table, "Reply-To domain", facts.reply_to_domain + (facts.reply_to_differs ? "  (different!)" : ""));
  }
  card.appendChild(table);

  for (const link of facts.links) {
    const linkBox = makeElement("div", "link-box");
    linkBox.appendChild(makeElement("b", "", link.domain));
    if (link.shown_domain_differs) addTag(linkBox, "text says " + link.shown_domain);
    if (link.matches_claimed_brand === false) addTag(linkBox, "not the brand's site");
    if (!link.is_https) addTag(linkBox, "no https");
    if (link.uses_ip_address) addTag(linkBox, "IP address");
    if (link.uses_punycode) addTag(linkBox, "punycode");
    if (link.is_url_shortener) addTag(linkBox, "URL shortener");
    if (link.has_hidden_login_part) addTag(linkBox, "hidden @ trick");
    if (link.suspicious_tld) addTag(linkBox, "suspicious ending");
    if (link.lookalike_of) addTag(linkBox, "looks like " + link.lookalike_of);
    card.appendChild(linkBox);
  }

  return card;
}

function makeList(items, emptyText, className) {
  const list = makeElement("ul", className);
  if (!items || items.length === 0) list.appendChild(makeElement("li", "small-grey", emptyText));
  for (const item of items || []) list.appendChild(makeElement("li", "", item));
  return list;
}

function addRow(table, name, value) {
  const row = makeElement("tr");
  row.appendChild(makeElement("td", "small-grey", name));
  row.appendChild(makeElement("td", "", String(value)));
  table.appendChild(row);
}

function addTag(parent, text) {
  parent.appendChild(makeElement("span", "tag", text));
}

// ---------------------------------------------------------------------------
// 4. Test tools: scan a whole folder, and reset
// ---------------------------------------------------------------------------
async function scanFolder() {
  const emails = allEmails.filter((e) => e.folder === currentFolder);
  const status = document.getElementById("scan-status");
  show("scan-status");
  document.getElementById("scan-button").disabled = true;

  let right = 0;
  for (let i = 0; i < emails.length; i++) {
    status.textContent = "Scanning email " + (i + 1) + " of " + emails.length + "...";
    const data = await postJson("/api/analyse/" + emails[i].id);
    if (data.error) {
      status.textContent = "Stopped: " + data.error;
      document.getElementById("scan-button").disabled = false;
      return;
    }
    if (data.label === emails[i].test_label) right++;
  }

  status.textContent = "Done. The filter got " + right + " of " + emails.length +
    " right. Dangerous ones went to Quarantine. ❌ marks the mistakes.";
  document.getElementById("scan-button").disabled = false;
  await loadEmails();
}

async function resetTest() {
  const data = await postJson("/api/reset");
  if (data.error) {
    window.alert(data.error);
    return;
  }
  hide("scan-status");
  currentFolder = "inbox";
  await loadEmails();
}

// ---------------------------------------------------------------------------
// 5. The chatbot: explains the open email, and may suggest an action that
//    only happens after you click Confirm (the server checks it again).
// ---------------------------------------------------------------------------
let chatEmailId = null; // the email the chat is about
let chatHistory = []; // earlier messages, sent along so follow-up questions work

function addChatBubble(text, className) {
  const messages = document.getElementById("chat-messages");
  const bubble = makeElement("div", className, text);
  messages.appendChild(bubble);
  messages.scrollTop = messages.scrollHeight;
  return bubble;
}

function openChat() {
  if (chatEmailId !== openEmail.id) {
    // A new email: start a fresh conversation about it.
    chatEmailId = openEmail.id;
    chatHistory = [];
    document.getElementById("chat-messages").innerHTML = "";
    addChatBubble("Hi! Ask me why this email got its result. Click Analyse first if you haven't yet.", "chat-bubble");
  }
  show("chat-panel");
  document.getElementById("chat-text").focus();
}

async function sendChat() {
  const input = document.getElementById("chat-text");
  const question = input.value.trim();
  if (!question) return;
  input.value = "";
  const emailId = chatEmailId;

  addChatBubble(question, "chat-bubble chat-user");
  const answer = addChatBubble("Thinking...", "chat-bubble");
  const data = await postJson("/api/chat/" + emailId, { question: question, history: chatHistory });
  answer.textContent = data.answer || data.error;
  if (data.answer) {
    chatHistory.push({ role: "user", content: question }, { role: "assistant", content: data.answer });
    chatHistory = chatHistory.slice(-6);
  }

  if (data.blocked_action) {
    addChatBubble("The assistant suggested '" + data.blocked_action + "'. That is not allowed, so it was blocked.", "chat-note");
  }
  if (data.suggested_action) addConfirmButton(emailId, data.suggested_action);
}

function addConfirmButton(emailId, action) {
  const text = action === "quarantine" ? "Confirm: move to Quarantine" : "Confirm: report as phishing";
  const button = addChatBubble(text, "soft-button chat-confirm");
  button.onclick = async () => {
    button.disabled = true;
    const data = await postJson("/api/confirm/" + emailId, { action: action, confirmed: true });
    if (data.error) {
      addChatBubble(data.error, "chat-note");
      return;
    }
    const email = allEmails.find((e) => e.id === emailId);
    if (email) email.folder = data.folder;
    addChatBubble(action === "quarantine" ? "✔ Moved to Quarantine." : "✔ Reported as phishing.", "chat-note");
  };
}

// ---------------------------------------------------------------------------
// Buttons
// ---------------------------------------------------------------------------
for (const link of document.querySelectorAll(".folder-link")) {
  link.onclick = () => { hide("scan-status"); showFolder(link.dataset.folder); };
}
document.getElementById("scan-button").onclick = scanFolder;
document.getElementById("reset-button").onclick = resetTest;
document.getElementById("back-button").onclick = () => showFolder(currentFolder);
document.getElementById("analyse-button").onclick = analyseOpenEmail;
document.getElementById("close-popup").onclick = () => { hide("analysis-popup"); showFolder(currentFolder); showEmail(openEmail); };
document.getElementById("chat-button").onclick = openChat;
document.getElementById("close-chat").onclick = () => hide("chat-panel");
document.getElementById("chat-send").onclick = sendChat;
document.getElementById("chat-text").onkeydown = (event) => { if (event.key === "Enter") sendChat(); };

loadEmails();
