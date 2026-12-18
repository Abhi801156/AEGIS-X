const $ = (id) => document.getElementById(id);

function renderAssessment(item) {
  if (!item || typeof item !== "object") return;
  $("score").innerHTML = `${Number(item.risk_score ?? 0)}<small>/100</small>`;
  const level = String(item.risk_level || "LOW").toUpperCase();
  $("level").textContent = level;
  $("level").className = `pill ${level.toLowerCase()}`;
  $("host").textContent = item.hostname || item.url || "No HTTP/HTTPS page assessed yet.";
  const reasons = Array.isArray(item.reasons) ? item.reasons : [];
  $("reasons").replaceChildren();
  for (const reason of (reasons.length ? reasons : ["No configured heuristic was triggered."])) {
    const li = document.createElement("li");
    li.textContent = reason;
    $("reasons").appendChild(li);
  }
  $("checkedAt").textContent = item.checked_at ? `Checked: ${new Date(item.checked_at).toLocaleString()}` : "";
}

async function setAdBlocking(enabled) {
  const enabledRulesetIds = enabled ? ["basic_ad_tracker_rules"] : [];
  const disableRulesetIds = enabled ? [] : ["basic_ad_tracker_rules"];
  try {
    await chrome.declarativeNetRequest.updateEnabledRulesets({ enabledRulesetIds, disableRulesetIds });
    await chrome.storage.local.set({ adBlockingEnabled: enabled });
    $("adStatus").textContent = enabled
      ? "Enabled: matching domains in the bundled list are blocked."
      : "Disabled: the bundled ad/tracker list is not active.";
  } catch (error) {
    $("adStatus").textContent = `Could not change rules: ${error?.message || error}`;
  }
}

async function init() {
  const state = await chrome.storage.local.get(["latestAssessment", "adBlockingEnabled"]);
  if (state.latestAssessment) renderAssessment(state.latestAssessment);
  $("adBlocking").checked = state.adBlockingEnabled !== false;
  $("adStatus").textContent = $("adBlocking").checked
    ? "Enabled: matching domains in the bundled list are blocked."
    : "Disabled: the bundled ad/tracker list is not active.";

  $("adBlocking").addEventListener("change", (event) => setAdBlocking(event.target.checked));
  $("checkApi").addEventListener("click", () => {
    $("apiStatus").textContent = "Checking local API…";
    chrome.runtime.sendMessage({ type: "AEGIS_GET_API_STATUS" }, (reply) => {
      if (chrome.runtime.lastError) {
        $("apiStatus").textContent = `API check failed: ${chrome.runtime.lastError.message}`;
      } else if (reply?.ok) {
        $("apiStatus").textContent = `Connected · ${reply.data.saved_records ?? 0} browser event records saved.`;
      } else {
        $("apiStatus").textContent = `API unavailable: ${reply?.error || "No response"}`;
      }
    });
  });
}

init().catch((error) => {
  $("host").textContent = `Popup error: ${error?.message || error}`;
});
