(function () {
  const BANNER_ID = "scamshield-warning-banner";

  function renderWarningBanner(data) {
    if (document.getElementById(BANNER_ID)) return;

    const banner = document.createElement("div");
    banner.id = BANNER_ID;
    banner.style.cssText = [
      "position: fixed",
      "top: 0",
      "left: 0",
      "right: 0",
      "z-index: 2147483647",
      "background: linear-gradient(90deg, #7f1d1d, #991b1b)",
      "color: #ffffff",
      "font-family: system-ui, -apple-system, sans-serif",
      "padding: 14px 20px",
      "box-shadow: 0 6px 24px rgba(0,0,0,0.45)",
      "border-bottom: 2px solid #fca5a5",
      "display: flex",
      "align-items: center",
      "justify-content: space-between",
      "gap: 16px"
    ].join(";");

    const reasonsHtml = (data.reasons || [])
      .slice(0, 2)
      .map((r) => `<span style="background:rgba(0,0,0,0.28);padding:2px 8px;border-radius:999px;font-size:12px;">${escapeHtml(r)}</span>`)
      .join(" ");

    banner.innerHTML = `
      <div style="display:flex;flex-direction:column;gap:4px;">
        <div style="font-weight:700;font-size:15px;">
          🛡️ ScamShield Warning — ${escapeHtml(data.risk_level)} RISK (${Number(data.risk_score)}/100)
        </div>
        <div style="font-size:13px;color:#fee2e2;">
          ${escapeHtml(data.verdict || "This website shows phishing or scam indicators. Do not enter passwords, OTPs, or UPI/payment details.")}
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:2px;">${reasonsHtml}</div>
      </div>
      <div style="display:flex;gap:8px;flex-shrink:0;">
        <button id="scamshield-leave-btn" style="background:#ffffff;color:#7f1d1d;border:none;border-radius:8px;padding:8px 14px;font-weight:700;cursor:pointer;">
          Go Back Safely
        </button>
        <button id="scamshield-dismiss-btn" style="background:transparent;color:#fecaca;border:1px solid #fca5a5;border-radius:8px;padding:8px 12px;cursor:pointer;">
          Dismiss
        </button>
      </div>
    `;

    document.body.prepend(banner);

    document.getElementById("scamshield-leave-btn")?.addEventListener("click", () => {
      if (window.history.length > 1) window.history.back();
      else window.location.href = "about:blank";
    });
    document.getElementById("scamshield-dismiss-btn")?.addEventListener("click", () => {
      banner.remove();
    });
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === "SCAMSHIELD_WARNING" && message.payload) {
      renderWarningBanner(message.payload);
    }
  });
})();

