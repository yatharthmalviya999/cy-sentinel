/**
 * CyberSentinel — Blocked Page Logic
 * Uses chrome.runtime.sendMessage for bypass, then navigates from this page.
 */

document.addEventListener('DOMContentLoaded', () => {
  // ─── Parse URL parameters ──────────────────────────────────────────────
  const params = new URLSearchParams(window.location.search);
  const blockedUrl = params.get('url') || 'Unknown URL';
  const score = params.get('score') || '--';
  let reasons = [];

  try {
    reasons = JSON.parse(params.get('reasons') || '[]');
  } catch (e) {
    reasons = [];
  }

  // ─── Populate page content ─────────────────────────────────────────────
  const urlEl = document.getElementById('blockedUrl');
  const scoreEl = document.getElementById('riskScore');

  if (urlEl) urlEl.textContent = blockedUrl;
  if (scoreEl) scoreEl.textContent = score;

  // ─── Render reasons ────────────────────────────────────────────────────
  if (reasons.length > 0) {
    const reasonsCard = document.getElementById('reasonsCard');
    const reasonsList = document.getElementById('reasonsList');

    if (reasonsCard) reasonsCard.style.display = 'block';

    if (reasonsList) {
      reasons.forEach(reason => {
        const row = document.createElement('div');
        row.className = 'reason-row';

        const bullet = document.createElement('div');
        bullet.className = 'reason-bullet';

        const content = document.createElement('div');
        content.className = 'reason-content';
        content.textContent = reason.text || String(reason);

        row.appendChild(bullet);
        row.appendChild(content);
        reasonsList.appendChild(row);
      });
    }
  }

  // ─── "Go Back to Safety" button ────────────────────────────────────────
  const btnGoBack = document.getElementById('btnGoBack');
  if (btnGoBack) {
    btnGoBack.addEventListener('click', () => {
      chrome.runtime.sendMessage(
        { action: 'goBackSafely' },
        () => {
          if (chrome.runtime.lastError) {
            window.location.href = 'https://www.google.com';
          }
        }
      );
    });
  }

  // ─── "Proceed Anyway" button (two-click confirm) ──────────────────────
  const btnProceed = document.getElementById('btnProceed');
  let confirmState = false;
  let confirmTimer = null;

  if (btnProceed) {
    btnProceed.addEventListener('click', () => {
      if (!blockedUrl || blockedUrl === 'Unknown URL') return;

      // First click: change button to confirm state
      if (!confirmState) {
        confirmState = true;
        btnProceed.textContent = '⚠️ Click again to confirm';
        btnProceed.style.background = 'rgba(239, 68, 68, 0.2)';
        btnProceed.style.borderColor = 'rgba(239, 68, 68, 0.5)';
        btnProceed.style.color = '#EF4444';

        // Reset after 3 seconds if not clicked again
        confirmTimer = setTimeout(() => {
          confirmState = false;
          btnProceed.textContent = 'Proceed Anyway';
          btnProceed.style.background = '';
          btnProceed.style.borderColor = '';
          btnProceed.style.color = '';
        }, 3000);
        return;
      }

      // Second click: actually proceed
      clearTimeout(confirmTimer);
      btnProceed.textContent = 'Redirecting...';
      btnProceed.disabled = true;

      // Tell background to bypass AND navigate (avoids race condition)
      chrome.runtime.sendMessage(
        { action: 'proceedToUrl', url: blockedUrl },
        (response) => {
          if (chrome.runtime.lastError || !response?.ok) {
            // Fallback: try direct navigation
            window.location.href = blockedUrl;
          }
        }
      );

      // Safety fallback: navigate after 1s even if message fails
      setTimeout(() => {
        window.location.href = blockedUrl;
      }, 1000);
    });
  }
});
