// =============================================
// Date formatting helpers
// =============================================

/** @brief Render a compact account timestamp while preserving its sortable value. */
function formatAccountTimestamp(seconds, type) {
  if (type !== 'display') {
    return seconds || 0;
  }
  if (!seconds) {
    return '<span class="text-muted">Never</span>';
  }
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) {
    return '<span class="text-muted">Not available</span>';
  }
  // Browser-generated date strings are inserted as text, including the hover detail.
  const time = document.createElement('time');
  time.dateTime = date.toISOString();
  time.title = date.toLocaleString();
  time.append(document.createTextNode(date.toLocaleDateString('en-GB', {
    day: '2-digit', month: 'short', year: 'numeric'
  })));
  const clock = document.createElement('span');
  clock.className = 'd-block text-muted table-time';
  clock.textContent = date.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'});
  time.append(clock);
  return time.outerHTML;
}

/** @brief Format an optional timestamp for an HTML table cell. */
function formatDateHTML(timestampMsOrNull) {
  if (!timestampMsOrNull) {
    return '<span class="text-muted">N/A</span>';
  }
  const d = new Date(timestampMsOrNull);
  if (isNaN(d.getTime())) {
    return '<span class="text-muted">N/A</span>';
  }
  return d.toLocaleDateString('en-GB', {
    day: '2-digit', month: 'short', year: 'numeric',
    hour: '2-digit', minute: '2-digit'
  });
}

/** @brief Format an optional timestamp as plain text. */
function formatDatePlain(timestampMsOrNull) {
  if (!timestampMsOrNull) {
    return 'N/A';
  }
  const d = new Date(timestampMsOrNull);
  if (isNaN(d.getTime())) {
    return 'N/A';
  }
  return d.toLocaleDateString('en-GB', {
    day: '2-digit', month: 'short', year: 'numeric',
    hour: '2-digit', minute: '2-digit'
  });
}

/** @brief Describe a configured duration in readable time units. */
function updatePrettyTime(inputId, outputId) {
  const seconds = parseInt(document.getElementById(inputId).value);
  if (isNaN(seconds) || seconds <= 0) {
    document.getElementById(outputId).textContent = '';
    return;
  }

  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const remainingSeconds = seconds % 60;

  let prettyTime = '';
  if (days > 0) {
    prettyTime += days + (days === 1 ? ' day' : ' days');
  }
  if (hours > 0) {
    prettyTime += (prettyTime ? ', ' : '') + hours + (hours === 1 ? ' hour' : ' hours');
  }
  if (minutes > 0) {
    prettyTime += (prettyTime ? ' and ' : '') + minutes + (minutes === 1 ? ' minute' : ' minutes');
  }
  if (remainingSeconds > 0) {
    prettyTime += (prettyTime ? ' and ' : '') + remainingSeconds + (remainingSeconds === 1 ? ' second' : ' seconds');
  }

  document.getElementById(outputId).textContent = 'Equivalent: ' + prettyTime;
}

// =============================================
// Error handling helpers
// =============================================

/** @brief Explain API failures in plain language while preserving the server's details. */
function commonFunctionError(xhr, status, error) {
  if (xhr.responseJSON && xhr.responseJSON.message) {
    showTextToastError(xhr.responseJSON.message);
  } else if (xhr.status === 0) {
    showTextToastError("Unable to connect. Check your connection and try again.");
  } else {
    showTextToastError("The request could not be completed (HTTP " + xhr.status + "). Please try again.");
  }
}

// =============================================
// Site initialization.
// =============================================

/** @brief Populate the current account name once session initialization completes. */
async function ajaxLoadInfo() {
  const account = await ufad3SessionReady;
  if (account) {
    portalUI.setAccountName(account.displayName);
    await accountImages.refresh();
  }
}
