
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

/** @brief Populate the current account name once session initialization completes. */
async function ajaxLoadInfo() {
  const account = await ufad3SessionReady;
  if (account) {
    portalUI.setAccountName(account.displayName);
    await accountImages.refresh();
  }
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
