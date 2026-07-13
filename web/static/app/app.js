document.addEventListener("click", async (event) => {
  const copy = event.target.closest("[data-copy-target]");
  if (copy) {
    const field = document.querySelector(copy.dataset.copyTarget);
    if (field) {
      await navigator.clipboard.writeText(field.value);
      copy.textContent = "Copied";
    }
  }
  const clear = event.target.closest("[data-clear-target]");
  if (clear) {
    const field = document.querySelector(clear.dataset.clearTarget);
    if (field) field.value = "";
  }
});

document.addEventListener("submit", (event) => {
  const action = event.target.action || "";
  const sensitiveRemoval = /(?:api-tokens\/.+\/revoke|ssh-keys\/.+\/delete|scope-maps\/delete|claim-maps\/delete|origins\/remove)$/.test(action);
  if (sensitiveRemoval && !window.confirm("Confirm this removal. This action is audited and may affect dependent access.")) {
    event.preventDefault();
  }
});
