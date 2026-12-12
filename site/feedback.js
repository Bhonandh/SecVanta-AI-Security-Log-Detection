const local = "bhonandhsaikandru2310";
const domain = "gmail.com";

function assembleAddress() {
  return `${local}@${domain}`;
}

document.querySelectorAll('[data-feedback="send"]').forEach(button => {
  button.addEventListener("click", () => {
    const address = assembleAddress();
    window.location.href = `mailto:${address}?subject=SecVanta%20feedback`;
  });
});

document.querySelectorAll('[data-feedback="copy"]').forEach(button => {
  button.addEventListener("click", async () => {
    const status = button.closest("[data-feedback-group]")?.querySelector("[data-feedback-status]");
    try {
      const address = assembleAddress();
      await navigator.clipboard.writeText(address);
      status.textContent = "Copied";
    } catch {
      if (status) status.textContent = "Copy failed";
    }
  });
});
