"use strict";

const panel = document.querySelector("#admin-passkey");
const statusMessage = document.querySelector("#admin-passkey-status");
const setupForm = document.querySelector("#admin-passkey-setup");

async function submitPasskeyStep(purpose, step, body) {
  const response = await fetch(`/api/admin/passkey/${purpose}/${step}`, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": panel.dataset.csrf,
    },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    throw new Error(response.status === 401
      ? "Ключ доступа ещё не настроен или недоступен."
      : "Запрос отклонён. Обновите страницу и повторите попытку.");
  }
  return response.json();
}

async function usePasskey(purpose, code = "") {
  if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON
      || !window.PublicKeyCredential.parseRequestOptionsFromJSON
      || !window.PublicKeyCredential.prototype.toJSON) {
    statusMessage.textContent = "Для входа нужен современный браузер с поддержкой ключей доступа.";
    return;
  }
  const controls = panel.querySelectorAll("button, input");
  controls.forEach((element) => { element.disabled = true; });
  statusMessage.textContent = "Подтвердите действие на устройстве.";
  try {
    const options = await submitPasskeyStep(purpose, "options", purpose === "setup" ? { code } : {});
    if (setupForm) setupForm.reset();
    const credential = purpose === "setup"
      ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })
      : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
    await submitPasskeyStep(purpose, "verify", credential.toJSON());
    if (purpose === "setup") {
      setupForm.remove();
      statusMessage.textContent = "Ключ добавлен. Теперь нажмите «Войти по ключу доступа».";
    } else {
      window.location.assign("/admin");
    }
  } catch (error) {
    statusMessage.textContent = error instanceof DOMException
      ? "Подтверждение на устройстве не завершилось. Повторите попытку."
      : error.message;
  } finally {
    controls.forEach((element) => { element.disabled = false; });
  }
}

panel.querySelector('[data-passkey="login"]').addEventListener("click", () => usePasskey("login"));
setupForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  usePasskey("setup", setupForm.querySelector("input").value.trim());
});
