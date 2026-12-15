/* «Вектор» — клиентские улучшения: PoW-капча, подтверждения, вспышки. */
(function () {
  "use strict";

  var encoder = new TextEncoder();

  function toHex(buffer) {
    var bytes = new Uint8Array(buffer);
    var out = "";
    for (var i = 0; i < bytes.length; i += 1) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  async function sha256Hex(text) {
    var digest = await crypto.subtle.digest("SHA-256", encoder.encode(text));
    return toHex(digest);
  }

  async function solvePow(prefix, difficulty) {
    var target = "0".repeat(difficulty);
    for (var nonce = 0; nonce < 5000000; nonce += 1) {
      var hash = await sha256Hex(prefix + ":" + nonce);
      if (hash.indexOf(target) === 0) {
        return String(nonce);
      }
      if (nonce % 400 === 0) {
        await new Promise(function (resolve) { setTimeout(resolve, 0); });
      }
    }
    throw new Error("pow_limit");
  }

  document.querySelectorAll('form[data-pow]').forEach(function (form) {
    var status = form.querySelector("[data-pow-status]");
    var input = form.querySelector('input[name="pow_token"]');
    var button = form.querySelector('button[type="submit"]');

    form.addEventListener("submit", async function (event) {
      if (form.dataset.powReady === "1") {
        return;
      }
      event.preventDefault();
      if (form.dataset.powBusy === "1") {
        return;
      }
      form.dataset.powBusy = "1";
      if (button) {
        button.disabled = true;
      }
      if (status) {
        status.textContent = "Проверяем браузер…";
      }

      try {
        if (!window.crypto || !window.crypto.subtle) {
          throw new Error("no_webcrypto");
        }
        var response = await fetch("/api/pow?action=" + encodeURIComponent(form.dataset.pow), {
          headers: { Accept: "application/json" },
          credentials: "same-origin"
        });
        if (!response.ok) {
          throw new Error("pow_challenge");
        }
        var challenge = await response.json();
        var nonce = await solvePow(challenge.prefix, challenge.difficulty);
        if (!input) {
          input = document.createElement("input");
          input.type = "hidden";
          input.name = "pow_token";
          form.appendChild(input);
        }
        input.value = challenge.token + "." + nonce;
        form.dataset.powReady = "1";
        if (status) {
          status.textContent = "Проверка пройдена, отправляем…";
        }
        if (typeof form.requestSubmit === "function") {
          form.requestSubmit(button || undefined);
        } else {
          form.submit();
        }
      } catch (error) {
        form.dataset.powBusy = "0";
        if (button) {
          button.disabled = false;
        }
        if (status) {
          status.textContent = "Не удалось пройти проверку браузера. Обновите страницу и попробуйте снова.";
        }
      }
    });
  });

  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (form.dataset.confirmed === "1") {
        return;
      }
      if (!window.confirm(form.dataset.confirm)) {
        event.preventDefault();
        return;
      }
      form.dataset.confirmed = "1";
    });
  });

  window.setTimeout(function () {
    document.querySelectorAll(".flash").forEach(function (flash) {
      flash.classList.add("is-hiding");
      window.setTimeout(function () { flash.remove(); }, 450);
    });
  }, 7000);
})();
