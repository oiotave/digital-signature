import { icon } from "./icons.js";
import { escapeHtml, fromHtml } from "./utils.js";

/** Solicita senha apenas para a assinatura e a descarta ao fechar o diálogo. */
export function promptForSigningPassword(filename) {
  return new Promise((resolve) => {
    const previousFocus = document.activeElement;
    const overlay = fromHtml(`<div class="modal-backdrop"><section class="identity-modal" role="dialog" aria-modal="true" aria-labelledby="modal-title">
      <button class="icon-button modal-close" type="button" aria-label="Fechar">${icon("close", 17)}</button>
      <h2 id="modal-title">Confirme sua identidade</h2>
      <p>Digite sua senha para assinar "${escapeHtml(filename)}".</p>
      <form><label>Senha<input name="password" type="password" autocomplete="current-password" required /></label>
      <div class="modal-actions"><button class="secondary-button cancel" type="button">Cancelar</button><button class="primary-button" type="submit">Assinar</button></div></form>
    </section></div>`);
    const passwordInput = overlay.querySelector("[name=password]");

    function finish(password) {
      // Limpar o campo antes de remover o diálogo evita manter uma referência
      // acidental à senha no DOM após a operação.
      passwordInput.value = "";
      overlay.remove();
      previousFocus?.focus?.();
      resolve(password);
    }

    overlay.querySelector(".cancel").addEventListener("click", () => finish(null));
    overlay.querySelector(".modal-close").addEventListener("click", () => finish(null));
    overlay.addEventListener("click", (event) => { if (event.target === overlay) finish(null); });
    overlay.addEventListener("keydown", (event) => { if (event.key === "Escape") finish(null); });
    overlay.querySelector("form").addEventListener("submit", (event) => {
      event.preventDefault();
      finish(passwordInput.value);
    });
    document.body.append(overlay);
    passwordInput.focus();
  });
}
