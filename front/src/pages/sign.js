import { createPdfPicker } from "../components/pdf-picker.js";
import { icon } from "../components/icons.js";
import { createTechnicalView } from "../components/technical-view.js";
import { escapeHtml, fromHtml } from "../components/utils.js";

/** Reproduz a seleção e o diálogo, sem gerar assinatura criptográfica. */
export function renderSign() {
  const page = fromHtml(`<section class="flow-page">
    <h1>Assinar documento</h1>
    <p class="page-subtitle">Anexe o PDF que deseja assinar.</p>
    <div class="feedback-slot" aria-live="polite"></div>
    <div class="picker-slot"></div>
    <button class="primary-button flow-button" type="button" disabled>Confirmar assinatura</button>
    <div class="technical-slot"></div>
  </section>`);
  const action = page.querySelector(".flow-button");
  const feedback = page.querySelector(".feedback-slot");
  const picker = createPdfPicker((file) => { action.disabled = !file; feedback.replaceChildren(); });
  page.querySelector(".picker-slot").append(picker.element);
  // O painel usa apenas exemplos fixos e permanece independente do PDF escolhido.
  page.querySelector(".technical-slot").append(createTechnicalView("sign"));

  action.addEventListener("click", () => {
    const file = picker.getFile();
    if (!file) return;
    const overlay = fromHtml(`<div class="modal-backdrop"><section class="identity-modal" role="dialog" aria-modal="true" aria-labelledby="modal-title">
      <button class="icon-button modal-close" type="button" aria-label="Fechar">${icon("close", 17)}</button>
      <h2 id="modal-title">Confirme sua identidade</h2>
      <p>Digite seu e-mail e senha para assinar "${escapeHtml(file.name)}".</p>
      <form><label>E-mail<input type="email" autocomplete="email" required /></label><label>Senha<input type="password" autocomplete="current-password" required /></label>
      <div class="modal-actions"><button class="secondary-button cancel" type="button">Cancelar</button><button class="primary-button" type="submit">Assinar</button></div></form>
    </section></div>`);
    const close = () => overlay.remove();
    overlay.querySelector(".cancel").addEventListener("click", close);
    overlay.querySelector(".modal-close").addEventListener("click", close);
    overlay.addEventListener("click", (event) => { if (event.target === overlay) close(); });
    overlay.querySelector("form").addEventListener("submit", (event) => {
      event.preventDefault();
      close();
      picker.clear();
      feedback.innerHTML = `<div class="notice notice-demo" role="status">${icon("info", 22)}<div><strong>Prévia da interface concluída</strong><p>A assinatura digital de "${escapeHtml(file.name)}" ficará disponível após a integração com o backend.</p></div></div>`;
    });
    document.body.append(overlay);
    overlay.querySelector("input").focus();
  });
  return page;
}
