import { createPdfPicker } from "../components/pdf-picker.js";
import { icon } from "../components/icons.js";
import { createTechnicalView } from "../components/technical-view.js";
import { escapeHtml, fromHtml } from "../components/utils.js";

/** A ação informa o limite do protótipo; nunca declara um PDF válido sem RF04. */
export function renderValidate() {
  const page = fromHtml(`<section class="flow-page">
    <h1>Validar assinatura</h1>
    <p class="page-subtitle">Anexe um PDF para conferir sua autenticidade.</p>
    <div class="picker-slot"></div>
    <button class="primary-button flow-button" type="button" disabled>Validar</button>
    <div class="feedback-slot" aria-live="polite"></div>
    <div class="technical-slot"></div>
  </section>`);
  const action = page.querySelector(".flow-button");
  const feedback = page.querySelector(".feedback-slot");
  const picker = createPdfPicker((file) => { action.disabled = !file; feedback.replaceChildren(); });
  page.querySelector(".picker-slot").append(picker.element);
  // Cenários de exemplo não afirmam a validade do arquivo anexado.
  page.querySelector(".technical-slot").append(createTechnicalView("validate"));
  action.addEventListener("click", () => {
    feedback.innerHTML = `<div class="notice notice-demo" role="status">${icon("info", 27)}<div><h2>Validação indisponível nesta prévia</h2><p>"${escapeHtml(picker.getFile().name)}" não foi verificado. A checagem criptográfica será conectada ao backend posteriormente.</p></div></div>`;
  });
  return page;
}
