import { apiRequest, fileToBase64 } from "../components/api.js";
import { showFeedback } from "../components/feedback.js";
import { createPdfPicker } from "../components/pdf-picker.js";
import { createTechnicalView } from "../components/technical-view.js";
import { fromHtml } from "../components/utils.js";

/** O backend identifica automaticamente o registro pela assinatura no PDF. */
export function renderValidate() {
  const page = fromHtml(`<section class="flow-page">
    <h1>Validar assinatura</h1>
    <p class="page-subtitle">Anexe o PDF assinado para conferir sua autenticidade.</p>
    <div class="picker-slot"></div>
    <button class="primary-button flow-button" type="button" disabled>Validar</button>
    <div class="feedback-slot" aria-live="polite"></div>
    <div class="technical-slot"></div>
  </section>`);
  const action = page.querySelector(".flow-button");
  const feedback = page.querySelector(".feedback-slot");
  const technical = createTechnicalView("validate");
  const picker = createPdfPicker((file) => {
    action.disabled = !file;
    feedback.replaceChildren();
    technical.clear();
  });
  page.querySelector(".picker-slot").append(picker.element);
  page.querySelector(".technical-slot").append(technical.element);

  action.addEventListener("click", async () => {
    const file = picker.getFile();
    if (!file) return;
    action.disabled = true;
    action.textContent = "Validando…";
    try {
      const result = await apiRequest("/api/verify", {
        method: "POST",
        data: { pdf_base64: await fileToBase64(file) },
      });
      showFeedback(feedback, {
        title: result.valid ? "Assinatura válida" : "Assinatura inválida",
        message: result.valid
          ? `${result.reason}. Autor: ${result.author}. Assinatura nº ${result.signature_id}, registrada em ${new Date(result.created_at).toLocaleString("pt-BR")}.`
          : result.reason,
        tone: result.valid ? "success" : "error",
      });
      technical.setData(result.technical);
    } catch (error) {
      technical.clear();
      // Um servidor Python iniciado antes da busca automática continua com o
      // código antigo em memória, mesmo que o navegador já carregue este front.
      // Nesse caso, orientamos a reinicialização em vez de pedir um ID que a
      // interface atual não utiliza.
      const message = error.message === "Informe o ID da assinatura"
        ? "O servidor está desatualizado. Reinicie o processo Python e entre novamente para validar sem ID."
        : error.message;
      showFeedback(feedback, { title: "Falha na validação", message, tone: "error" });
    } finally {
      action.disabled = !picker.getFile();
      action.textContent = "Validar";
    }
  });
  return page;
}
