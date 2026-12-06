import { apiRequest, downloadDocument, fileToBase64 } from "../components/api.js";
import { showFeedback } from "../components/feedback.js";
import { promptForSigningPassword } from "../components/identity-modal.js";
import { createPdfPicker } from "../components/pdf-picker.js";
import { createTechnicalView } from "../components/technical-view.js";
import { fromHtml } from "../components/utils.js";

/** Assinatura imediata e submissão pendente compartilham o PDF selecionado. */
export function renderSign({ navigate }) {
  const page = fromHtml(`<section class="flow-page">
    <h1>Assinar documento</h1>
    <p class="page-subtitle">Anexe um PDF para assinar agora ou guardar para depois.</p>
    <div class="picker-slot"></div>
    <div class="flow-actions">
      <button class="primary-button sign-button" type="button" disabled>Confirmar assinatura</button>
      <button class="secondary-button submit-button" type="button" disabled>Enviar para assinar depois</button>
    </div>
    <div class="feedback-slot" aria-live="polite"></div>
    <div class="technical-slot"></div>
  </section>`);
  const signButton = page.querySelector(".sign-button");
  const submitButton = page.querySelector(".submit-button");
  const feedback = page.querySelector(".feedback-slot");
  const technical = createTechnicalView("sign");
  const picker = createPdfPicker((file) => {
    signButton.disabled = !file;
    submitButton.disabled = !file;
    feedback.replaceChildren();
    technical.clear();
  });
  page.querySelector(".picker-slot").append(picker.element);
  page.querySelector(".technical-slot").append(technical.element);

  function setBusy(busy) {
    signButton.disabled = busy || !picker.getFile();
    submitButton.disabled = busy || !picker.getFile();
    signButton.textContent = busy ? "Processando…" : "Confirmar assinatura";
  }

  /** Baixa a versão assinada da linha criada no PostgreSQL. */
  function addDownload(documentId, filename) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "secondary-button result-action";
    button.textContent = "Baixar PDF assinado";
    button.addEventListener("click", async () => {
      try {
        await downloadDocument(documentId, `${filename.replace(/\.pdf$/i, "")}_assinado.pdf`);
      } catch (error) {
        showFeedback(feedback, { title: "Falha no download", message: error.message, tone: "error" });
      }
    });
    feedback.append(button);
  }

  signButton.addEventListener("click", async () => {
    const file = picker.getFile();
    if (!file) return;
    const password = await promptForSigningPassword(file.name);
    if (password === null) return;
    setBusy(true);
    try {
      const pdfBase64 = await fileToBase64(file);
      const result = await apiRequest("/api/sign", {
        method: "POST", data: { filename: file.name, password, pdf_base64: pdfBase64 },
      });
      picker.clear();
      technical.setData(result.technical);
      showFeedback(feedback, {
        title: "Documento assinado",
        message: `Assinatura nº ${result.signature_id} registrada. O PDF final pode ser validado diretamente, sem informar esse número.`,
        tone: "success",
      });
      addDownload(result.document_id, file.name);
    } catch (error) {
      // O backend usa esta resposta específica para senha incorreta. A
      // mensagem fica na página, mantendo o PDF e a sessão para nova tentativa.
      if (error.message === "Assinatura não validada") {
        showFeedback(feedback, { title: "Assinatura não validada", tone: "error" });
      } else {
        showFeedback(feedback, { title: "Não foi possível assinar", message: error.message, tone: "error" });
      }
    } finally {
      setBusy(false);
    }
  });

  submitButton.addEventListener("click", async () => {
    const file = picker.getFile();
    if (!file) return;
    setBusy(true);
    try {
      const pdfBase64 = await fileToBase64(file);
      const result = await apiRequest("/api/documents", {
        method: "POST", data: { filename: file.name, pdf_base64: pdfBase64 },
      });
      picker.clear();
      showFeedback(feedback, {
        title: "Documento enviado",
        message: `O PDF nº ${result.document.id} está pendente. Você pode assiná-lo na página Perfil.`,
        tone: "success",
      });
      const profileLink = document.createElement("button");
      profileLink.type = "button";
      profileLink.className = "secondary-button result-action";
      profileLink.textContent = "Abrir Perfil";
      profileLink.addEventListener("click", () => navigate("/perfil"));
      feedback.append(profileLink);
    } catch (error) {
      showFeedback(feedback, { title: "Não foi possível enviar", message: error.message, tone: "error" });
    } finally {
      setBusy(false);
    }
  });
  return page;
}
