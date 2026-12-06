import { apiRequest, downloadDocument } from "../components/api.js";
import { showFeedback } from "../components/feedback.js";
import { icon } from "../components/icons.js";
import { promptForSigningPassword } from "../components/identity-modal.js";
import { createTechnicalView } from "../components/technical-view.js";
import { escapeHtml, fromHtml } from "../components/utils.js";

function formatDate(value) {
  return value ? new Date(value).toLocaleString("pt-BR") : "—";
}

/** Perfil e documentos são consultados no servidor, sem lista fictícia. */
export function renderProfile({ profile, navigate }) {
  const page = fromHtml(`<section class="account-page profile-page">
    <h1>Perfil</h1>
    <div class="profile-header"><span class="avatar">${icon("user", 28)}</span><h2>${escapeHtml(profile.name)}</h2></div>
    <dl class="profile-details"><div><dt>Nome</dt><dd>${escapeHtml(profile.name)}</dd></div><div><dt>E-mail</dt><dd>${escapeHtml(profile.email)}</dd></div></dl>
    <section class="profile-documents" aria-labelledby="signed-documents-title">
      <h2 id="signed-documents-title">Documentos</h2>
      <p class="page-subtitle document-count">Carregando documentos…</p>
      <div class="profile-feedback feedback-slot" aria-live="polite"></div>
      <div class="documents-list"></div>
      <div class="profile-technical-slot"></div>
    </section>
  </section>`);
  const count = page.querySelector(".document-count");
  const list = page.querySelector(".documents-list");
  const feedback = page.querySelector(".profile-feedback");
  const technicalSlot = page.querySelector(".profile-technical-slot");
  let documents = [];

  function renderDocuments() {
    const signed = documents.filter((document) => document.status === "assinado").length;
    count.textContent = `${signed} assinado(s) · ${documents.length - signed} pendente(s)`;
    if (!documents.length) {
      list.innerHTML = `<div class="empty-documents"><p>Você ainda não enviou documentos.</p><a href="#/assinar" data-route="/assinar">Enviar o primeiro</a></div>`;
      list.querySelector("[data-route]").addEventListener("click", (event) => {
        event.preventDefault();
        navigate("/assinar");
      });
      return;
    }
    // IDs e datas são controlados pelo banco; o nome fornecido pelo usuário
    // é escapado antes de entrar no HTML do cartão.
    list.innerHTML = documents.map((document) => `<article class="document-card">
      <div class="document-card-main">
        <span class="file-icon">${icon("file", 25)}</span>
        <div class="document-card-meta"><strong>${escapeHtml(document.filename)}</strong>
          <span>Documento nº ${document.id} · Enviado em ${escapeHtml(formatDate(document.submitted_at))}</span>
          ${document.signature_id ? `<span>Assinatura nº ${document.signature_id} · ${escapeHtml(formatDate(document.signed_at))}</span>` : ""}
        </div>
        <span class="document-badge ${document.status === "assinado" ? "document-badge-signed" : ""}">${document.status === "assinado" ? "Assinado" : "Pendente"}</span>
      </div>
      <div class="document-card-actions">
        ${document.status === "pendente" ? `<button class="primary-button" type="button" data-action="sign" data-id="${document.id}">Assinar</button>` : `<button class="secondary-button" type="button" data-action="verify" data-id="${document.id}">Verificar</button>`}
        <button class="secondary-button" type="button" data-action="download" data-id="${document.id}">${document.status === "assinado" ? "Baixar assinado" : "Baixar original"}</button>
      </div>
    </article>`).join("");
  }

  async function loadDocuments() {
    try {
      const response = await apiRequest("/api/documents");
      documents = response.documents;
      renderDocuments();
    } catch (error) {
      count.textContent = "Documentos indisponíveis";
      showFeedback(feedback, { title: "Falha ao consultar documentos", message: error.message, tone: "error" });
    }
  }

  list.addEventListener("click", async (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button || button.disabled) return;
    const documentId = Number(button.dataset.id);
    const document = documents.find((item) => item.id === documentId);
    if (!document) return;
    const action = button.dataset.action;
    let password = null;
    if (action === "sign") {
      password = await promptForSigningPassword(document.filename);
      if (password === null) return;
    }
    button.disabled = true;
    feedback.replaceChildren();
    technicalSlot.replaceChildren();
    try {
      if (action === "download") {
        const filename = document.status === "assinado"
          ? `${document.filename.replace(/\.pdf$/i, "")}_assinado.pdf` : document.filename;
        await downloadDocument(documentId, filename);
      } else if (action === "verify") {
        const result = await apiRequest(`/api/documents/${documentId}/verify`);
        showFeedback(feedback, {
          title: result.valid ? "Assinatura válida" : "Assinatura inválida",
          message: result.reason,
          tone: result.valid ? "success" : "error",
        });
        const technical = createTechnicalView("validate");
        technical.setData(result.technical);
        technicalSlot.append(technical.element);
      } else if (action === "sign") {
        const result = await apiRequest(`/api/documents/${documentId}/sign`, {
          method: "POST", data: { password },
        });
        showFeedback(feedback, {
          title: "Documento assinado",
          message: `Assinatura nº ${result.signature_id} registrada. O PDF final está disponível para download.`,
          tone: "success",
        });
        const technical = createTechnicalView("sign");
        technical.setData(result.technical);
        technicalSlot.append(technical.element);
        await loadDocuments();
      }
    } catch (error) {
      // A senha incorreta de um documento pendente recebe o mesmo aviso
      // discreto da página Assinar, sem alterar a lista nem sair da conta.
      if (action === "sign" && error.message === "Assinatura não validada") {
        showFeedback(feedback, { title: "Assinatura não validada", tone: "error" });
      } else {
        showFeedback(feedback, { title: "Não foi possível concluir", message: error.message, tone: "error" });
      }
    } finally {
      button.disabled = false;
    }
  });

  loadDocuments();
  return page;
}
