import { icon } from "../components/icons.js";
import { escapeHtml, fromHtml } from "../components/utils.js";

export function renderProfile({ profile }) {
  const page = fromHtml(`<section class="account-page profile-page">
    <h1>Perfil</h1>
    <div class="profile-header"><span class="avatar">${icon("user", 28)}</span><h2>${escapeHtml(profile.name)}</h2></div>
    <dl class="profile-details"><div><dt>Nome</dt><dd>${escapeHtml(profile.name)}</dd></div><div><dt>E-mail</dt><dd>${escapeHtml(profile.email)}</dd></div></dl>
    <section class="profile-documents" aria-labelledby="signed-documents-title">
      <h2 id="signed-documents-title">Documentos assinados</h2>
      <p class="page-subtitle">0 documento(s) assinado(s)</p>
      <div class="empty-documents"><p>Você ainda não assinou nenhum documento.</p><a href="#/assinar" data-route="/assinar">Assinar o primeiro</a></div>
    </section>
  </section>`);
  return page;
}
