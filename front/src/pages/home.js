import { icon } from "../components/icons.js";
import { escapeHtml, fromHtml } from "../components/utils.js";

export function renderHome({ profile, navigate }) {
  const page = fromHtml(`<section class="home-page">
    <p class="eyebrow">OLÁ, ${escapeHtml(profile.name).toLocaleUpperCase("pt-BR")}</p>
    <h1>O que você precisa fazer hoje?</h1>
    <div class="action-grid">
      <a href="#/assinar" class="action-card" data-route="/assinar">${icon("filePen", 31)}<div><h2>Assinar documento</h2><p>Anexe um PDF e confirme sua identidade para assiná-lo.</p></div><span class="card-arrow">${icon("arrow", 19)}</span></a>
      <a href="#/validar" class="action-card action-card-muted" data-route="/validar">${icon("shield", 31)}<div><h2>Validar assinatura</h2><p>Confira se um PDF foi assinado e por quem.</p></div><span class="card-arrow">${icon("arrow", 19)}</span></a>
    </div>
  </section>`);
  page.querySelectorAll("[data-route]").forEach((link) => link.addEventListener("click", (event) => {
    event.preventDefault();
    navigate(link.dataset.route);
  }));
  return page;
}
