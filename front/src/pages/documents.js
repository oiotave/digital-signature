import { fromHtml } from "../components/utils.js";

/** A lista fica vazia até que a futura integração forneça documentos reais. */
export function renderDocuments({ navigate }) {
  const page = fromHtml(`<section class="account-page documents-page">
    <h1>Meus documentos</h1>
    <p class="page-subtitle">0 documento(s) assinado(s)</p>
    <div class="empty-documents"><p>Você ainda não assinou nenhum documento.</p><a href="#/assinar">Assinar o primeiro</a></div>
  </section>`);
  page.querySelector(".empty-documents a").addEventListener("click", (event) => {
    event.preventDefault();
    navigate("/assinar");
  });
  return page;
}
