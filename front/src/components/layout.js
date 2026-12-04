import { icon } from "./icons.js";

/** Layout comum às cinco páginas internas; a barra lateral começa recolhida. */
export function createLayout({ route, expanded, navigate, logout, toggleSidebar }, content) {
  const shell = document.createElement("div");
  shell.className = `app-shell${expanded ? " sidebar-expanded" : ""}`;
  shell.innerHTML = `
    <header class="topbar">
      <div class="brand-area">
        <button class="icon-button toggle-sidebar" type="button" aria-label="${expanded ? "Recolher" : "Expandir"} barra lateral" title="${expanded ? "Recolher" : "Expandir"} barra lateral">${icon("panel", 17)}</button>
        <a class="brand" href="#/inicio" data-route="/inicio"><span class="brand-mark">${icon("pen", 19)}</span><span>Selo</span></a>
      </div>
      <nav class="top-nav" aria-label="Navegação principal">
        <a href="#/inicio" data-route="/inicio" class="${route === "/inicio" ? "active" : ""}">Início</a>
        <a href="#/assinar" data-route="/assinar" class="${route === "/assinar" ? "active" : ""}">Assinar</a>
        <a href="#/validar" data-route="/validar" class="${route === "/validar" ? "active" : ""}">Validar</a>
      </nav>
      <button class="icon-button logout-button" type="button" aria-label="Sair" title="Sair">${icon("logout", 17)}</button>
    </header>
    <div class="shell-body">
      <aside class="sidebar" aria-label="Conta">
        <a href="#/perfil" data-route="/perfil" class="side-link ${route === "/perfil" ? "active" : ""}" title="Perfil">${icon("user", 17)}<span>Perfil</span></a>
        <a href="#/documentos" data-route="/documentos" class="side-link ${route === "/documentos" ? "active" : ""}" title="Meus documentos">${icon("folder", 17)}<span>Meus documentos</span></a>
      </aside>
      <main class="main-area"></main>
    </div>`;
  shell.querySelector(".main-area").append(content);
  shell.querySelector(".toggle-sidebar").addEventListener("click", toggleSidebar);
  shell.querySelector(".logout-button").addEventListener("click", logout);
  shell.querySelectorAll("a[data-route]").forEach((link) => link.addEventListener("click", (event) => {
    event.preventDefault();
    navigate(link.dataset.route);
  }));
  return shell;
}
