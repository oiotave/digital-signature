import { icon } from "./icons.js";

/** Cabeçalho comum às páginas internas, sem barra lateral. */
export function createLayout({ route, navigate, logout }, content) {
  const shell = document.createElement("div");
  shell.className = "app-shell";
  shell.innerHTML = `
    <header class="topbar">
      <div class="brand-area">
        <a class="brand" href="#/inicio" data-route="/inicio"><span class="brand-mark">${icon("lock", 19)}</span><span>Assinador Digital</span></a>
      </div>
      <nav class="top-nav" aria-label="Navegação principal">
        <a href="#/inicio" data-route="/inicio" class="${route === "/inicio" ? "active" : ""}">Início</a>
        <a href="#/assinar" data-route="/assinar" class="${route === "/assinar" ? "active" : ""}">Assinar</a>
        <a href="#/validar" data-route="/validar" class="${route === "/validar" ? "active" : ""}">Validar</a>
      </nav>
      <div class="topbar-actions">
        <a class="icon-button profile-link ${route === "/perfil" ? "active" : ""}" href="#/perfil" data-route="/perfil" aria-label="Perfil" title="Perfil" ${route === "/perfil" ? 'aria-current="page"' : ""}>${icon("user", 17)}</a>
        <button class="icon-button logout-button" type="button" aria-label="Sair" title="Sair">${icon("logout", 17)}</button>
      </div>
    </header>
    <main class="main-area"></main>`;
  shell.querySelector(".main-area").append(content);
  shell.querySelector(".logout-button").addEventListener("click", logout);
  shell.querySelectorAll("a[data-route]").forEach((link) => link.addEventListener("click", (event) => {
    event.preventDefault();
    navigate(link.dataset.route);
  }));
  return shell;
}
