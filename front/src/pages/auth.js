import { fromHtml } from "../components/utils.js";

/** Entrada e cadastro são somente formulários de navegação da demonstração. */
export function renderAuth(onEnter) {
  const page = fromHtml(`<main class="auth-page"><section class="auth-panel">
    <div class="auth-tabs" role="tablist" aria-label="Acesso">
      <button type="button" role="tab" aria-selected="true" data-mode="login">Entrar</button>
      <button type="button" role="tab" aria-selected="false" data-mode="register">Cadastrar</button>
    </div>
    <h1>Bem-vindo de volta</h1>
    <form class="auth-form">
      <label class="name-field" hidden>Nome<input name="name" autocomplete="name" /></label>
      <label>E-mail<input name="email" type="email" autocomplete="email" required /></label>
      <label>Senha<input name="password" type="password" autocomplete="current-password" required /></label>
      <button class="primary-button" type="submit">Entrar</button>
    </form>
  </section></main>`);
  let mode = "login";
  const form = page.querySelector("form");
  const tabs = page.querySelectorAll("[data-mode]");
  const nameField = page.querySelector(".name-field");

  tabs.forEach((tab) => tab.addEventListener("click", () => {
    mode = tab.dataset.mode;
    tabs.forEach((item) => item.setAttribute("aria-selected", String(item === tab)));
    page.querySelector("h1").textContent = mode === "register" ? "Crie sua conta" : "Bem-vindo de volta";
    nameField.hidden = mode !== "register";
    nameField.querySelector("input").required = mode === "register";
    form.querySelector("[name=password]").autocomplete = mode === "register" ? "new-password" : "current-password";
    form.querySelector("button[type=submit]").textContent = mode === "register" ? "Criar conta" : "Entrar";
  }));

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const data = new FormData(form);
    const email = String(data.get("email") || "").trim();
    const rawName = String(data.get("name") || "").trim();
    // A senha só aciona a validação nativa do formulário; não é armazenada.
    const name = mode === "register" ? rawName : email.split("@")[0];
    onEnter({ name, email });
  });
  return page;
}
