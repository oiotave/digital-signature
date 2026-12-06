import { fromHtml } from "../components/utils.js";
import { apiRequest, setCsrfToken } from "../components/api.js";
import { showFeedback } from "../components/feedback.js";

/** Cadastro e entrada usam o backend; a senha nunca é guardada no navegador. */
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
    <div class="feedback-slot" aria-live="polite"></div>
  </section></main>`);
  let mode = "login";
  const form = page.querySelector("form");
  const tabs = page.querySelectorAll("[data-mode]");
  const nameField = page.querySelector(".name-field");
  const feedback = page.querySelector(".feedback-slot");
  const submit = form.querySelector("button[type=submit]");

  tabs.forEach((tab) => tab.addEventListener("click", () => {
    mode = tab.dataset.mode;
    feedback.replaceChildren();
    tabs.forEach((item) => item.setAttribute("aria-selected", String(item === tab)));
    page.querySelector("h1").textContent = mode === "register" ? "Crie sua conta" : "Bem-vindo de volta";
    nameField.hidden = mode !== "register";
    nameField.querySelector("input").required = mode === "register";
    form.querySelector("[name=password]").autocomplete = mode === "register" ? "new-password" : "current-password";
    form.querySelector("button[type=submit]").textContent = mode === "register" ? "Criar conta" : "Entrar";
  }));

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const data = new FormData(form);
    const payload = {
      email: String(data.get("email") || "").trim(),
      password: String(data.get("password") || ""),
      ...(mode === "register" ? { name: String(data.get("name") || "").trim() } : {}),
    };
    submit.disabled = true;
    submit.textContent = mode === "register" ? "Criando conta…" : "Entrando…";
    feedback.replaceChildren();
    try {
      const response = await apiRequest(mode === "register" ? "/api/register" : "/api/login", {
        method: "POST", data: payload,
      });
      setCsrfToken(response.csrf_token);
      form.querySelector("[name=password]").value = "";
      onEnter(response.profile);
    } catch (error) {
      showFeedback(feedback, { title: "Não foi possível continuar", message: error.message, tone: "error" });
    } finally {
      submit.disabled = false;
      submit.textContent = mode === "register" ? "Criar conta" : "Entrar";
    }
  });
  return page;
}
