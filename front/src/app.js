import { apiRequest, setCsrfToken } from "./components/api.js";
import { createLayout } from "./components/layout.js";
import { renderAuth } from "./pages/auth.js";
import { renderHome } from "./pages/home.js";
import { renderSign } from "./pages/sign.js";
import { renderValidate } from "./pages/validate.js";
import { renderProfile } from "./pages/profile.js";

const titles = {
  "/": "Entrar", "/inicio": "Início", "/assinar": "Assinar",
  "/validar": "Validar", "/perfil": "Perfil",
};

/** A identidade vem do cookie HttpOnly verificado pelo servidor a cada acesso. */
export function startApp(root) {
  let profile = null;
  let ready = false;
  const routes = {
    "/inicio": renderHome, "/assinar": renderSign, "/validar": renderValidate,
    "/perfil": renderProfile,
  };

  function navigate(path) {
    if (path === "/documentos") path = "/perfil";
    const next = titles[path] ? path : "/inicio";
    if (window.location.hash !== `#${next}`) window.location.hash = next;
    else render();
  }

  function setProfile(nextProfile) {
    profile = nextProfile;
    navigate("/inicio");
  }

  async function logout() {
    try {
      await apiRequest("/api/logout", { method: "POST" });
    } catch (error) {
      // Sem confirmação do backend, o cookie ainda pode estar ativo. Não
      // mostramos uma saída concluída que não ocorreu no servidor.
      window.alert(`Não foi possível sair: ${error.message}`);
      return;
    }
    profile = null;
    setCsrfToken(null);
    navigate("/");
  }

  function render() {
    if (!ready) return;
    let path = window.location.hash.slice(1) || "/";
    if (path === "/documentos") { navigate("/perfil"); return; }
    if (!profile && path !== "/") { navigate("/"); return; }
    if (profile && path === "/") { navigate("/inicio"); return; }
    if (!titles[path]) { navigate(profile ? "/inicio" : "/"); return; }
    document.title = `${titles[path]} — Assinador Digital`;
    root.replaceChildren();
    if (!profile) {
      root.append(renderAuth(setProfile));
      return;
    }
    const page = routes[path]({ profile, navigate });
    root.append(createLayout({ route: path, navigate, logout }, page));
  }

  window.addEventListener("hashchange", render);
  window.addEventListener("assinador:session-expired", () => {
    profile = null;
    setCsrfToken(null);
    navigate("/");
  });

  // Recarregar a página não usa sessionStorage: a API confirma o cookie e
  // devolve um token CSRF novo para esta aba. 401 significa sessão ausente.
  root.textContent = "Carregando aplicação…";
  apiRequest("/api/session").then((session) => {
    profile = session.profile;
    setCsrfToken(session.csrf_token);
  }).catch((error) => {
    if (error.status !== 401) {
      // A tela de entrada continua disponível e exibirá o erro de conexão
      // caso alguém tente entrar sem o servidor Python.
      console.warn("Sessão não restaurada:", error.message);
    }
  }).finally(() => {
    ready = true;
    render();
  });
}
