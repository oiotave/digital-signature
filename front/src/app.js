import { createLayout } from "./components/layout.js";
import { renderAuth } from "./pages/auth.js";
import { renderHome } from "./pages/home.js";
import { renderSign } from "./pages/sign.js";
import { renderValidate } from "./pages/validate.js";
import { renderProfile } from "./pages/profile.js";
import { renderDocuments } from "./pages/documents.js";

const PROFILE_KEY = "selo_front_demo_profile";
const titles = {
  "/": "Entrar", "/inicio": "Início", "/assinar": "Assinar",
  "/validar": "Validar", "/perfil": "Perfil", "/documentos": "Meus documentos",
};

/** Mantém apenas nome e e-mail da demonstração nesta aba, nunca a senha. */
function readProfile() {
  try {
    const value = JSON.parse(sessionStorage.getItem(PROFILE_KEY) || "null");
    return value?.name && value?.email ? value : null;
  } catch {
    return null;
  }
}

export function startApp(root) {
  let profile = readProfile();
  let expanded = false;
  const routes = {
    "/inicio": renderHome, "/assinar": renderSign, "/validar": renderValidate,
    "/perfil": renderProfile, "/documentos": renderDocuments,
  };

  function navigate(path) {
    const next = (routes[path] || path === "/") ? path : "/inicio";
    if (window.location.hash !== `#${next}`) window.location.hash = next;
    else render();
  }

  function setProfile(nextProfile) {
    profile = nextProfile;
    sessionStorage.setItem(PROFILE_KEY, JSON.stringify(nextProfile));
    navigate("/inicio");
  }

  function logout() {
    profile = null;
    sessionStorage.removeItem(PROFILE_KEY);
    navigate("/");
  }

  function render() {
    let path = window.location.hash.slice(1) || "/";
    if (!profile && path !== "/") { navigate("/"); return; }
    if (profile && path === "/") { navigate("/inicio"); return; }
    if (!titles[path]) { navigate(profile ? "/inicio" : "/"); return; }
    document.title = `${titles[path]} — Selo`;
    root.replaceChildren();
    if (!profile) {
      root.append(renderAuth(setProfile));
      return;
    }
    const page = routes[path]({ profile, navigate });
    root.append(createLayout({
      route: path, expanded, navigate, logout,
      toggleSidebar: () => { expanded = !expanded; render(); },
    }, page));
  }

  window.addEventListener("hashchange", render);
  render();
}
