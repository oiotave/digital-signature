import { icon } from "../components/icons.js";
import { escapeHtml, fromHtml } from "../components/utils.js";

export function renderProfile({ profile }) {
  return fromHtml(`<section class="account-page profile-page">
    <h1>Perfil</h1>
    <div class="profile-header"><span class="avatar">${icon("user", 28)}</span><h2>${escapeHtml(profile.name)}</h2></div>
    <dl class="profile-details"><div><dt>Nome</dt><dd>${escapeHtml(profile.name)}</dd></div><div><dt>E-mail</dt><dd>${escapeHtml(profile.email)}</dd></div></dl>
  </section>`);
}
