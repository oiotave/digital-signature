import { icon } from "./icons.js";
import { escapeHtml } from "./utils.js";

/** Mensagens de operações reais, sempre com texto escapado antes do HTML. */
export function showFeedback(container, { title, message, tone = "info" }) {
  const safeTone = ["info", "success", "error"].includes(tone) ? tone : "info";
  // Algumas falhas precisam exibir somente uma frase, sem parágrafo vazio.
  const detail = message ? `<p>${escapeHtml(message)}</p>` : "";
  container.innerHTML = `<div class="notice notice-${safeTone}" role="status">
    ${icon(safeTone === "success" ? "check" : "info", 22)}
    <div><strong>${escapeHtml(title)}</strong>${detail}</div>
  </div>`;
}
