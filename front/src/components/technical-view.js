import { escapeHtml, fromHtml } from "./utils.js";

/** Cada par hexadecimal recebe destaque quando o hash recalculado difere. */
function hashMarkup(hash, comparison) {
  const safeHash = String(hash || "");
  const safeComparison = String(comparison || "");
  if (!safeHash) return "Indisponível";
  return Array.from({ length: Math.ceil(safeHash.length / 2) }, (_, index) => {
    const pair = safeHash.slice(index * 2, index * 2 + 2);
    const changed = Boolean(safeComparison) && pair !== safeComparison.slice(index * 2, index * 2 + 2);
    return `<span class="hash-byte${changed ? " hash-byte-changed" : ""}">${escapeHtml(pair)}</span>`;
  }).join("");
}

function changedByteCount(hash, comparison) {
  if (!hash || !comparison) return null;
  let changed = 0;
  for (let index = 0; index < hash.length; index += 2) {
    if (hash.slice(index, index + 2) !== comparison.slice(index, index + 2)) changed += 1;
  }
  return changed;
}

function dataCell(label, value, { code = false } = {}) {
  const safe = escapeHtml(value ?? "Indisponível");
  return `<div class="technical-data"><span>${escapeHtml(label)}</span>${code ? `<code>${safe}</code>` : `<strong>${safe}</strong>`}</div>`;
}

/** O relatório contém somente dados públicos retornados pela operação real. */
function downloadReport(mode, data) {
  const lines = [
    "VISÃO TÉCNICA — ASSINADOR DIGITAL",
    `Operação: ${mode === "sign" ? "assinatura" : "validação"}`,
    `Resultado: ${data.reason}`,
    "Algoritmos: SHA-256 e RSA-PSS",
    `Resumo registrado: ${data.recorded_hash ?? "Indisponível"}`,
    `Resumo recalculado: ${data.recalculated_hash ?? "Indisponível"}`,
    `ByteRange: ${data.byte_range?.join(", ") ?? "Indisponível"}`,
    `Cobertura: ${data.coverage ?? "Não confirmada"}`,
    `Impressão digital da chave pública: ${data.key_fingerprint ?? "Indisponível"}`,
    `Assinatura RSA-PSS no CMS (Base64): ${data.signature_base64 ?? "Indisponível"}`,
    "",
    "Etapas:",
    ...(data.checks || []).map((check) => `- ${check.label}: ${check.detail}`),
  ];
  const blob = new Blob([`${lines.join("\n")}\n`], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `visao-tecnica-${mode === "sign" ? "assinatura" : "validacao"}.txt`;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderDetails(data) {
  const recorded = data.recorded_hash;
  const recalculated = data.recalculated_hash;
  const difference = changedByteCount(recorded, recalculated);
  const safeState = data.valid ? "valid" : "invalid";
  const signaturePreview = data.signature_base64
    ? `${data.signature_base64.slice(0, 88)}${data.signature_base64.length > 88 ? "…" : ""}`
    : "Indisponível";
  const caption = difference === null
    ? "Não foi possível comparar os resumos deste PDF."
    : difference === 0
      ? "Os resumos coincidem. A cobertura do arquivo também precisa ser verificada."
      : `${difference} de 32 bytes do resumo diferem. Isso não indica onde o conteúdo do PDF foi alterado.`;
  return `<div class="technical-result technical-result-${safeState}">
    <span class="technical-status">${escapeHtml(data.reason)}</span>
    <p>${data.valid ? "Os dados abaixo foram extraídos da operação concluída." : "A assinatura não passou em todas as verificações."}</p>
  </div>
  <div class="technical-hash-comparison" aria-label="Comparação dos resumos SHA-256">
    <div class="technical-data"><span>Resumo registrado</span><code class="technical-hash">${hashMarkup(recorded, recalculated)}</code></div>
    <div class="technical-data"><span>Resumo recalculado do PDF</span><code class="technical-hash">${hashMarkup(recalculated, recorded)}</code></div>
    <p class="technical-hash-caption">${escapeHtml(caption)}</p>
  </div>
  <div class="technical-verification"><strong>Etapas da operação</strong><ol class="technical-checks">
    ${(data.checks || []).map((check) => {
      const state = ["passed", "failed", "skipped"].includes(check.state) ? check.state : "skipped";
      return `<li><span>${escapeHtml(check.label)}</span><strong class="technical-check-${state}">${escapeHtml(check.detail)}</strong></li>`;
    }).join("")}
  </ol></div>
  <div class="technical-data-grid">
    ${dataCell("Cobertura do PDF", data.coverage)}
    ${dataCell("Algoritmos", "SHA-256 · RSA-PSS")}
    ${dataCell("/ByteRange do PDF", data.byte_range?.join(", ") ?? null, { code: true })}
    ${dataCell("Impressão digital da chave pública · SHA-256", data.key_fingerprint, { code: true })}
  </div>
  <div class="technical-signature"><span>Trecho da assinatura RSA-PSS dentro do CMS · Base64</span><code>${escapeHtml(signaturePreview)}</code><small>O valor completo pode ser salvo no relatório .txt. A chave privada nunca é exibida.</small></div>`;
}

/** Painel atualizado somente após resposta do backend, sem valores fictícios. */
export function createTechnicalView(mode) {
  const root = fromHtml(`<details class="technical-panel">
    <summary><span><strong>Visão técnica</strong><small>Veja os dados da operação criptográfica</small></span><span class="technical-chevron" aria-hidden="true">⌄</span></summary>
    <div class="technical-panel-body">
      <p class="technical-demo-label">${mode === "sign" ? "Assine um PDF" : "Valide um PDF"} para ver os dados reais aqui.</p>
      <div class="technical-content" hidden></div>
      <button class="secondary-button technical-export" type="button" hidden>Baixar dados em .txt</button>
    </div>
  </details>`);
  const prompt = root.querySelector(".technical-demo-label");
  const content = root.querySelector(".technical-content");
  const exportButton = root.querySelector(".technical-export");
  let currentData = null;

  exportButton.addEventListener("click", () => {
    if (currentData) downloadReport(mode, currentData);
  });

  return {
    element: root,
    setData(data) {
      currentData = data;
      prompt.hidden = true;
      content.hidden = false;
      exportButton.hidden = false;
      content.innerHTML = renderDetails(data);
      root.open = true;
    },
    clear() {
      currentData = null;
      prompt.hidden = false;
      content.hidden = true;
      content.replaceChildren();
      exportButton.hidden = true;
      root.open = false;
    },
  };
}
