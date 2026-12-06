import { fromHtml } from "./utils.js";

// Estes valores são apenas exemplos para a apresentação. Nenhum deles é
// calculado a partir do PDF escolhido, e a prévia Base64 não é um CMS real.
const EXAMPLE = Object.freeze({
  hash: "8f7a2c43d9e16b05a4c83f720ed1b69c5a0f4e32d7b8916c0e5a2f43b9d8c671",
  changedHash: "c35e91a7f20b684d9e4a0c72b51f863d7a29e40c15b8f936d2e7a04c69b53f18",
  signaturePreview: "MIIFaAYJKoZIhvcNAQcCoIIFWTCCBVUCAQExDzANBglghkgBZQMEAgEF...",
  keyFingerprint: "7C:31:AF:90:52:BE:18:4D:6A:20:9F:73:CB:41:8E:05",
  byteRange: "[0, 2048, 10240, 16384]",
});

const SCENARIOS = Object.freeze({
  original: {
    label: "Original", result: "Assinatura válida", tone: "valid",
    hash: EXAMPLE.hash,
    coverage: "Arquivo inteiro coberto",
    explanation: "O resumo recalculado coincide com o registrado; a assinatura e a cobertura do PDF passam na verificação.",
    checks: [
      ["PDF e assinatura CMS", "Encontrados", "passed"],
      ["Resumo SHA-256", "Coincide", "passed"],
      ["Assinatura RSA-PSS", "Válida", "passed"],
      ["Cobertura do arquivo", "Completa", "passed"],
    ],
  },
  changed: {
    label: "Conteúdo alterado", result: "Documento alterado", tone: "invalid",
    hash: EXAMPLE.changedHash,
    coverage: "Não avaliada após divergência do resumo",
    explanation: "Os bytes cobertos por /ByteRange mudaram. O novo resumo não coincide com o registrado na assinatura.",
    checks: [
      ["PDF e assinatura CMS", "Encontrados", "passed"],
      ["Resumo SHA-256", "Divergente", "failed"],
      ["Assinatura RSA-PSS", "Não executada", "skipped"],
      ["Cobertura do arquivo", "Não executada", "skipped"],
    ],
  },
  appended: {
    label: "Dados anexados", result: "Arquivo não íntegro", tone: "invalid",
    hash: EXAMPLE.hash,
    coverage: "Há bytes fora da revisão assinada",
    explanation: "O resumo dos bytes assinados continua igual, mas o PDF recebeu dados depois da assinatura. A cobertura do arquivo inteiro falha.",
    checks: [
      ["PDF e assinatura CMS", "Encontrados", "passed"],
      ["Resumo SHA-256", "Coincide", "passed"],
      ["Assinatura RSA-PSS", "Válida", "passed"],
      ["Cobertura do arquivo", "Incompleta", "failed"],
    ],
  },
});

/** Destaca pares hexadecimais diferentes para mostrar o efeito no resumo. */
function hashMarkup(hash, comparison) {
  return Array.from({ length: hash.length / 2 }, (_, index) => {
    const start = index * 2;
    const pair = hash.slice(start, start + 2);
    const differs = pair !== comparison.slice(start, start + 2);
    return `<span class="hash-byte${differs ? " hash-byte-changed" : ""}">${pair}</span>`;
  }).join("");
}

function changedByteCount(hash, comparison) {
  let count = 0;
  for (let index = 0; index < hash.length; index += 2) {
    if (hash.slice(index, index + 2) !== comparison.slice(index, index + 2)) count += 1;
  }
  return count;
}

/** O relatório baixado também se identifica como exemplo, sem PDF processado. */
function downloadExampleReport(mode, scenario) {
  const isSigning = mode === "sign";
  const lines = [
    "VISÃO TÉCNICA — EXEMPLO ILUSTRATIVO",
    "Nenhum PDF foi assinado ou validado para gerar estes valores.",
    "",
    `Etapa: ${isSigning ? "assinatura" : "validação"}`,
    ...(!isSigning ? [`Cenário: ${scenario.label}`, `Resultado simulado: ${scenario.result}`] : []),
    "Algoritmos: SHA-256 e RSA-PSS",
    `ByteRange de exemplo: ${EXAMPLE.byteRange}`,
    `Resumo original registrado: ${EXAMPLE.hash}`,
    ...(!isSigning ? [`Resumo recalculado: ${scenario.hash}`, `Cobertura: ${scenario.coverage}`] : []),
    ...(!isSigning ? scenario.checks.map(([name, result]) => `${name}: ${result}`) : []),
    `Impressão digital da chave pública (exemplo): ${EXAMPLE.keyFingerprint}`,
    `Prévia Base64 ilustrativa da assinatura CMS: ${EXAMPLE.signaturePreview}`,
  ];
  const blob = new Blob([`${lines.join("\n")}\n`], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `visao-tecnica-exemplo-${isSigning ? "assinatura" : scenario.label.toLowerCase().replaceAll(" ", "-")}.txt`;
  document.body.append(link);
  link.click();
  link.remove();
  // A revogação após a ativação permite ao navegador iniciar o download.
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function signingContent() {
  return `<div class="technical-result technical-result-valid">
    <span class="technical-status">Exemplo de assinatura</span>
    <p>Veja quais dados seriam produzidos ao assinar um PDF.</p>
  </div>
  <ol class="technical-steps">
    <li><strong>Preparar o PDF</strong><span>Adicionar o carimbo e reservar o campo da assinatura incorporada.</span></li>
    <li><strong>Calcular o resumo</strong><span>Aplicar SHA-256 aos bytes indicados por /ByteRange.</span></li>
    <li><strong>Assinar e incorporar</strong><span>Usar RSA-PSS e guardar a assinatura CMS no próprio PDF.</span></li>
  </ol>
  <div class="technical-data-grid">
    <div class="technical-data"><span>Resumo SHA-256 dos bytes assinados</span><code>${EXAMPLE.hash}</code></div>
    <div class="technical-data"><span>Algoritmo de assinatura</span><strong>RSA-PSS</strong></div>
    <div class="technical-data"><span>/ByteRange ilustrativo</span><code>${EXAMPLE.byteRange}</code></div>
    <div class="technical-data"><span>Impressão digital da chave pública</span><code>${EXAMPLE.keyFingerprint}</code></div>
  </div>
  <div class="technical-signature"><span>Prévia textual da assinatura CMS no PDF · Base64 ilustrativo</span><code>${EXAMPLE.signaturePreview}</code><small>A assinatura real é binária; esta é apenas uma representação legível de exemplo.</small></div>`;
}

function validationContent(scenario) {
  const different = changedByteCount(EXAMPLE.hash, scenario.hash);
  return `<div class="technical-result technical-result-${scenario.tone}">
    <span class="technical-status">${scenario.result}</span>
    <p>${scenario.explanation}</p>
  </div>
  <div class="technical-hash-comparison" aria-label="Comparação dos resumos SHA-256">
    <div class="technical-data"><span>Resumo original registrado</span><code class="technical-hash">${hashMarkup(EXAMPLE.hash, scenario.hash)}</code></div>
    <div class="technical-data"><span>Resumo recalculado</span><code class="technical-hash">${hashMarkup(scenario.hash, EXAMPLE.hash)}</code></div>
    <p class="technical-hash-caption">${different ? `${different} de 32 bytes do resumo diferem. O destaque mostra a diferença entre os hashes, não a posição da alteração no PDF.` : "Os 32 bytes do resumo coincidem. Isso, isoladamente, não garante que o arquivo inteiro esteja coberto."}</p>
  </div>
  <div class="technical-verification"><strong>Etapas da verificação</strong><ol class="technical-checks">
    ${scenario.checks.map(([name, result, state]) => `<li><span>${name}</span><strong class="technical-check-${state}">${result}</strong></li>`).join("")}
  </ol></div>
  <div class="technical-data-grid">
    <div class="technical-data"><span>Cobertura do PDF</span><strong>${scenario.coverage}</strong></div>
    <div class="technical-data"><span>Algoritmos</span><strong>SHA-256 · RSA-PSS</strong></div>
    <div class="technical-data"><span>/ByteRange ilustrativo</span><code>${EXAMPLE.byteRange}</code></div>
    <div class="technical-data"><span>Impressão digital da chave pública</span><code>${EXAMPLE.keyFingerprint}</code></div>
  </div>
  <div class="technical-signature"><span>Prévia textual da assinatura CMS no PDF · Base64 ilustrativo</span><code>${EXAMPLE.signaturePreview}</code><small>A assinatura real é binária e fica incorporada ao PDF.</small></div>`;
}

/** Painel didático reutilizado nas duas telas, sem ler ou verificar arquivos. */
export function createTechnicalView(mode) {
  const isSigning = mode === "sign";
  const root = fromHtml(`<details class="technical-panel">
    <summary><span><strong>Visão técnica</strong><small>Entenda o que acontece por baixo dos panos</small></span><span class="technical-chevron" aria-hidden="true">⌄</span></summary>
    <div class="technical-panel-body">
      <p class="technical-demo-label">Demonstração com valores ilustrativos. Nenhum PDF selecionado é analisado aqui.</p>
      ${isSigning ? "" : `<div class="technical-scenarios" aria-label="Cenários de demonstração">
        ${Object.entries(SCENARIOS).map(([key, value]) => `<button type="button" data-scenario="${key}" aria-pressed="${key === "original"}">${value.label}</button>`).join("")}
      </div>`}
      <div class="technical-content"></div>
      <button class="secondary-button technical-export" type="button">Baixar exemplo em .txt</button>
    </div>
  </details>`);
  let selected = SCENARIOS.original;
  const content = root.querySelector(".technical-content");

  function renderContent() {
    // Só os valores constantes deste módulo entram em innerHTML.
    content.innerHTML = isSigning ? signingContent() : validationContent(selected);
  }

  root.querySelectorAll("[data-scenario]").forEach((button) => {
    button.addEventListener("click", () => {
      selected = SCENARIOS[button.dataset.scenario];
      root.querySelectorAll("[data-scenario]").forEach((option) => {
        option.setAttribute("aria-pressed", String(option === button));
      });
      renderContent();
    });
  });
  root.querySelector(".technical-export").addEventListener("click", () => downloadExampleReport(mode, selected));
  renderContent();
  return root;
}
