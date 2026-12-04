import { icon } from "./icons.js";
import { escapeHtml, formatBytes, fromHtml } from "./utils.js";

/** Controle compartilhado por Assinar e Validar; só seleciona um PDF local. */
export function createPdfPicker(onChange) {
  const root = fromHtml(`<div class="pdf-picker">
    <input class="sr-only file-input" type="file" accept=".pdf,application/pdf" aria-label="Escolher PDF" />
    <button class="dropzone" type="button">${icon("upload", 38)}<strong>Arraste um PDF aqui ou clique para escolher</strong><span>Apenas arquivos .pdf</span></button>
    <div class="selected-file" hidden></div>
    <p class="field-error" role="alert" hidden></p>
  </div>`);
  const input = root.querySelector(".file-input");
  const dropzone = root.querySelector(".dropzone");
  const selected = root.querySelector(".selected-file");
  const error = root.querySelector(".field-error");
  let currentFile = null;

  function setFile(file) {
    error.hidden = true;
    if (file && !/\.pdf$/i.test(file.name) && file.type !== "application/pdf") {
      error.textContent = "Escolha um arquivo PDF.";
      error.hidden = false;
      return;
    }
    currentFile = file ?? null;
    dropzone.hidden = Boolean(currentFile);
    selected.hidden = !currentFile;
    if (currentFile) {
      selected.innerHTML = `<span class="file-icon">${icon("file", 27)}</span><span class="file-meta"><strong>${escapeHtml(currentFile.name)}</strong><small>${formatBytes(currentFile.size)}</small></span><button class="icon-button remove-file" type="button" aria-label="Remover arquivo">${icon("close", 17)}</button>`;
      selected.querySelector(".remove-file").addEventListener("click", () => {
        input.value = "";
        setFile(null);
      });
    }
    onChange(currentFile);
  }

  dropzone.addEventListener("click", () => input.click());
  input.addEventListener("change", () => setFile(input.files[0]));
  for (const eventName of ["dragenter", "dragover"]) {
    dropzone.addEventListener(eventName, (event) => { event.preventDefault(); dropzone.classList.add("dragging"); });
  }
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragging"));
  dropzone.addEventListener("drop", (event) => {
    event.preventDefault();
    dropzone.classList.remove("dragging");
    setFile(event.dataTransfer.files[0]);
  });

  return { element: root, getFile: () => currentFile, clear: () => { input.value = ""; setFile(null); } };
}
