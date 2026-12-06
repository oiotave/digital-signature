/** Cliente da API no mesmo endereço que serve o front; nenhum segredo é persistido. */
let csrfToken = null;

export class ApiError extends Error {
  constructor(message, status = 0) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function setCsrfToken(value) {
  csrfToken = value || null;
}

/** Todas as requisições autenticadas usam cookie HttpOnly e token CSRF separado. */
export async function apiRequest(path, { method = "GET", data = null, responseType = "json" } = {}) {
  const headers = { Accept: responseType === "blob" ? "application/pdf" : "application/json" };
  if (data !== null) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  let response;
  try {
    response = await fetch(path, {
      method, headers, credentials: "same-origin", cache: "no-store",
      body: data === null ? undefined : JSON.stringify(data),
    });
  } catch {
    throw new ApiError("Não foi possível acessar o servidor. Abra a aplicação pelo servidor Python.");
  }
  if (!response.ok) {
    let error = null;
    try { error = await response.json(); } catch { /* O servidor pode ter respondido sem JSON. */ }
    if (response.status === 401 && !["/api/login", "/api/register", "/api/session"].includes(path)) {
      window.dispatchEvent(new Event("assinador:session-expired"));
    }
    throw new ApiError(error?.error || `Falha na solicitação (${response.status})`, response.status);
  }
  return responseType === "blob" ? response.blob() : response.json();
}

/** FileReader converte o arquivo selecionado sem enviar caminhos locais. */
export function fileToBase64(file) {
  if (file.size > 25 * 1024 * 1024) {
    throw new ApiError("O PDF deve ter até 25 MB.");
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new ApiError("Não foi possível ler o PDF selecionado."));
    reader.onload = () => resolve(String(reader.result).split(",", 2)[1]);
    reader.readAsDataURL(file);
  });
}

/** Downloads autenticados passam por fetch para que erros apareçam na tela. */
export async function downloadDocument(documentId, filename) {
  const blob = await apiRequest(`/api/documents/${documentId}/download`, { responseType: "blob" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
