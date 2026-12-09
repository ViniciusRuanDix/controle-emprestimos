// Controle de Empréstimos: utilidades comuns das funções do servidor.
export const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
export const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

// Endereços internos de login, nunca usados para enviar e-mail. O app tenta na mesma ordem ao entrar.
export const DOMINIOS = ["emprestimos.invalid", "safyratecnologia.com.br"];

export function slug(s: string): string {
  return s.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase().trim()
    .replace(/[^a-z0-9]+/g, ".").replace(/^\.+|\.+$/g, "");
}

// Resposta secreta: ignora maiúsculas, acentos e espaços sobrando.
function normResp(s: string): string {
  return s.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase().replace(/\s+/g, " ").trim();
}
const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const ITER = 100000;
async function pbkdf(resp: string, saltHex: string, iter: number): Promise<string> {
  const salt = Uint8Array.from(saltHex.match(/../g)!.map((h) => parseInt(h, 16)));
  const key = await crypto.subtle.importKey("raw", enc.encode(resp), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256);
  return hex(bits);
}
export async function gerarHash(resp: string): Promise<string> {
  const salt = hex(crypto.getRandomValues(new Uint8Array(16)).buffer);
  return "pbkdf2$" + ITER + "$" + salt + "$" + (await pbkdf(normResp(resp), salt, ITER));
}
export async function confere(resp: string, guardado: string): Promise<boolean> {
  const p = String(guardado).split("$");
  if (p.length !== 4 || p[0] !== "pbkdf2") return false;
  const c = await pbkdf(normResp(resp), p[2], Number(p[1]) || ITER);
  if (c.length !== p[3].length) return false;
  let d = 0;
  for (let i = 0; i < c.length; i++) d |= c.charCodeAt(i) ^ p[3].charCodeAt(i);
  return d === 0;
}
export function perguntaValida(p: string, r: string): boolean {
  return p.length >= 3 && p.length <= 120 && normResp(r).length >= 2 && r.length <= 80;
}
