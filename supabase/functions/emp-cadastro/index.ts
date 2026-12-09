// Controle de Empréstimos: cadastro público por nome, sobrenome e senha (sem e-mail real).
import { createClient } from "npm:@supabase/supabase-js@2.45.4";
import { cors, DOMINIOS, gerarHash, json, perguntaValida, slug } from "./comum.ts";

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ erro: "metodo" }, 405);
  let b: Record<string, unknown>;
  try { b = await req.json(); } catch { return json({ erro: "dados" }, 400); }
  const nome = String(b.nome ?? "").trim();
  const sobrenome = String(b.sobrenome ?? "").trim();
  const senha = String(b.senha ?? "");
  const pergunta = String(b.pergunta ?? "").trim();
  const resposta = String(b.resposta ?? "");
  if (nome.length < 2 || nome.length > 40 || sobrenome.length < 2 || sobrenome.length > 60) return json({ erro: "nome" }, 400);
  if (senha.length < 8 || senha.length > 72) return json({ erro: "senha" }, 400);
  const usuario = slug(nome + " " + sobrenome);
  if (usuario.length < 3 || usuario.length > 60) return json({ erro: "nome" }, 400);
  const temPergunta = pergunta.length > 0 || resposta.length > 0;
  if (temPergunta && !perguntaValida(pergunta, resposta)) return json({ erro: "pergunta" }, 400);

  const url = Deno.env.get("SUPABASE_URL");
  const chave = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !chave) { console.error("env ausente"); return json({ erro: "falha", detalhe: "env" }, 500); }
  const admin = createClient(url, chave, { auth: { persistSession: false, autoRefreshToken: false } });

  let detalhe = "";
  for (const dominio of DOMINIOS) {
    const { data, error } = await admin.auth.admin.createUser({
      email: "emp." + usuario + "@" + dominio,
      password: senha,
      email_confirm: true,
      user_metadata: { app: "emprestimos", nome, sobrenome },
    });
    if (!error && data?.user) {
      // O projeto é compartilhado com o beautyflow, que cria um perfil para todo usuário novo.
      // Esta conta não é do beautyflow: remove só o perfil recém-criado dela.
      const { error: e2 } = await admin.from("profiles").delete().eq("id", data.user.id);
      if (e2) console.error("profiles", e2.message);
      if (temPergunta) {
        const { error: e3 } = await admin.from("emp_recuperacao").insert({
          user_id: data.user.id, login: usuario, pergunta, resposta_hash: await gerarHash(resposta),
        });
        if (e3) console.error("recuperacao", e3.message);
      }
      return json({ ok: true });
    }
    const msg = String(error?.message ?? "");
    const code = String((error as { code?: string } | null)?.code ?? "");
    if (code === "email_exists" || /already.*registered|already exists/i.test(msg)) return json({ erro: "ja_existe" }, 409);
    if (code === "weak_password") return json({ erro: "senha_fraca" }, 400);
    console.error("createUser", dominio, code, msg);
    detalhe = code || "erro";
    // Só tenta o próximo endereço se o problema foi o formato/validação do e-mail interno.
    if (!(code === "email_address_invalid" || code === "validation_failed" || /invalid/i.test(msg))) break;
  }
  return json({ erro: "falha", detalhe }, 500);
});
