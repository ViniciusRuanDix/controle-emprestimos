// Controle de Empréstimos: recuperação de senha por pergunta secreta.
// Ações: pergunta e redefinir (públicas); status e definir (exigem a sessão do usuário).
import { createClient } from "npm:@supabase/supabase-js@2.45.4";
import { confere, cors, DOMINIOS, gerarHash, json, perguntaValida, slug } from "./comum.ts";

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ erro: "metodo" }, 405);
  let b: Record<string, unknown>;
  try { b = await req.json(); } catch { return json({ erro: "dados" }, 400); }
  const acao = String(b.acao ?? "");

  const url = Deno.env.get("SUPABASE_URL");
  const chave = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !chave) { console.error("env ausente"); return json({ erro: "falha", detalhe: "env" }, 500); }
  const admin = createClient(url, chave, { auth: { persistSession: false, autoRefreshToken: false } });

  if (acao === "pergunta" || acao === "redefinir") {
    const login = slug(String(b.nome ?? "") + " " + String(b.sobrenome ?? ""));
    if (login.length < 3 || login.length > 60) return json({ erro: "nome" }, 400);
    const { data: row, error } = await admin.from("emp_recuperacao")
      .select("user_id,pergunta,resposta_hash,bloqueado_ate").eq("login", login).maybeSingle();
    if (error) { console.error("busca", error.message); return json({ erro: "falha" }, 500); }
    if (!row) return json({ erro: "sem_recuperacao" }, 404);
    if (acao === "pergunta") return json({ pergunta: row.pergunta });

    const senha = String(b.senha ?? "");
    if (senha.length < 8 || senha.length > 72) return json({ erro: "senha" }, 400);
    if (row.bloqueado_ate && new Date(row.bloqueado_ate).getTime() > Date.now()) return json({ erro: "bloqueado" }, 429);
    if (!(await confere(String(b.resposta ?? ""), row.resposta_hash))) {
      const { error: ef } = await admin.rpc("emp_rec_registrar_falha", { p_user: row.user_id });
      if (ef) console.error("falha", ef.message);
      return json({ erro: "resposta" }, 401);
    }
    const { error: eu } = await admin.auth.admin.updateUserById(row.user_id, { password: senha });
    if (eu) {
      if (String((eu as { code?: string }).code ?? "") === "weak_password") return json({ erro: "senha_fraca" }, 400);
      console.error("updateUser", eu.message);
      return json({ erro: "falha" }, 500);
    }
    await admin.from("emp_recuperacao").update({ tentativas: 0, bloqueado_ate: null }).eq("user_id", row.user_id);
    return json({ ok: true });
  }

  if (acao === "status" || acao === "definir") {
    const token = (req.headers.get("Authorization") ?? "").replace(/^Bearer\s+/i, "");
    if (!token) return json({ erro: "sessao" }, 401);
    const { data: u, error } = await admin.auth.getUser(token);
    const email = String(u?.user?.email ?? "");
    const partes = email.split("@");
    // Só contas deste app (login interno emp.<nome>@<domínio interno>).
    if (error || !u?.user || partes.length !== 2 || !partes[0].startsWith("emp.") || !DOMINIOS.includes(partes[1])) {
      return json({ erro: "sessao" }, 401);
    }
    const userId = u.user.id;
    if (acao === "status") {
      const { data: row } = await admin.from("emp_recuperacao").select("pergunta").eq("user_id", userId).maybeSingle();
      return json({ tem: !!row, pergunta: row?.pergunta ?? null });
    }
    const pergunta = String(b.pergunta ?? "").trim();
    const resposta = String(b.resposta ?? "");
    if (!perguntaValida(pergunta, resposta)) return json({ erro: "pergunta" }, 400);
    const { error: e2 } = await admin.from("emp_recuperacao").upsert({
      user_id: userId, login: partes[0].slice(4), pergunta, resposta_hash: await gerarHash(resposta),
      tentativas: 0, bloqueado_ate: null, atualizado_em: new Date().toISOString(),
    });
    if (e2) { console.error("definir", e2.message); return json({ erro: "falha" }, 500); }
    return json({ ok: true });
  }

  return json({ erro: "acao" }, 400);
});
