// supabase/functions/gestione-utenti/index.ts
// Edge Function gia' pubblicata sul progetto gestionale-giardiniere (versione 3).
//
// Gestione utenti del Gestionale Giardiniere.
// Solo l'amministratore puo' chiamarla (con 2FA attivo, se l'interruttore richiedi_2fa e' acceso).
// Azioni:
//   crea        { username, password, nome, cognome, ruolo, colore?, tariffa? }
//   password    { user_id, password }        nuova password impostata dall'admin
//   reset_2fa   { user_id }                  elimina l'app Authenticator registrata (telefono perso)
//   attivo      { user_id, attivo }          blocca o riattiva l'accesso
//
// Gli utenti non possono cambiare la propria password: un trigger sul database
// lo impedisce. Qui l'admin scrive un'autorizzazione monouso prima del cambio.
// Il login avviene con nome utente: l'app aggiunge da sola il dominio interno.
// Nessuna email viene inviata.
//
// Chiamata dal frontend:
//   const { data, error } = await supabase.functions.invoke('gestione-utenti', {
//     body: { azione: 'crea', username: 'marco', password: '...', nome: 'Marco', cognome: '', ruolo: 'operaio', colore: '#3f8f4f', tariffa: 65 }
//   });
import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2.49.4";

const DOMINIO = "utenti.gestionale-giardiniere.ch";
const RUOLI = ["admin", "operaio", "amministrazione"];
const MIN_PASSWORD = 10;

// Solo le pagine dell'app possono chiamarla dal browser
const ORIGINI = ["https://robyrighi.github.io", "http://localhost:8000", "http://127.0.0.1:8000"];

const cors = {
  "Access-Control-Allow-Origin": ORIGINI[0],
  "Vary": "Origin",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

let origine = ORIGINI[0];
function risposta(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { ...cors, "Access-Control-Allow-Origin": origine, "Content-Type": "application/json" } });
}

// Password: almeno 10 caratteri, con lettere e cifre, non uguale al nome utente
function passwordDebole(password: string, username = ""): string | null {
  if (password.length < MIN_PASSWORD) return `La password deve avere almeno ${MIN_PASSWORD} caratteri.`;
  if (password.length > 72) return "La password puo' avere al massimo 72 caratteri.";
  if (!/[a-zA-Z]/.test(password) || !/[0-9]/.test(password)) return "La password deve contenere lettere e cifre.";
  if (username && password.toLowerCase().includes(username)) return "La password non deve contenere il nome utente.";
  if (/^(.)\1+$/.test(password)) return "Password troppo semplice.";
  return null;
}

Deno.serve(async (req: Request) => {
  const o = req.headers.get("Origin");
  origine = o && ORIGINI.includes(o) ? o : ORIGINI[0];
  if (o && !ORIGINI.includes(o)) return risposta(403, { errore: "Origine non consentita" });
  if (req.method === "OPTIONS") return new Response("ok", { headers: { ...cors, "Access-Control-Allow-Origin": origine } });
  if (req.method !== "POST") return risposta(405, { errore: "Metodo non consentito" });

  const url = Deno.env.get("SUPABASE_URL")!;
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY")!;
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const authHeader = req.headers.get("Authorization") ?? "";

  // 1. Chi chiama e' un amministratore?
  const comeUtente = createClient(url, anonKey, { global: { headers: { Authorization: authHeader } } });
  const { data: isAdmin, error: errAdmin } = await comeUtente.rpc("fn_admin");
  if (errAdmin || isAdmin !== true) {
    return risposta(403, { errore: "Solo l'amministratore puo' gestire gli utenti." });
  }
  const { data: chi } = await comeUtente.auth.getUser();
  const admin = createClient(url, serviceKey, { auth: { persistSession: false } });

  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return risposta(400, { errore: "Richiesta non valida" }); }
  const azione = String(body.azione ?? "");

  try {
    if (azione === "crea") {
      const username = String(body.username ?? "").trim().toLowerCase();
      const password = String(body.password ?? "");
      const nome = String(body.nome ?? "").trim();
      const cognome = String(body.cognome ?? "").trim();
      const ruolo = String(body.ruolo ?? "operaio");
      const colore = String(body.colore ?? "#4f6157");
      const tariffa = body.tariffa === undefined || body.tariffa === null || body.tariffa === "" ? null : Number(body.tariffa);

      if (!/^[a-z0-9._-]{3,30}$/.test(username)) return risposta(400, { errore: "Nome utente: da 3 a 30 caratteri tra lettere minuscole, cifre, punto, trattino." });
      const debole = passwordDebole(password, username);
      if (debole) return risposta(400, { errore: debole });
      if (!nome) return risposta(400, { errore: "Inserisci il nome." });
      if (!RUOLI.includes(ruolo)) return risposta(400, { errore: "Ruolo non valido." });
      if (!/^#[0-9a-fA-F]{6}$/.test(colore)) return risposta(400, { errore: "Colore non valido (formato #RRGGBB)." });
      if (tariffa !== null && (!isFinite(tariffa) || tariffa < 0)) return risposta(400, { errore: "Tariffa non valida." });

      const { data: creato, error } = await admin.auth.admin.createUser({
        email: `${username}@${DOMINIO}`,
        password,
        email_confirm: true,
        user_metadata: { nome, cognome },
        app_metadata: { creato_da_admin: true },   // senza questo il profilo nasce disattivato
      });
      if (error) {
        const msg = /already|registered|exists/i.test(error.message) ? "Nome utente gia' in uso." : `Creazione non riuscita: ${error.message}`;
        return risposta(409, { errore: msg });
      }
      const id = creato.user!.id;
      const { error: errProf } = await admin.from("profili").update({ ruolo, colore, nome, cognome, username, attivo: true }).eq("id", id);
      if (errProf) {
        await admin.auth.admin.deleteUser(id);
        return risposta(500, { errore: `Profilo non salvato: ${errProf.message}` });
      }
      if (tariffa !== null) {
        await admin.from("costi_utenti").insert({ utente_id: id, tariffa_oraria: tariffa, valido_dal: "2000-01-01" });
      }
      return risposta(200, { ok: true, id, username });
    }

    const userId = String(body.user_id ?? "");
    if (!/^[0-9a-f-]{36}$/i.test(userId)) return risposta(400, { errore: "Utente non valido." });

    if (azione === "password") {
      const password = String(body.password ?? "");
      const { data: prof } = await admin.from("profili").select("username").eq("id", userId).maybeSingle();
      const debole = passwordDebole(password, prof?.username ?? "");
      if (debole) return risposta(400, { errore: debole });
      // Autorizzazione monouso valida 60 secondi, consumata dal trigger sul database
      const { error: errAut } = await admin.from("password_autorizzazioni")
        .upsert({ user_id: userId, valido_fino: new Date(Date.now() + 60_000).toISOString() });
      if (errAut) return risposta(500, { errore: `Autorizzazione non registrata: ${errAut.message}` });
      const { error } = await admin.auth.admin.updateUserById(userId, { password });
      if (error) return risposta(400, { errore: error.message });
      return risposta(200, { ok: true });
    }

    if (azione === "reset_2fa") {
      const { data, error } = await admin.auth.admin.mfa.listFactors({ userId });
      if (error) return risposta(400, { errore: error.message });
      for (const f of data.factors ?? []) {
        await admin.auth.admin.mfa.deleteFactor({ userId, id: f.id });
      }
      return risposta(200, { ok: true, rimossi: (data.factors ?? []).length });
    }

    if (azione === "attivo") {
      const attivo = body.attivo === true;
      if (!attivo && chi?.user?.id === userId) return risposta(400, { errore: "Non puoi bloccare il tuo stesso account." });
      const { error } = await admin.auth.admin.updateUserById(userId, { ban_duration: attivo ? "none" : "876000h" });
      if (error) return risposta(400, { errore: error.message });
      await admin.from("profili").update({ attivo }).eq("id", userId);
      return risposta(200, { ok: true, attivo });
    }

    return risposta(400, { errore: "Azione sconosciuta." });
  } catch (e) {
    console.error(e);
    return risposta(500, { errore: "Errore interno." });
  }
});
