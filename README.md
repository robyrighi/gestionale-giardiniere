# Gestionale Giardiniere

Web app per una piccola ditta di giardinaggio (4-6 operai): agenda dei lavori, scheda lavoro con ore, macchinari e trasferta, bollettini, timbratura e resoconto ore.

**Prototipo:** https://robyrighi.github.io/gestionale-giardiniere/
Dati inventati (novembre e dicembre 2026), nessun collegamento al database. Con "Accesso come" si cambia ruolo: amministratore, amministrazione, operaio.

## Struttura

| Percorso | Contenuto |
|---|---|
| `index.html` | prototipo cliccabile, una sola pagina |
| `supabase/schema.sql` | schema del database (tabelle, permessi per ruolo, viste), già applicato al progetto Supabase `gestionale-giardiniere` |
| `supabase/functions/gestione-utenti/index.ts` | Edge Function: l'amministratore crea utenti, cambia password, azzera il 2FA, blocca account |
| `.github/workflows/keepalive.yml` | interroga il database ogni 3 giorni perché il progetto gratuito non vada in pausa |

## Ruoli

- **Amministratore:** crea e assegna i lavori, vede tutto, compresi i costi; unico che può eliminare lavori e gestire utenti e password.
- **Operaio:** vede i propri lavori, registra ore, macchinari e trasferta, timbra; non vede prezzi e non può cambiare la propria password.
- **Amministrazione:** bollettini approvati e resoconto ore (mensile e annuale); niente agenda, niente creazione lavori.

## Approvazione dei bollettini

Un lavoro completato produce un bollettino "da controllare". L'amministratore lo verifica e lo approva; solo allora l'amministrazione lo vede e lo scarica. Se dopo l'approvazione cambiano ore o macchinari, o il lavoro torna aperto, l'approvazione decade da sola. La regola vale nel database, non solo nell'app.

## Verifica e modifica delle ore

Prima di approvare, l'amministratore vede per ogni operaio e giorno le ore scritte sul lavoro accanto alle ore timbrate e al totale scritto quel giorno; sono segnalati giorni senza timbrature, differenze di almeno 30 minuti, timbrature corrette e scostamenti forti dalla stima. Se corregge una registrazione deve indicare il motivo: il valore precedente resta nello storico (`registrazioni_storico`), visibile anche all'operaio, e il bollettino va riapprovato.

## Note

- Login con nome utente; l'indirizzo email in Supabase è interno (`<nome>@utenti.gestionale-giardiniere.ch`) e non riceve email.
- 2FA (app Authenticator) pronto ma spento: si accende con `update public.impostazioni set valore = 1 where chiave = 'richiedi_2fa';`
- Le chiavi segrete non sono nel repository; per il keep-alive servono i secret `SUPABASE_URL` e `SUPABASE_ANON_KEY` (chiave pubblica).
