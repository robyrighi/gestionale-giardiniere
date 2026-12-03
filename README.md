# Gestionale El Giardinee

Web app per El Giardinee SA, Cama (4-6 operai): agenda dei lavori, scheda lavoro con ore, macchinari e trasferta, bollettini, timbratura e resoconto ore.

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

## Qualifiche e tempo per persona

Ogni operaio ha una qualifica: Giardiniere capo, Giardiniere diplomato, Giardiniere, Apprendista. La qualifica decide la tariffa (impostata dall'amministratore) ed e' copiata su ogni registrazione. Il tempo si inserisce per ciascun giardiniere, perche' puo' essere diverso (arrivato dopo, passato su un altro cantiere); il giardiniere capo puo' inserirlo per tutta la squadra. Il bollettino riporta per ogni giornata il numero di giardinieri, la qualifica e il tempo di ciascuno, senza nomi, e le voci di costo per qualifica.

## Trasferta, discarica e blocco

- Trasferta al km, forfait per giornata o nessuna: modalita' predefinita nelle impostazioni, modificabile per singolo lavoro. Tariffe decise dall'amministratore.
- Tassa discarica una tantum per lavoro: importo dell'amministratore, quantita' facoltativa (kg o m3) indicabile dalla squadra.
- Lavoro completato o approvato: ore, macchinari e trasferta modificabili solo dall'amministratore.

## Stampa ed esportazione dei bollettini

Ogni bollettino si stampa o si scarica in PDF o Word (.docx); selezionandone piu' di uno si scarica un unico ZIP. I file si generano nel browser (jsPDF, JSZip), nulla viene salvato sul server. Un bollettino non approvato esce come BOZZA.

## Identita' visiva

Colori, caratteri (Quicksand, Mulish) e logo ripresi da elgiardinee.ch. Il logo viene letto da `logo.png` nella cartella del sito se presente, altrimenti dall'indirizzo pubblicato su elgiardinee.ch: per non dipendere da quel sito basta caricare il file `logo.png` nel repository.

## Fatture, sconto e bollettini in attesa

- **Fatture** (amministratore e amministrazione): si creano dai bollettini approvati di uno stesso cliente. Righe e importi vengono copiati nella fattura (`fatture`, `fatture_bollettini`), con IVA e totale. Il destinatario e' posizionato per la busta C5 con finestra a destra. Stati: da inviare, inviata (data e modo), pagata, annullata (con motivo). Il riferimento contabile lo inserisce chi fattura. Un bollettino fatturato e' bloccato finche' la fattura non viene annullata, e il numero di una fattura annullata non viene riutilizzato.
- **Impostazioni** in `impostazioni_fattura` (una riga): IBAN, banca, numero IVA, aliquota, termine di pagamento, numerazione, posizione dell'indirizzo e testi. Ora ci sono valori di ESEMPIO, da cambiare con un `update`: la struttura delle tabelle resta la stessa.
- **Sconto**: l'amministratore puo' mettere sul bollettino uno sconto in percentuale o un importo una tantum, calcolato sul totale finale (`lavori_costi_extra.sconto_*`). Compare sul bollettino e nella fattura.
- **In attesa di approvazione**: nella pagina Bollettini un riquadro elenca i bollettini non approvati fuori dal periodo selezionato (prima o dopo). L'amministrazione li puo' vedere in sola lettura, ma non scaricarli ne' fatturarli.
- La QR-fattura vera (codice QR) si aggiunge quando c'e' l'IBAN o QR-IBAN reale.

## Clienti e luoghi di lavoro

Un cliente (chi paga) puo' avere piu' luoghi di lavoro (dove si lavora): tabella `luoghi_lavoro`, campo `lavori.luogo_id`. Il bollettino mostra l'indirizzo del luogo, la fattura l'indirizzo di fatturazione (o, se manca, il luogo principale). Pagina **Clienti** per amministratore (tutto) e amministrazione (lettura, piu' fatturazione ed e-mail tramite `aggiorna_fatturazione_cliente`); gli operai vedono solo i luoghi dei loro lavori. Vista `v_clienti` con lavori, bollettini da fatturare e fatture aperte.
