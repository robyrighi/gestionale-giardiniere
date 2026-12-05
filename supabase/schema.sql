-- =====================================================================
-- Gestionale Giardiniere - schema database Supabase (PostgreSQL)
-- Versione 0.2 - 3.12.2026 (applicata al progetto Supabase gestionale-giardiniere)
--
-- Contenuto:
--   1. Tipi e funzioni di supporto (ruolo corrente, controllo 2FA)
--   2. Tabelle anagrafiche (profili, clienti, macchinari, impostazioni)
--   3. Tabelle con i costi (leggibili solo da amministratore e amministrazione)
--   4. Lavori, assegnazioni, registrazioni ore, uso macchinari
--   5. Assenze (vacanze) e timbrature
--   6. Trigger: ID lavoro automatico, copia dei costi al salvataggio,
--      timbrature corrette segnate
--   7. Row Level Security: permessi per ruolo
--   8. Viste: bollettini, ore per giorno, mese e assenze
--   9. Nome utente per il login
--  10. Blocco cambio password
--  11. Interruttore 2FA e assenze lun-ven
--  12. Approvazione dei bollettini
--  13. Verifica ore e storico modifiche
--  14. Qualifiche e tempo per persona
--  15. Correzione/eliminazione ore, luogo timbratura
--  16. Blocco dopo completamento, trasferta, discarica
--  17. Primo amministratore
--
-- Principio: i costi stanno in tabelle separate. L'operaio non ha alcuna
-- policy di lettura su quelle tabelle, quindi i prezzi non arrivano mai
-- al suo telefono, nemmeno interrogando l'API a mano.
-- Le policy richiedono il secondo fattore (aal2) quando l'interruttore
-- richiedi_2fa e' acceso (sezione 11); per ora e' spento.
-- =====================================================================


-- ---------------------------------------------------------------------
-- 1. Tipi e funzioni di supporto
-- ---------------------------------------------------------------------

create type public.ruolo as enum ('admin', 'operaio', 'amministrazione');
create type public.stato_lavoro as enum ('programmato', 'in_corso', 'completato');
create type public.tipo_timbratura as enum ('inizio', 'fine');
create type public.tipo_assenza as enum ('vacanza', 'malattia', 'altro');

-- Profilo collegato all'utente di Supabase Auth
create table public.profili (
  id          uuid primary key references auth.users(id) on delete cascade,
  nome        text not null,
  cognome     text not null default '',
  ruolo       public.ruolo not null default 'operaio',
  colore      text not null default '#4f6157' check (colore ~ '^#[0-9a-fA-F]{6}$'),
  attivo      boolean not null default true,
  created_at  timestamptz not null default now()
);

-- Il secondo fattore e' stato verificato in questa sessione?
create or replace function public.fn_mfa()
returns boolean
language sql stable set search_path = public
as $$
  select coalesce(auth.jwt() ->> 'aal', '') = 'aal2';
$$;

-- Ruolo dell'utente collegato (null se non attivo o senza 2FA)
create or replace function public.fn_ruolo()
returns public.ruolo
language sql stable security definer
set search_path = public
as $$
  select p.ruolo
  from public.profili p
  where p.id = auth.uid() and p.attivo and public.fn_mfa();
$$;

create or replace function public.fn_admin()
returns boolean language sql stable set search_path = public
as $$ select coalesce(public.fn_ruolo() = 'admin', false); $$;

create or replace function public.fn_staff()   -- admin o amministrazione
returns boolean language sql stable set search_path = public
as $$ select coalesce(public.fn_ruolo() in ('admin', 'amministrazione'), false); $$;

create or replace function public.fn_operaio()
returns boolean language sql stable set search_path = public
as $$ select coalesce(public.fn_ruolo() = 'operaio', false); $$;


-- ---------------------------------------------------------------------
-- 2. Anagrafiche
-- ---------------------------------------------------------------------

create table public.clienti (
  id          bigint generated always as identity primary key,
  cognome     text not null check (length(trim(cognome)) > 0),
  nome        text not null default '',          -- es. "Fam. Rossi", "Condominio Colombo"
  indirizzo   text not null default '',
  telefono    text not null default '',
  note_fisse  text not null default '',          -- es. codice cancello, "attenzione al cane"
  created_at  timestamptz not null default now()
);

create table public.macchinari (
  id          bigint generated always as identity primary key,
  nome        text not null unique,
  attivo      boolean not null default true
);


-- ---------------------------------------------------------------------
-- 3. Costi (solo admin e amministrazione)
-- ---------------------------------------------------------------------

-- Tariffa oraria dell'operaio, con storico: vale l'ultima con valido_dal <= data
create table public.costi_utenti (
  id              bigint generated always as identity primary key,
  utente_id       uuid not null references public.profili(id) on delete cascade,
  tariffa_oraria  numeric(8,2) not null check (tariffa_oraria >= 0),
  valido_dal      date not null default current_date,
  unique (utente_id, valido_dal)
);

create table public.costi_macchinari (
  id              bigint generated always as identity primary key,
  macchinario_id  bigint not null references public.macchinari(id) on delete cascade,
  tariffa_oraria  numeric(8,2) not null check (tariffa_oraria >= 0),
  valido_dal      date not null default current_date,
  unique (macchinario_id, valido_dal)
);

-- Parametri economici generali (es. tariffa trasferta per km)
create table public.impostazioni (
  chiave  text primary key,
  valore  numeric(10,2) not null
);
insert into public.impostazioni (chiave, valore) values ('trasferta_chf_km', 0.80);


-- ---------------------------------------------------------------------
-- 4. Lavori e ore
-- ---------------------------------------------------------------------

create table public.lavori (
  id                text primary key,              -- es. 03-09-2026-03-Rossi (generato dal trigger)
  data_inizio       date not null,
  data_fine         date not null,
  progressivo       int  not null,                 -- 1, 2, 3... per giorno di inizio
  cliente_id        bigint not null references public.clienti(id),
  durata_stimata_h  numeric(6,2) not null default 0 check (durata_stimata_h >= 0),
  stato             public.stato_lavoro not null default 'programmato',
  descrizione       text not null default '',
  creato_da         uuid references public.profili(id) default auth.uid(),
  created_at        timestamptz not null default now(),
  check (data_fine >= data_inizio),
  unique (data_inizio, progressivo)
);
create index lavori_periodo_idx on public.lavori (data_inizio, data_fine);

create table public.assegnazioni (
  lavoro_id   text not null references public.lavori(id) on delete cascade on update cascade,
  operaio_id  uuid not null references public.profili(id) on delete cascade,
  primary key (lavoro_id, operaio_id)
);
create index assegnazioni_operaio_idx on public.assegnazioni (operaio_id);

-- Una riga per operaio e per giornata di lavoro
create table public.registrazioni (
  id          bigint generated always as identity primary key,
  lavoro_id   text not null references public.lavori(id) on delete cascade on update cascade,
  operaio_id  uuid not null references public.profili(id),
  data        date not null,
  minuti      int  not null check (minuti > 0 and minuti <= 24*60),
  km          numeric(7,1) not null default 0 check (km >= 0),
  nota        text not null default '',
  created_at  timestamptz not null default now(),
  unique (lavoro_id, operaio_id, data)
);
create index registrazioni_data_idx on public.registrazioni (operaio_id, data);

create table public.uso_macchinari (
  id               bigint generated always as identity primary key,
  registrazione_id bigint not null references public.registrazioni(id) on delete cascade,
  macchinario_id   bigint not null references public.macchinari(id),
  minuti           int not null check (minuti > 0)
);

-- Costi copiati al momento del salvataggio: se il listino cambia,
-- i bollettini gia' fatti restano uguali. Leggibili solo dallo staff.
create table public.registrazioni_costi (
  registrazione_id  bigint primary key references public.registrazioni(id) on delete cascade,
  tariffa_operaio   numeric(8,2) not null,
  tariffa_km        numeric(8,2) not null
);

create table public.uso_macchinari_costi (
  uso_id          bigint primary key references public.uso_macchinari(id) on delete cascade,
  tariffa_oraria  numeric(8,2) not null
);


-- ---------------------------------------------------------------------
-- 5. Assenze e timbrature
-- ---------------------------------------------------------------------

create table public.assenze (
  id          bigint generated always as identity primary key,
  operaio_id  uuid not null references public.profili(id) on delete cascade,
  dal         date not null,
  al          date not null,
  tipo        public.tipo_assenza not null default 'vacanza',
  nota        text not null default '',
  check (al >= dal)
);
create index assenze_periodo_idx on public.assenze (operaio_id, dal, al);

create table public.timbrature (
  id            bigint generated always as identity primary key,
  operaio_id    uuid not null references public.profili(id) default auth.uid(),
  momento       timestamptz not null default now(),
  tipo          public.tipo_timbratura not null,
  luogo         text not null,                       -- 'Magazzino', 'Altro: ...' o ID lavoro
  lavoro_id     text references public.lavori(id) on delete set null on update cascade,
  corretta      boolean not null default false,      -- inserita a posteriori
  approvata_da  uuid references public.profili(id),
  approvata_il  timestamptz,
  created_at    timestamptz not null default now()
);
create index timbrature_operaio_idx on public.timbrature (operaio_id, momento);


-- ---------------------------------------------------------------------
-- 6. Trigger
-- ---------------------------------------------------------------------

-- 6a. ID lavoro: GG-MM-AAAA-NN-Cognome, progressivo per giorno di inizio.
--     Il lock evita doppioni se due persone creano un lavoro insieme.
--     L'ID non cambia se il lavoro viene spostato di data.
create or replace function public.trg_lavori_id()
returns trigger language plpgsql security definer
set search_path = public
as $$
declare
  v_cognome text;
begin
  perform pg_advisory_xact_lock(hashtext('lavori:' || new.data_inizio::text));

  select coalesce(max(progressivo), 0) + 1 into new.progressivo
  from public.lavori where data_inizio = new.data_inizio;

  select regexp_replace(initcap(trim(cognome)), '[^[:alnum:]]', '', 'g') into v_cognome
  from public.clienti where id = new.cliente_id;

  new.id := to_char(new.data_inizio, 'DD-MM-YYYY') || '-' || lpad(new.progressivo::text, 2, '0')
            || '-' || coalesce(nullif(v_cognome, ''), 'Cliente');
  return new;
end;
$$;

create trigger lavori_id before insert on public.lavori
for each row execute function public.trg_lavori_id();

-- 6b. Copia la tariffa dell'operaio e quella dei km alla registrazione
create or replace function public.trg_registrazioni_costi()
returns trigger language plpgsql security definer
set search_path = public
as $$
begin
  insert into public.registrazioni_costi (registrazione_id, tariffa_operaio, tariffa_km)
  values (
    new.id,
    coalesce((select tariffa_oraria from public.costi_utenti
              where utente_id = new.operaio_id and valido_dal <= new.data
              order by valido_dal desc limit 1), 0),
    coalesce((select valore from public.impostazioni where chiave = 'trasferta_chf_km'), 0)
  );
  return new;
end;
$$;

create trigger registrazioni_costi after insert on public.registrazioni
for each row execute function public.trg_registrazioni_costi();

-- 6c. Copia la tariffa del macchinario
create or replace function public.trg_uso_macchinari_costi()
returns trigger language plpgsql security definer
set search_path = public
as $$
declare
  v_data date;
begin
  select data into v_data from public.registrazioni where id = new.registrazione_id;
  insert into public.uso_macchinari_costi (uso_id, tariffa_oraria)
  values (
    new.id,
    coalesce((select tariffa_oraria from public.costi_macchinari
              where macchinario_id = new.macchinario_id and valido_dal <= v_data
              order by valido_dal desc limit 1), 0)
  );
  return new;
end;
$$;

create trigger uso_macchinari_costi after insert on public.uso_macchinari
for each row execute function public.trg_uso_macchinari_costi();

-- 6d. Timbratura: se l'orario si scosta di oltre 10 minuti dall'ora
--     di invio, e' una correzione e resta segnata. Il campo non si puo'
--     falsificare dal telefono perche' lo decide il database.
create or replace function public.trg_timbrature_corretta()
returns trigger language plpgsql set search_path = public
as $$
begin
  new.corretta := abs(extract(epoch from (new.momento - now()))) > 600;
  new.approvata_da := null;
  new.approvata_il := null;
  return new;
end;
$$;

create trigger timbrature_corretta before insert on public.timbrature
for each row execute function public.trg_timbrature_corretta();

-- 6e. L'operaio puo' passare un suo lavoro a "in corso" o "completato"
--     solo tramite questa funzione (non ha permesso di update su lavori).
create or replace function public.chiudi_o_avvia_lavoro(p_lavoro_id text, p_stato public.stato_lavoro)
returns void language plpgsql security definer
set search_path = public
as $$
begin
  if not (public.fn_admin() or exists (
    select 1 from public.assegnazioni a
    where a.lavoro_id = p_lavoro_id and a.operaio_id = auth.uid() and public.fn_operaio()
  )) then
    raise exception 'Non autorizzato';
  end if;
  if p_stato = 'programmato' and not public.fn_admin() then
    raise exception 'Solo l''amministratore puo'' riportare un lavoro a programmato';
  end if;
  update public.lavori set stato = p_stato where id = p_lavoro_id;
end;
$$;

-- Funzione di supporto per le policy: evita la ricorsione su assegnazioni
create or replace function public.fn_assegnato(p_lavoro_id text)
returns boolean language sql stable security definer
set search_path = public
as $$
  select public.fn_operaio() and exists (
    select 1 from public.assegnazioni
    where lavoro_id = p_lavoro_id and operaio_id = auth.uid()
  );
$$;

-- 6f. Nuovo utente creato in Supabase Auth: profilo automatico come operaio.
--     Nome e cognome si possono passare nei metadati dell'invito.
create or replace function public.trg_nuovo_utente()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profili (id, nome, cognome)
  values (
    new.id,
    coalesce(nullif(new.raw_user_meta_data ->> 'nome', ''), split_part(new.email, '@', 1)),
    coalesce(new.raw_user_meta_data ->> 'cognome', '')
  )
  on conflict (id) do nothing;
  return new;
end;
$$;
create trigger nuovo_utente after insert on auth.users
for each row execute function public.trg_nuovo_utente();

-- 6g. Le funzioni dei trigger non si chiamano dall'API; quelle dei permessi
--     servono solo agli utenti loggati.
revoke execute on function public.trg_lavori_id(), public.trg_registrazioni_costi(),
  public.trg_uso_macchinari_costi(), public.trg_timbrature_corretta(), public.trg_nuovo_utente()
  from public, anon, authenticated;
revoke execute on function public.chiudi_o_avvia_lavoro(text, public.stato_lavoro) from public, anon;
revoke execute on function public.fn_ruolo(), public.fn_assegnato(text), public.fn_mfa(),
  public.fn_admin(), public.fn_staff(), public.fn_operaio() from public, anon;
grant execute on function public.fn_ruolo(), public.fn_assegnato(text), public.fn_mfa(),
  public.fn_admin(), public.fn_staff(), public.fn_operaio() to authenticated;


-- ---------------------------------------------------------------------
-- 7. Row Level Security
-- ---------------------------------------------------------------------

alter table public.profili              enable row level security;
alter table public.clienti              enable row level security;
alter table public.macchinari           enable row level security;
alter table public.costi_utenti         enable row level security;
alter table public.costi_macchinari     enable row level security;
alter table public.impostazioni         enable row level security;
alter table public.lavori               enable row level security;
alter table public.assegnazioni         enable row level security;
alter table public.registrazioni        enable row level security;
alter table public.uso_macchinari       enable row level security;
alter table public.registrazioni_costi  enable row level security;
alter table public.uso_macchinari_costi enable row level security;
alter table public.assenze              enable row level security;
alter table public.timbrature           enable row level security;

-- Profili: tutti gli utenti con 2FA vedono nomi e colori; scrive solo l'admin
create policy profili_sel on public.profili for select to authenticated using (public.fn_ruolo() is not null);
create policy profili_adm on public.profili for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

-- Clienti: staff tutto; operaio solo i clienti dei suoi lavori
create policy clienti_sel on public.clienti for select to authenticated using (
  public.fn_staff() or exists (
    select 1 from public.lavori l where l.cliente_id = clienti.id and public.fn_assegnato(l.id)
  )
);
create policy clienti_adm on public.clienti for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

-- Macchinari (solo nomi): tutti leggono, l'admin scrive
create policy macchinari_sel on public.macchinari for select to authenticated using (public.fn_ruolo() is not null);
create policy macchinari_adm on public.macchinari for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

-- Tabelle costi: lettura staff, scrittura admin. Nessuna policy per l'operaio.
create policy costi_utenti_sel     on public.costi_utenti     for select to authenticated using (public.fn_staff());
create policy costi_utenti_adm     on public.costi_utenti     for all    to authenticated using (public.fn_admin()) with check (public.fn_admin());
create policy costi_macchinari_sel on public.costi_macchinari for select to authenticated using (public.fn_staff());
create policy costi_macchinari_adm on public.costi_macchinari for all    to authenticated using (public.fn_admin()) with check (public.fn_admin());
create policy impostazioni_sel     on public.impostazioni     for select to authenticated using (public.fn_staff());
create policy impostazioni_adm     on public.impostazioni     for all    to authenticated using (public.fn_admin()) with check (public.fn_admin());
create policy reg_costi_sel        on public.registrazioni_costi  for select to authenticated using (public.fn_staff());
create policy reg_costi_adm        on public.registrazioni_costi  for all    to authenticated using (public.fn_admin()) with check (public.fn_admin());
create policy uso_costi_sel        on public.uso_macchinari_costi for select to authenticated using (public.fn_staff());
create policy uso_costi_adm        on public.uso_macchinari_costi for all    to authenticated using (public.fn_admin()) with check (public.fn_admin());

-- Lavori: staff vede tutto; operaio solo i suoi. Crea e modifica solo l'admin.
create policy lavori_sel on public.lavori for select to authenticated using (public.fn_staff() or public.fn_assegnato(id));
create policy lavori_adm on public.lavori for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

-- Assegnazioni: l'operaio vede la squadra dei suoi lavori
create policy assegnazioni_sel on public.assegnazioni for select to authenticated using (public.fn_staff() or public.fn_assegnato(lavoro_id));
create policy assegnazioni_adm on public.assegnazioni for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

-- Registrazioni: l'operaio vede quelle dei suoi lavori e inserisce solo le proprie,
-- nei giorni del lavoro. L'admin puo' tutto.
create policy registrazioni_sel on public.registrazioni for select to authenticated using (public.fn_staff() or public.fn_assegnato(lavoro_id));
create policy registrazioni_ins_op on public.registrazioni for insert to authenticated with check (
  public.fn_assegnato(lavoro_id) and operaio_id = auth.uid()
  and exists (select 1 from public.lavori l where l.id = lavoro_id and data between l.data_inizio and l.data_fine)
);
create policy registrazioni_upd_op on public.registrazioni for update to authenticated
  using (public.fn_assegnato(lavoro_id) and operaio_id = auth.uid())
  with check (public.fn_assegnato(lavoro_id) and operaio_id = auth.uid());
create policy registrazioni_adm on public.registrazioni for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

-- Uso macchinari: segue la registrazione a cui appartiene
create policy uso_sel on public.uso_macchinari for select to authenticated using (
  exists (select 1 from public.registrazioni r where r.id = registrazione_id)
);
create policy uso_ins_op on public.uso_macchinari for insert to authenticated with check (
  exists (select 1 from public.registrazioni r where r.id = registrazione_id and r.operaio_id = auth.uid() and public.fn_assegnato(r.lavoro_id))
);
create policy uso_del_op on public.uso_macchinari for delete to authenticated using (
  exists (select 1 from public.registrazioni r where r.id = registrazione_id and r.operaio_id = auth.uid() and public.fn_assegnato(r.lavoro_id))
);
create policy uso_adm on public.uso_macchinari for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

-- Assenze: l'operaio vede le proprie; lo staff tutte; scrive l'admin
create policy assenze_sel on public.assenze for select to authenticated using (public.fn_staff() or (public.fn_operaio() and operaio_id = auth.uid()));
create policy assenze_adm on public.assenze for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

-- Timbrature: l'operaio inserisce e legge solo le proprie, non le modifica.
-- Lo staff le legge tutte; l'admin le approva o corregge.
create policy timbrature_sel on public.timbrature for select to authenticated using (public.fn_staff() or (public.fn_operaio() and operaio_id = auth.uid()));
create policy timbrature_ins on public.timbrature for insert to authenticated with check (public.fn_operaio() and operaio_id = auth.uid());
create policy timbrature_adm on public.timbrature for all to authenticated using (public.fn_admin()) with check (public.fn_admin());


-- ---------------------------------------------------------------------
-- 8. Viste (rispettano la RLS di chi le interroga)
--    Per l'operaio le colonne di costo risultano 0: le tabelle costi
--    per lui sono vuote. L'app comunque non gli mostra queste pagine.
-- ---------------------------------------------------------------------

-- 8a. Bollettini: un totale per lavoro (importi arrotondati a 5 centesimi)
create view public.v_bollettini with (security_invoker = true) as
with ore as (
  select r.lavoro_id,
         sum(r.minuti) as minuti, sum(r.km) as km,
         (round(sum(r.minuti / 60.0 * coalesce(c.tariffa_operaio, 0)) * 20) / 20)::numeric(10,2) as importo_lavoro,
         (round(sum(r.km * coalesce(c.tariffa_km, 0)) * 20) / 20)::numeric(10,2) as importo_trasferta
  from public.registrazioni r
  left join public.registrazioni_costi c on c.registrazione_id = r.id
  group by r.lavoro_id
),
mac as (
  select r.lavoro_id,
         (round(sum(u.minuti / 60.0 * coalesce(uc.tariffa_oraria, 0)) * 20) / 20)::numeric(10,2) as importo_macchinari
  from public.uso_macchinari u
  join public.registrazioni r on r.id = u.registrazione_id
  left join public.uso_macchinari_costi uc on uc.uso_id = u.id
  group by r.lavoro_id
)
select l.id, l.data_inizio, l.data_fine, l.stato, l.descrizione,
       cl.nome as cliente, cl.indirizzo,
       coalesce(o.minuti, 0)::int as minuti, coalesce(o.km, 0) as km,
       coalesce(o.importo_lavoro, 0)::numeric(10,2) as importo_lavoro,
       coalesce(m.importo_macchinari, 0)::numeric(10,2) as importo_macchinari,
       coalesce(o.importo_trasferta, 0)::numeric(10,2) as importo_trasferta,
       (coalesce(o.importo_lavoro, 0) + coalesce(m.importo_macchinari, 0) + coalesce(o.importo_trasferta, 0))::numeric(10,2) as totale
from public.lavori l
join public.clienti cl on cl.id = l.cliente_id
left join ore o on o.lavoro_id = l.id
left join mac m on m.lavoro_id = l.id;

-- 8b. Ore per operaio e giorno: coppie inizio-fine delle timbrature
--     confrontate con le ore scritte nei bollettini.
create view public.v_ore_giorno with (security_invoker = true) as
with t as (
  select operaio_id,
         (momento at time zone 'Europe/Zurich')::date as giorno,
         momento, tipo, corretta,
         lead(tipo)    over w as tipo_succ,
         lead(momento) over w as momento_succ,
         lag(tipo)     over w as tipo_prec,
         lag(momento)  over w as momento_prec
  from public.timbrature
  window w as (partition by operaio_id, (momento at time zone 'Europe/Zurich')::date order by momento)
),
timb as (
  select operaio_id, giorno,
         min(momento) filter (where tipo = 'inizio') as primo_inizio,
         max(momento) filter (where tipo = 'fine')   as ultima_fine,
         coalesce(round(sum(extract(epoch from momento_succ - momento) / 60) filter (where tipo = 'inizio' and tipo_succ = 'fine')), 0)::int as minuti_timbrati,
         coalesce(round(sum(extract(epoch from momento - momento_prec) / 60) filter (where tipo = 'inizio' and tipo_prec = 'fine')), 0)::int as minuti_pausa,
         bool_or(corretta) as con_correzioni,
         bool_or(tipo = 'inizio' and tipo_succ is null) as turno_aperto
  from t group by operaio_id, giorno
),
boll as (
  select operaio_id, data as giorno, sum(minuti)::int as minuti_bollettini
  from public.registrazioni group by operaio_id, data
)
select coalesce(timb.operaio_id, boll.operaio_id) as operaio_id,
       coalesce(timb.giorno, boll.giorno) as giorno,
       timb.primo_inizio, timb.ultima_fine,
       coalesce(timb.minuti_timbrati, 0) as minuti_timbrati,
       coalesce(timb.minuti_pausa, 0) as minuti_pausa,
       coalesce(boll.minuti_bollettini, 0) as minuti_bollettini,
       coalesce(timb.minuti_timbrati, 0) - coalesce(boll.minuti_bollettini, 0) as differenza,
       coalesce(timb.con_correzioni, false) as con_correzioni,
       coalesce(timb.turno_aperto, false) as turno_aperto,
       exists (select 1 from public.assenze a
               where a.operaio_id = coalesce(timb.operaio_id, boll.operaio_id)
                 and coalesce(timb.giorno, boll.giorno) between a.dal and a.al) as in_assenza
from timb full join boll on boll.operaio_id = timb.operaio_id and boll.giorno = timb.giorno;

-- 8c. Totali per mese: resoconto mensile (1 riga) e annuale (12 righe)
create view public.v_ore_mese with (security_invoker = true) as
select operaio_id,
       date_trunc('month', giorno)::date as mese,
       count(*) filter (where minuti_timbrati > 0) as giorni_lavorati,
       sum(minuti_timbrati)::int   as minuti_timbrati,
       sum(minuti_pausa)::int      as minuti_pausa,
       sum(minuti_bollettini)::int as minuti_bollettini,
       sum(differenza)::int        as differenza,
       count(*) filter (where con_correzioni) as giorni_con_correzioni
from public.v_ore_giorno
group by operaio_id, date_trunc('month', giorno);

-- 8d. Giorni di assenza lavorativi (lun-ven) per mese
create view public.v_assenze_mese with (security_invoker = true) as
select a.operaio_id, a.tipo,
       date_trunc('month', d)::date as mese,
       count(*) as giorni
from public.assenze a
cross join lateral generate_series(a.dal, a.al, interval '1 day') d
where extract(isodow from d) < 6
group by a.operaio_id, a.tipo, date_trunc('month', d);

-- Esempi
-- Bollettini di settembre 2026:
--   select * from v_bollettini where data_inizio between '2026-09-01' and '2026-09-30' and minuti > 0 order by data_inizio, id;
-- Resoconto mensile di un operaio:
--   select * from v_ore_giorno where operaio_id = '<uuid>' and giorno between '2026-09-01' and '2026-09-30' order by giorno;
-- Resoconto annuale:
--   select * from v_ore_mese where operaio_id = '<uuid>' and mese between '2026-01-01' and '2026-12-01' order by mese;

-- ---------------------------------------------------------------------
-- 9. Nome utente per il login (account creati dall'amministratore)
--    In Supabase Auth l'indirizzo e' interno: <username>@utenti.gestionale-giardiniere.ch
--    Nessuna email viene inviata. Creazione, cambio password, reset 2FA e
--    blocco degli account passano dalla Edge Function "gestione-utenti".
-- ---------------------------------------------------------------------
alter table public.profili add column username text unique
  check (username ~ '^[a-z0-9._-]{3,30}$');

create or replace function public.trg_nuovo_utente()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profili (id, nome, cognome, username)
  values (
    new.id,
    coalesce(nullif(new.raw_user_meta_data ->> 'nome', ''), split_part(new.email, '@', 1)),
    coalesce(new.raw_user_meta_data ->> 'cognome', ''),
    lower(split_part(new.email, '@', 1))
  )
  on conflict (id) do nothing;
  return new;
end;
$$;
revoke execute on function public.trg_nuovo_utente() from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- 10. Password: solo l'amministratore (tramite la funzione) o voi dal database
--     L'utente non puo' cambiare la propria password, nemmeno chiamando l'API a mano.
-- ---------------------------------------------------------------------
create table public.password_autorizzazioni (
  user_id      uuid primary key references auth.users(id) on delete cascade,
  valido_fino  timestamptz not null
);
alter table public.password_autorizzazioni enable row level security;
revoke all on public.password_autorizzazioni from anon, authenticated;

create or replace function public.fn_consuma_autorizzazione_pw(p_user uuid)
returns boolean language plpgsql security definer set search_path = public
as $$
declare v_ok uuid;
begin
  delete from public.password_autorizzazioni
  where user_id = p_user and valido_fino > now()
  returning user_id into v_ok;
  return v_ok is not null;
end;
$$;
revoke execute on function public.fn_consuma_autorizzazione_pw(uuid) from public, anon, authenticated;
grant execute on function public.fn_consuma_autorizzazione_pw(uuid) to supabase_auth_admin;

create or replace function public.trg_blocca_cambio_password()
returns trigger language plpgsql security invoker set search_path = public
as $$
begin
  if new.encrypted_password is not distinct from old.encrypted_password then
    return new;
  end if;
  if current_user in ('postgres', 'supabase_admin') then   -- voi dal database
    return new;
  end if;
  if public.fn_consuma_autorizzazione_pw(new.id) then        -- admin tramite gestione-utenti
    return new;
  end if;
  raise exception 'Il cambio password e'' riservato all''amministratore' using errcode = '42501';
end;
$$;
revoke execute on function public.trg_blocca_cambio_password() from public, anon, authenticated;
grant execute on function public.trg_blocca_cambio_password() to supabase_auth_admin;
grant usage on schema public to supabase_auth_admin;

create trigger blocca_cambio_password
before update of encrypted_password on auth.users
for each row execute function public.trg_blocca_cambio_password();

-- ---------------------------------------------------------------------
-- 11. Interruttore 2FA (0 = spento, 1 = obbligatorio) e assenze lun-ven
-- ---------------------------------------------------------------------
insert into public.impostazioni (chiave, valore) values ('richiedi_2fa', 0)
on conflict (chiave) do update set valore = excluded.valore;

create or replace function public.fn_mfa()
returns boolean language sql stable security definer set search_path = public
as $$
  select case
    when coalesce((select valore from public.impostazioni where chiave = 'richiedi_2fa'), 0) = 0 then true
    else coalesce(auth.jwt() ->> 'aal', '') = 'aal2'
  end;
$$;
revoke execute on function public.fn_mfa() from public, anon;
grant execute on function public.fn_mfa() to authenticated;
-- Per accendere il 2FA: update public.impostazioni set valore = 1 where chiave = 'richiedi_2fa';

-- Assenze contate da lunedi' a venerdi' (il sabato si puo' lavorare ma non conta come assenza)
create or replace view public.v_assenze_mese with (security_invoker = true) as
select a.operaio_id, a.tipo,
       date_trunc('month', d)::date as mese,
       count(*) as giorni
from public.assenze a
cross join lateral generate_series(a.dal, a.al, interval '1 day') d
where extract(isodow from d) < 6
group by a.operaio_id, a.tipo, date_trunc('month', d);

-- ---------------------------------------------------------------------
-- 12. Approvazione dei bollettini
--     Un lavoro completato va approvato dall'amministratore prima che
--     l'amministrazione possa vederlo e scaricarlo. Se cambiano ore o
--     macchinari, o il lavoro non e' piu' completato, l'approvazione decade.
-- ---------------------------------------------------------------------
alter table public.lavori
  add column approvato_da uuid references public.profili(id),
  add column approvato_il timestamptz,
  add constraint lavori_approvato_solo_completato check (approvato_il is null or stato = 'completato');

drop policy lavori_sel on public.lavori;
create policy lavori_sel on public.lavori for select to authenticated using (
  public.fn_admin()
  or (public.fn_staff() and approvato_il is not null)   -- amministrazione: solo approvati
  or public.fn_assegnato(id)
);

create or replace function public.approva_bollettino(p_lavoro_id text, p_approva boolean default true)
returns void language plpgsql security definer set search_path = public
as $$
begin
  if not public.fn_admin() then
    raise exception 'Solo l''amministratore puo'' approvare i bollettini';
  end if;
  if p_approva then
    update public.lavori set approvato_da = auth.uid(), approvato_il = now()
    where id = p_lavoro_id and stato = 'completato';
    if not found then raise exception 'Si possono approvare solo lavori completati'; end if;
  else
    update public.lavori set approvato_da = null, approvato_il = null where id = p_lavoro_id;
  end if;
end;
$$;
revoke execute on function public.approva_bollettino(text, boolean) from public, anon;
grant execute on function public.approva_bollettino(text, boolean) to authenticated;

create or replace function public.trg_ritira_approvazione_reg()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  update public.lavori set approvato_da = null, approvato_il = null
  where id in (coalesce(new.lavoro_id, old.lavoro_id), coalesce(old.lavoro_id, new.lavoro_id))
    and approvato_il is not null;
  return null;
end;
$$;
create trigger ritira_approvazione_reg after insert or update or delete on public.registrazioni
for each row execute function public.trg_ritira_approvazione_reg();

create or replace function public.trg_ritira_approvazione_uso()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  update public.lavori l set approvato_da = null, approvato_il = null
  from public.registrazioni r
  where r.id = coalesce(new.registrazione_id, old.registrazione_id)
    and l.id = r.lavoro_id and l.approvato_il is not null;
  return null;
end;
$$;
create trigger ritira_approvazione_uso after insert or update or delete on public.uso_macchinari
for each row execute function public.trg_ritira_approvazione_uso();

create or replace function public.trg_ritira_approvazione_stato()
returns trigger language plpgsql set search_path = public
as $$
begin
  if new.stato <> 'completato' then
    new.approvato_da := null;
    new.approvato_il := null;
  end if;
  return new;
end;
$$;
create trigger ritira_approvazione_stato before update of stato on public.lavori
for each row execute function public.trg_ritira_approvazione_stato();

revoke execute on function public.trg_ritira_approvazione_reg(), public.trg_ritira_approvazione_uso(),
  public.trg_ritira_approvazione_stato() from public, anon, authenticated;

-- Vista bollettini con lo stato di approvazione (colonne in fondo)
create or replace view public.v_bollettini with (security_invoker = true) as
with ore as (
  select r.lavoro_id,
         sum(r.minuti) as minuti, sum(r.km) as km,
         (round(sum(r.minuti / 60.0 * coalesce(c.tariffa_operaio, 0)) * 20) / 20)::numeric(10,2) as importo_lavoro,
         (round(sum(r.km * coalesce(c.tariffa_km, 0)) * 20) / 20)::numeric(10,2) as importo_trasferta
  from public.registrazioni r
  left join public.registrazioni_costi c on c.registrazione_id = r.id
  group by r.lavoro_id
),
mac as (
  select r.lavoro_id,
         (round(sum(u.minuti / 60.0 * coalesce(uc.tariffa_oraria, 0)) * 20) / 20)::numeric(10,2) as importo_macchinari
  from public.uso_macchinari u
  join public.registrazioni r on r.id = u.registrazione_id
  left join public.uso_macchinari_costi uc on uc.uso_id = u.id
  group by r.lavoro_id
)
select l.id, l.data_inizio, l.data_fine, l.stato, l.descrizione,
       cl.nome as cliente, cl.indirizzo,
       coalesce(o.minuti, 0)::int as minuti, coalesce(o.km, 0) as km,
       coalesce(o.importo_lavoro, 0)::numeric(10,2) as importo_lavoro,
       coalesce(m.importo_macchinari, 0)::numeric(10,2) as importo_macchinari,
       coalesce(o.importo_trasferta, 0)::numeric(10,2) as importo_trasferta,
       (coalesce(o.importo_lavoro, 0) + coalesce(m.importo_macchinari, 0) + coalesce(o.importo_trasferta, 0))::numeric(10,2) as totale,
       l.approvato_il, l.approvato_da
from public.lavori l
join public.clienti cl on cl.id = l.cliente_id
left join ore o on o.lavoro_id = l.id
left join mac m on m.lavoro_id = l.id;

-- ---------------------------------------------------------------------
-- 13. Verifica ore e storico delle modifiche manuali
--     Chi modifica una registrazione non sua (l'amministratore) deve indicare
--     il motivo; ogni modifica o eliminazione resta nello storico, visibile
--     allo staff e all'operaio interessato. Le modifiche ritirano anche
--     l'approvazione del bollettino (sezione 12).
-- ---------------------------------------------------------------------
alter table public.registrazioni add column motivo_modifica text not null default '';

create table public.registrazioni_storico (
  id                bigint generated always as identity primary key,
  registrazione_id  bigint not null,
  lavoro_id         text not null,
  operaio_id        uuid not null,
  operazione        text not null check (operazione in ('modifica', 'eliminazione', 'macchinari')),
  modificato_da     uuid,
  modificato_il     timestamptz not null default now(),
  motivo            text not null default '',
  prima             jsonb,
  dopo              jsonb
);
create index registrazioni_storico_lavoro_idx on public.registrazioni_storico (lavoro_id);
create index registrazioni_storico_reg_idx on public.registrazioni_storico (registrazione_id);
alter table public.registrazioni_storico enable row level security;
create policy storico_sel on public.registrazioni_storico for select to authenticated using (
  public.fn_staff() or (public.fn_operaio() and operaio_id = auth.uid())
);

create or replace function public.trg_registrazioni_motivo()
returns trigger language plpgsql set search_path = public
as $$
begin
  if (old.minuti, old.km, old.data) is distinct from (new.minuti, new.km, new.data)
     and auth.uid() is distinct from old.operaio_id
     and current_user not in ('postgres', 'supabase_admin')
     and coalesce(trim(new.motivo_modifica), '') = '' then
    raise exception 'Indica il motivo della modifica' using errcode = '23514';
  end if;
  return new;
end;
$$;
create trigger registrazioni_motivo before update on public.registrazioni
for each row execute function public.trg_registrazioni_motivo();

create or replace function public.trg_registrazioni_storico()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if tg_op = 'UPDATE' and (old.minuti, old.km, old.data, old.nota) is not distinct from (new.minuti, new.km, new.data, new.nota) then
    return null;
  end if;
  insert into public.registrazioni_storico (registrazione_id, lavoro_id, operaio_id, operazione, modificato_da, motivo, prima, dopo)
  values (old.id, old.lavoro_id, old.operaio_id,
          case when tg_op = 'DELETE' then 'eliminazione' else 'modifica' end,
          auth.uid(),
          case when tg_op = 'DELETE' then old.motivo_modifica else new.motivo_modifica end,
          to_jsonb(old) - 'motivo_modifica',
          case when tg_op = 'UPDATE' then to_jsonb(new) - 'motivo_modifica' end);
  return null;
end;
$$;
create trigger registrazioni_storico after update or delete on public.registrazioni
for each row execute function public.trg_registrazioni_storico();

create or replace function public.trg_uso_macchinari_storico()
returns trigger language plpgsql security definer set search_path = public
as $$
declare r public.registrazioni;
begin
  select * into r from public.registrazioni where id = coalesce(new.registrazione_id, old.registrazione_id);
  if r.id is null then return null; end if;
  insert into public.registrazioni_storico (registrazione_id, lavoro_id, operaio_id, operazione, modificato_da, motivo, prima, dopo)
  values (r.id, r.lavoro_id, r.operaio_id, 'macchinari', auth.uid(), r.motivo_modifica,
          case when tg_op <> 'INSERT' then to_jsonb(old) end,
          case when tg_op <> 'DELETE' then to_jsonb(new) end);
  return null;
end;
$$;
create trigger uso_macchinari_storico after update or delete on public.uso_macchinari
for each row execute function public.trg_uso_macchinari_storico();

revoke execute on function public.trg_registrazioni_motivo(), public.trg_registrazioni_storico(),
  public.trg_uso_macchinari_storico() from public, anon, authenticated;

-- Verifica ore: ogni registrazione accanto alle timbrature dello stesso operaio e giorno
create or replace view public.v_verifica_ore with (security_invoker = true) as
select r.id as registrazione_id, r.lavoro_id, r.operaio_id, r.data,
       r.minuti as minuti_qui,
       g.minuti_timbrati, g.minuti_bollettini as minuti_scritti_nel_giorno,
       case when g.minuti_timbrati > 0 and not g.turno_aperto then g.differenza end as differenza,
       (coalesce(g.minuti_timbrati, 0) = 0) as senza_timbrature,
       coalesce(g.con_correzioni, false) as timbrature_corrette,
       exists (select 1 from public.registrazioni_storico s where s.registrazione_id = r.id) as modificata
from public.registrazioni r
left join public.v_ore_giorno g on g.operaio_id = r.operaio_id and g.giorno = r.data;

-- ---------------------------------------------------------------------
-- 14. Qualifiche dei giardinieri e tempo per persona
--     Giardiniere capo, Giardiniere diplomato, Giardiniere, Apprendista.
--     La qualifica decide la tariffa ed e' copiata su ogni registrazione.
--     Ogni giardiniere ha il proprio tempo; il capo assegnato al lavoro
--     puo' inserirlo per tutta la squadra. Il bollettino riporta, per
--     giornata, numero di giardinieri, qualifica e tempo (senza nomi).
-- ---------------------------------------------------------------------
create table public.qualifiche (
  id      smallint primary key,
  nome    text not null unique,
  ordine  smallint not null
);
insert into public.qualifiche (id, nome, ordine) values
  (1, 'Giardiniere capo', 1),
  (2, 'Giardiniere diplomato', 2),
  (3, 'Giardiniere', 3),
  (4, 'Apprendista', 4);
alter table public.qualifiche enable row level security;
create policy qualifiche_sel on public.qualifiche for select to authenticated using (public.fn_ruolo() is not null);
create policy qualifiche_adm on public.qualifiche for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

create table public.costi_qualifiche (
  id              bigint generated always as identity primary key,
  qualifica_id    smallint not null references public.qualifiche(id),
  tariffa_oraria  numeric(8,2) not null check (tariffa_oraria >= 0),
  valido_dal      date not null default current_date,
  unique (qualifica_id, valido_dal)
);
alter table public.costi_qualifiche enable row level security;
create policy costi_qualifiche_sel on public.costi_qualifiche for select to authenticated using (public.fn_staff());
create policy costi_qualifiche_adm on public.costi_qualifiche for all to authenticated using (public.fn_admin()) with check (public.fn_admin());
-- Tariffe da inserire dall'amministratore, ad esempio:
-- insert into public.costi_qualifiche (qualifica_id, tariffa_oraria, valido_dal) values (1, 78, '2026-01-01'), (2, 68, '2026-01-01'), (3, 60, '2026-01-01'), (4, 38, '2026-01-01');

alter table public.profili add column qualifica_id smallint references public.qualifiche(id) default 3;
alter table public.registrazioni add column qualifica_id smallint references public.qualifiche(id);
create index registrazioni_qualifica_idx on public.registrazioni (qualifica_id);
create index profili_qualifica_idx on public.profili (qualifica_id);

create or replace function public.trg_registrazioni_qualifica()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if new.qualifica_id is null then
    select qualifica_id into new.qualifica_id from public.profili where id = new.operaio_id;
  end if;
  return new;
end;
$$;
create trigger registrazioni_qualifica before insert on public.registrazioni
for each row execute function public.trg_registrazioni_qualifica();
revoke execute on function public.trg_registrazioni_qualifica() from public, anon, authenticated;

-- Tariffa copiata al salvataggio: eccezione personale (costi_utenti) se esiste, altrimenti quella della qualifica
create or replace function public.trg_registrazioni_costi()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.registrazioni_costi (registrazione_id, tariffa_operaio, tariffa_km)
  values (
    new.id,
    coalesce(
      (select tariffa_oraria from public.costi_utenti
        where utente_id = new.operaio_id and valido_dal <= new.data
        order by valido_dal desc limit 1),
      (select tariffa_oraria from public.costi_qualifiche
        where qualifica_id = new.qualifica_id and valido_dal <= new.data
        order by valido_dal desc limit 1),
      0),
    coalesce((select valore from public.impostazioni where chiave = 'trasferta_chf_km'), 0)
  );
  return new;
end;
$$;

create or replace function public.fn_capo()
returns boolean language sql stable security definer set search_path = public
as $$
  select public.fn_operaio() and exists (select 1 from public.profili where id = auth.uid() and qualifica_id = 1);
$$;
revoke execute on function public.fn_capo() from public, anon;
grant execute on function public.fn_capo() to authenticated;

create or replace function public.fn_in_squadra(p_lavoro_id text, p_operaio uuid)
returns boolean language sql stable security definer set search_path = public
as $$
  select exists (select 1 from public.assegnazioni where lavoro_id = p_lavoro_id and operaio_id = p_operaio);
$$;
revoke execute on function public.fn_in_squadra(text, uuid) from public, anon;
grant execute on function public.fn_in_squadra(text, uuid) to authenticated;

create policy registrazioni_ins_capo on public.registrazioni for insert to authenticated with check (
  public.fn_capo() and public.fn_assegnato(lavoro_id) and public.fn_in_squadra(lavoro_id, operaio_id)
  and exists (select 1 from public.lavori l where l.id = lavoro_id and data between l.data_inizio and l.data_fine)
);
create policy registrazioni_upd_capo on public.registrazioni for update to authenticated
  using (public.fn_capo() and public.fn_assegnato(lavoro_id))
  with check (public.fn_capo() and public.fn_assegnato(lavoro_id) and public.fn_in_squadra(lavoro_id, operaio_id));
create policy uso_ins_capo on public.uso_macchinari for insert to authenticated with check (
  public.fn_capo() and exists (select 1 from public.registrazioni r where r.id = registrazione_id and public.fn_assegnato(r.lavoro_id))
);

create or replace view public.v_bollettino_giornate with (security_invoker = true) as
select r.lavoro_id, r.data, q.ordine, q.nome as qualifica, r.minuti
from public.registrazioni r
join public.qualifiche q on q.id = r.qualifica_id;

create or replace view public.v_bollettino_qualifiche with (security_invoker = true) as
select r.lavoro_id, q.ordine, q.nome as qualifica,
       count(distinct r.operaio_id) as persone,
       sum(r.minuti)::int as minuti,
       (round(sum(r.minuti / 60.0 * coalesce(c.tariffa_operaio, 0)) * 20) / 20)::numeric(10,2) as importo
from public.registrazioni r
join public.qualifiche q on q.id = r.qualifica_id
left join public.registrazioni_costi c on c.registrazione_id = r.id
group by r.lavoro_id, q.ordine, q.nome;

-- ---------------------------------------------------------------------
-- 15. Correzione ed eliminazione delle registrazioni, luogo timbratura
--     L'operaio corregge ed elimina le proprie ore, il capo quelle della
--     squadra; chi tocca le ore di un altro deve indicare il motivo
--     (motivo_modifica). Tutto finisce in registrazioni_storico.
--     Luogo della timbratura: solo Magazzino o Cantiere (lavoro_id collega il cantiere).
-- ---------------------------------------------------------------------
create policy registrazioni_del_op on public.registrazioni for delete to authenticated
  using (public.fn_assegnato(lavoro_id) and operaio_id = auth.uid());
create policy registrazioni_del_capo on public.registrazioni for delete to authenticated
  using (public.fn_capo() and public.fn_assegnato(lavoro_id));
create policy uso_del_capo on public.uso_macchinari for delete to authenticated using (
  public.fn_capo() and exists (select 1 from public.registrazioni r where r.id = registrazione_id and public.fn_assegnato(r.lavoro_id))
);

create or replace function public.trg_registrazioni_motivo_del()
returns trigger language plpgsql set search_path = public
as $$
begin
  if auth.uid() is distinct from old.operaio_id
     and current_user not in ('postgres', 'supabase_admin')
     and coalesce(trim(old.motivo_modifica), '') = '' then
    raise exception 'Indica il motivo dell''eliminazione' using errcode = '23514';
  end if;
  return old;
end;
$$;
create trigger registrazioni_motivo_del before delete on public.registrazioni
for each row execute function public.trg_registrazioni_motivo_del();
revoke execute on function public.trg_registrazioni_motivo_del() from public, anon, authenticated;

update public.timbrature set luogo = 'Cantiere' where luogo not in ('Magazzino', 'Cantiere');
alter table public.timbrature add constraint timbrature_luogo_check check (luogo in ('Magazzino', 'Cantiere'));

-- ---------------------------------------------------------------------
-- 16. Blocco dopo il completamento, trasferta per lavoro, tassa discarica
--     Lavoro completato (o approvato): ore e macchinari modificabili solo
--     dall'amministratore. Trasferta al km, forfait per giornata o nessuna
--     (predefinita nelle impostazioni, modificabile per lavoro). Tassa
--     discarica una tantum: quantita' visibile alla squadra, importo allo staff.
-- ---------------------------------------------------------------------
create or replace function public.fn_lavoro_aperto(p_lavoro_id text)
returns boolean language sql stable security definer set search_path = public
as $$ select coalesce((select stato <> 'completato' from public.lavori where id = p_lavoro_id), false); $$;
revoke execute on function public.fn_lavoro_aperto(text) from public, anon;
grant execute on function public.fn_lavoro_aperto(text) to authenticated;

drop policy registrazioni_ins_op on public.registrazioni;
create policy registrazioni_ins_op on public.registrazioni for insert to authenticated with check (
  public.fn_assegnato(lavoro_id) and public.fn_lavoro_aperto(lavoro_id) and operaio_id = auth.uid()
  and exists (select 1 from public.lavori l where l.id = lavoro_id and data between l.data_inizio and l.data_fine)
);
drop policy registrazioni_upd_op on public.registrazioni;
create policy registrazioni_upd_op on public.registrazioni for update to authenticated
  using (public.fn_assegnato(lavoro_id) and public.fn_lavoro_aperto(lavoro_id) and operaio_id = auth.uid())
  with check (public.fn_assegnato(lavoro_id) and public.fn_lavoro_aperto(lavoro_id) and operaio_id = auth.uid());
drop policy registrazioni_del_op on public.registrazioni;
create policy registrazioni_del_op on public.registrazioni for delete to authenticated
  using (public.fn_assegnato(lavoro_id) and public.fn_lavoro_aperto(lavoro_id) and operaio_id = auth.uid());
drop policy registrazioni_ins_capo on public.registrazioni;
create policy registrazioni_ins_capo on public.registrazioni for insert to authenticated with check (
  public.fn_capo() and public.fn_assegnato(lavoro_id) and public.fn_lavoro_aperto(lavoro_id) and public.fn_in_squadra(lavoro_id, operaio_id)
  and exists (select 1 from public.lavori l where l.id = lavoro_id and data between l.data_inizio and l.data_fine)
);
drop policy registrazioni_upd_capo on public.registrazioni;
create policy registrazioni_upd_capo on public.registrazioni for update to authenticated
  using (public.fn_capo() and public.fn_assegnato(lavoro_id) and public.fn_lavoro_aperto(lavoro_id))
  with check (public.fn_capo() and public.fn_assegnato(lavoro_id) and public.fn_lavoro_aperto(lavoro_id) and public.fn_in_squadra(lavoro_id, operaio_id));
drop policy registrazioni_del_capo on public.registrazioni;
create policy registrazioni_del_capo on public.registrazioni for delete to authenticated
  using (public.fn_capo() and public.fn_assegnato(lavoro_id) and public.fn_lavoro_aperto(lavoro_id));

drop policy uso_ins_op on public.uso_macchinari;
create policy uso_ins_op on public.uso_macchinari for insert to authenticated with check (
  exists (select 1 from public.registrazioni r where r.id = registrazione_id and r.operaio_id = auth.uid()
          and public.fn_assegnato(r.lavoro_id) and public.fn_lavoro_aperto(r.lavoro_id))
);
drop policy uso_del_op on public.uso_macchinari;
create policy uso_del_op on public.uso_macchinari for delete to authenticated using (
  exists (select 1 from public.registrazioni r where r.id = registrazione_id and r.operaio_id = auth.uid()
          and public.fn_assegnato(r.lavoro_id) and public.fn_lavoro_aperto(r.lavoro_id))
);
drop policy uso_ins_capo on public.uso_macchinari;
create policy uso_ins_capo on public.uso_macchinari for insert to authenticated with check (
  public.fn_capo() and exists (select 1 from public.registrazioni r where r.id = registrazione_id
                               and public.fn_assegnato(r.lavoro_id) and public.fn_lavoro_aperto(r.lavoro_id))
);
drop policy uso_del_capo on public.uso_macchinari;
create policy uso_del_capo on public.uso_macchinari for delete to authenticated using (
  public.fn_capo() and exists (select 1 from public.registrazioni r where r.id = registrazione_id
                               and public.fn_assegnato(r.lavoro_id) and public.fn_lavoro_aperto(r.lavoro_id))
);

-- impostazioni.trasferta_tipo_predefinito: 1 = al km, 2 = forfait, 0 = nessuna
insert into public.impostazioni (chiave, valore) values ('trasferta_tipo_predefinito', 1), ('trasferta_forfait_chf', 0)
on conflict (chiave) do nothing;
alter table public.lavori add column trasferta_tipo text check (trasferta_tipo in ('km', 'forfait', 'nessuna'));   -- null = predefinita
alter table public.registrazioni add column trasferta boolean not null default false;   -- giornata con trasferta (conta per il forfait)
alter table public.registrazioni_costi add column tariffa_forfait numeric(8,2) not null default 0;

create or replace function public.trg_registrazioni_costi()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.registrazioni_costi (registrazione_id, tariffa_operaio, tariffa_km, tariffa_forfait)
  values (
    new.id,
    coalesce(
      (select tariffa_oraria from public.costi_utenti
        where utente_id = new.operaio_id and valido_dal <= new.data
        order by valido_dal desc limit 1),
      (select tariffa_oraria from public.costi_qualifiche
        where qualifica_id = new.qualifica_id and valido_dal <= new.data
        order by valido_dal desc limit 1),
      0),
    coalesce((select valore from public.impostazioni where chiave = 'trasferta_chf_km'), 0),
    coalesce((select valore from public.impostazioni where chiave = 'trasferta_forfait_chf'), 0)
  );
  return new;
end;
$$;

alter table public.lavori
  add column discarica_quantita numeric(10,2) check (discarica_quantita > 0),
  add column discarica_unita text check (discarica_unita in ('kg', 'm3'));

create table public.lavori_costi_extra (
  lavoro_id      text primary key references public.lavori(id) on delete cascade on update cascade,
  discarica_chf  numeric(10,2) not null default 0 check (discarica_chf >= 0)
);
alter table public.lavori_costi_extra enable row level security;
create policy costi_extra_sel on public.lavori_costi_extra for select to authenticated using (public.fn_staff());
create policy costi_extra_adm on public.lavori_costi_extra for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

create or replace function public.imposta_discarica(p_lavoro_id text, p_quantita numeric, p_unita text)
returns void language plpgsql security definer set search_path = public
as $$
begin
  if not (public.fn_admin() or (public.fn_assegnato(p_lavoro_id) and public.fn_lavoro_aperto(p_lavoro_id))) then
    raise exception 'Non autorizzato';
  end if;
  update public.lavori
     set discarica_quantita = nullif(p_quantita, 0),
         discarica_unita = case when coalesce(p_quantita, 0) > 0 then p_unita end
   where id = p_lavoro_id;
end;
$$;
revoke execute on function public.imposta_discarica(text, numeric, text) from public, anon;
grant execute on function public.imposta_discarica(text, numeric, text) to authenticated;

create or replace function public.trg_ritira_approvazione_extra_lavoro()
returns trigger language plpgsql set search_path = public
as $$
begin
  if (old.trasferta_tipo, old.discarica_quantita, old.discarica_unita)
     is distinct from (new.trasferta_tipo, new.discarica_quantita, new.discarica_unita) then
    new.approvato_da := null; new.approvato_il := null;
  end if;
  return new;
end;
$$;
create trigger ritira_approvazione_extra_lavoro before update on public.lavori
for each row execute function public.trg_ritira_approvazione_extra_lavoro();

create or replace function public.trg_ritira_approvazione_costi_extra()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  update public.lavori set approvato_da = null, approvato_il = null
  where id = coalesce(new.lavoro_id, old.lavoro_id) and approvato_il is not null;
  return null;
end;
$$;
create trigger ritira_approvazione_costi_extra after insert or update or delete on public.lavori_costi_extra
for each row execute function public.trg_ritira_approvazione_costi_extra();

revoke execute on function public.trg_ritira_approvazione_extra_lavoro(), public.trg_ritira_approvazione_costi_extra()
  from public, anon, authenticated;

drop view public.v_bollettini;
create view public.v_bollettini with (security_invoker = true) as
with ore as (
  select r.lavoro_id,
         sum(r.minuti) as minuti, sum(r.km) as km,
         (round(sum(r.minuti / 60.0 * coalesce(c.tariffa_operaio, 0)) * 20) / 20)::numeric(10,2) as importo_lavoro,
         (round(sum(r.km * coalesce(c.tariffa_km, 0)) * 20) / 20)::numeric(10,2) as importo_km,
         count(distinct r.data) filter (where r.trasferta or r.km > 0) as giornate_trasferta,
         max(coalesce(c.tariffa_forfait, 0)) as tariffa_forfait
  from public.registrazioni r
  left join public.registrazioni_costi c on c.registrazione_id = r.id
  group by r.lavoro_id
),
mac as (
  select r.lavoro_id,
         (round(sum(u.minuti / 60.0 * coalesce(uc.tariffa_oraria, 0)) * 20) / 20)::numeric(10,2) as importo_macchinari
  from public.uso_macchinari u
  join public.registrazioni r on r.id = u.registrazione_id
  left join public.uso_macchinari_costi uc on uc.uso_id = u.id
  group by r.lavoro_id
),
base as (
  select l.*, cl.nome as cliente, cl.indirizzo, cl.telefono,
         coalesce(l.trasferta_tipo,
           case (select valore from public.impostazioni where chiave = 'trasferta_tipo_predefinito')
             when 2 then 'forfait' when 0 then 'nessuna' else 'km' end) as trasferta_modalita
  from public.lavori l
  join public.clienti cl on cl.id = l.cliente_id
)
select b.id, b.data_inizio, b.data_fine, b.stato, b.descrizione,
       b.cliente, b.indirizzo, b.telefono,
       coalesce(o.minuti, 0)::int as minuti,
       coalesce(o.km, 0) as km,
       b.trasferta_modalita,
       coalesce(o.giornate_trasferta, 0)::int as giornate_trasferta,
       coalesce(o.importo_lavoro, 0)::numeric(10,2) as importo_lavoro,
       coalesce(m.importo_macchinari, 0)::numeric(10,2) as importo_macchinari,
       (case b.trasferta_modalita
          when 'km' then coalesce(o.importo_km, 0)
          when 'forfait' then coalesce(o.giornate_trasferta, 0) * coalesce(o.tariffa_forfait, 0)
          else 0 end)::numeric(10,2) as importo_trasferta,
       b.discarica_quantita, b.discarica_unita,
       coalesce(x.discarica_chf, 0)::numeric(10,2) as importo_discarica,
       (coalesce(o.importo_lavoro, 0) + coalesce(m.importo_macchinari, 0)
        + case b.trasferta_modalita
            when 'km' then coalesce(o.importo_km, 0)
            when 'forfait' then coalesce(o.giornate_trasferta, 0) * coalesce(o.tariffa_forfait, 0)
            else 0 end
        + coalesce(x.discarica_chf, 0))::numeric(10,2) as totale,
       b.approvato_il, b.approvato_da
from base b
left join ore o on o.lavoro_id = b.id
left join mac m on m.lavoro_id = b.id
left join public.lavori_costi_extra x on x.lavoro_id = b.id;

-- ---------------------------------------------------------------------
-- 18. Fatture
--     Generate dall'amministrazione (o dall'amministratore) partendo dai
--     bollettini approvati. Importi e righe sono copiati nella fattura al
--     momento della creazione: cambiare le tariffe dopo non cambia le fatture.
--     Un bollettino fatturato e' bloccato (ore, macchinari, trasferta,
--     discarica, stato, approvazione) finche' la fattura non viene annullata.
--     Il numero di una fattura annullata non viene riutilizzato.
--     I valori di esempio si cambiano con UPDATE: le tabelle restano uguali.
-- ---------------------------------------------------------------------

-- 18a. Indirizzo di fatturazione del cliente (facoltativo: se vuoto si usa l'indirizzo)
alter table public.clienti
  add column fatt_nome     text,          -- es. "Fam. Bianchi" o ragione sociale
  add column fatt_via      text,
  add column fatt_npa      text,
  add column fatt_localita text,
  add column fatt_paese    text not null default 'CH',
  add column email         text;

-- 18b. Impostazioni della fatturazione: una sola riga
create table public.impostazioni_fattura (
  id                  boolean primary key default true check (id),
  ditta_nome          text not null default 'El Giardinee SA',
  ditta_via           text not null default 'Piaza de la Stazion 16',
  ditta_npa           text not null default '6557',
  ditta_localita      text not null default 'Cama',
  ditta_paese         text not null default 'CH',
  iban                text not null default 'CH00 0000 0000 0000 0000 0 (ESEMPIO)',  -- IBAN o QR-IBAN
  qr_iban             boolean not null default false,       -- true se l'IBAN e' un QR-IBAN (riferimento QR)
  banca               text not null default 'Banca di esempio',
  numero_iva          text not null default 'CHE-000.000.000 IVA (ESEMPIO)',
  aliquota_iva        numeric(5,2) not null default 8.1 check (aliquota_iva >= 0),
  giorni_pagamento    int not null default 30 check (giorni_pagamento >= 0),
  prefisso_numero     text not null default '2026-',
  prossimo_numero     int not null default 1 check (prossimo_numero >= 1),
  cifre_numero        int not null default 4 check (cifre_numero between 1 and 8),
  indirizzo_x_mm      numeric(5,1) not null default 118,    -- busta C5 finestra a destra: da confermare con stampa di prova
  indirizzo_y_mm      numeric(5,1) not null default 55,
  testo_introduzione  text not null default 'Per i lavori eseguiti, come da bollettini allegati:',
  testo_pagamento     text not null default 'Pagabile entro {giorni} giorni netti. Grazie per la fiducia.',
  aggiornato_il       timestamptz not null default now()
);
insert into public.impostazioni_fattura default values;

-- 18c. Fatture
create table public.fatture (
  id                     bigint generated always as identity primary key,
  numero                 text not null unique,                 -- es. 2026-0001
  cliente_id             bigint not null references public.clienti(id),
  data_fattura           date not null default current_date,
  scadenza               date not null,
  -- destinatario copiato alla creazione (la fattura non cambia se cambia il cliente)
  dest_nome              text not null,
  dest_via               text not null default '',
  dest_npa               text not null default '',
  dest_localita          text not null default '',
  dest_paese             text not null default 'CH',
  aliquota_iva           numeric(5,2) not null,
  totale_netto           numeric(10,2) not null,
  importo_iva            numeric(10,2) not null,
  totale                 numeric(10,2) not null,
  riferimento_pagamento  text,                                 -- riferimento QR/SCOR, per la QR-fattura
  stato                  text not null default 'emessa' check (stato in ('emessa', 'inviata', 'pagata', 'annullata')),
  inviata_il             date,
  modo_invio             text check (modo_invio in ('Posta', 'E-mail', 'Consegnata a mano')),
  rif_contabile          text,                                 -- numero di registrazione in contabilita'
  pagata_il              date,
  annullata_il           timestamptz,
  motivo_annullamento    text,
  note                   text,
  creata_da              uuid references public.profili(id) default auth.uid(),
  created_at             timestamptz not null default now(),
  check (scadenza >= data_fattura),
  check (stato <> 'inviata' or inviata_il is not null),
  check (stato <> 'pagata'  or pagata_il  is not null),
  check (stato <> 'annullata' or annullata_il is not null)
);
create index fatture_cliente_idx on public.fatture (cliente_id);
create index fatture_data_idx on public.fatture (data_fattura);

-- 18d. Bollettini compresi nella fattura, con le righe copiate
create table public.fatture_bollettini (
  fattura_id  bigint not null references public.fatture(id) on delete cascade,
  lavoro_id   text   not null references public.lavori(id) on delete restrict on update cascade,
  ordine      int    not null default 1,
  titolo      text   not null,                 -- descrizione, date e ID del bollettino
  righe       jsonb  not null default '[]',    -- [{descrizione, quantita, prezzo, importo}]
  importo     numeric(10,2) not null,
  attiva      boolean not null default true,   -- false quando la fattura viene annullata
  primary key (fattura_id, lavoro_id)
);
create unique index fatture_bollettini_una_attiva on public.fatture_bollettini (lavoro_id) where attiva;
create index fatture_bollettini_lavoro_idx on public.fatture_bollettini (lavoro_id);

-- 18e. Permessi: lettura per admin e amministrazione; scrittura solo tramite le funzioni
alter table public.impostazioni_fattura enable row level security;
alter table public.fatture enable row level security;
alter table public.fatture_bollettini enable row level security;
create policy impfatt_sel on public.impostazioni_fattura for select to authenticated using (public.fn_staff());
create policy impfatt_adm on public.impostazioni_fattura for update to authenticated using (public.fn_admin()) with check (public.fn_admin());
create policy fatture_sel on public.fatture for select to authenticated using (public.fn_staff());
create policy fattbol_sel on public.fatture_bollettini for select to authenticated using (public.fn_staff());

-- 18f. Il bollettino e' fatturato?
create or replace function public.fn_lavoro_fatturato(p_lavoro_id text)
returns boolean language sql stable security definer set search_path = public
as $$ select exists (select 1 from public.fatture_bollettini where lavoro_id = p_lavoro_id and attiva) $$;

-- 18g. Crea la fattura da uno o piu' bollettini approvati dello stesso cliente
create or replace function public.crea_fattura(p_lavori text[], p_data date default current_date, p_note text default null)
returns text language plpgsql security definer set search_path = public
as $$
declare
  imp public.impostazioni_fattura;
  cl  public.clienti;
  v_cliente bigint; v_num text; v_id bigint; v_netto numeric(10,2); v_iva numeric(10,2);
  b record; v_ord int := 0; v_righe jsonb;
begin
  if not public.fn_staff() then raise exception 'Solo amministratore e amministrazione possono creare fatture'; end if;
  if coalesce(array_length(p_lavori, 1), 0) = 0 then raise exception 'Nessun bollettino selezionato'; end if;
  if (select count(*) from public.lavori where id = any(p_lavori)) <> (select count(distinct x) from unnest(p_lavori) x) then
    raise exception 'Bollettino inesistente';
  end if;
  if exists (select 1 from public.lavori where id = any(p_lavori) and approvato_il is null) then
    raise exception 'Si possono fatturare solo bollettini approvati';
  end if;
  if exists (select 1 from public.fatture_bollettini where lavoro_id = any(p_lavori) and attiva) then
    raise exception 'Uno dei bollettini e'' gia'' fatturato';
  end if;
  select min(cliente_id) into v_cliente from public.lavori where id = any(p_lavori);
  if exists (select 1 from public.lavori where id = any(p_lavori) and cliente_id <> v_cliente) then
    raise exception 'I bollettini di una fattura devono essere dello stesso cliente';
  end if;

  select * into imp from public.impostazioni_fattura where id for update;   -- numerazione senza doppioni
  select * into cl from public.clienti where id = v_cliente;
  v_num := imp.prefisso_numero || lpad(imp.prossimo_numero::text, imp.cifre_numero, '0');
  update public.impostazioni_fattura set prossimo_numero = prossimo_numero + 1 where id;

  insert into public.fatture (numero, cliente_id, data_fattura, scadenza, dest_nome, dest_via, dest_npa, dest_localita, dest_paese,
                              aliquota_iva, totale_netto, importo_iva, totale, note)
  values (v_num, v_cliente, p_data, p_data + imp.giorni_pagamento,
          coalesce(nullif(cl.fatt_nome, ''), trim(coalesce(cl.nome, '') || ' ' || coalesce(cl.cognome, ''))),
          coalesce(nullif(cl.fatt_via, ''), coalesce(cl.indirizzo, '')), coalesce(cl.fatt_npa, ''), coalesce(cl.fatt_localita, ''), cl.fatt_paese,
          imp.aliquota_iva, 0, 0, 0, p_note)
  returning id into v_id;

  for b in select * from public.v_bollettini where id = any(p_lavori) order by data_inizio, id loop
    v_ord := v_ord + 1;
    select coalesce(jsonb_agg(r order by o, o2), '[]') into v_righe from (
      select 1 as o, q.ordine as o2, jsonb_build_object('descrizione', q.qualifica || case when q.persone > 1 then ' (' || q.persone || ' persone)' else '' end,
             'quantita', round(q.minuti / 60.0, 2), 'unita', 'h',
             'prezzo', case when q.minuti > 0 then round(q.importo / (q.minuti / 60.0), 2) end, 'importo', q.importo) as r
        from public.v_bollettino_qualifiche q where q.lavoro_id = b.id
      union all
      select 2, m.id::int, jsonb_build_object('descrizione', m.nome, 'quantita', round(sum(u.minuti) / 60.0, 2), 'unita', 'h',
             'prezzo', max(uc.tariffa_oraria), 'importo', (round(sum(u.minuti / 60.0 * coalesce(uc.tariffa_oraria, 0)) * 20) / 20)::numeric(10,2))
        from public.uso_macchinari u
        join public.registrazioni rg on rg.id = u.registrazione_id
        join public.macchinari m on m.id = u.macchinario_id
        left join public.uso_macchinari_costi uc on uc.uso_id = u.id
       where rg.lavoro_id = b.id group by m.id, m.nome
      union all
      select 3, 0, jsonb_build_object('descrizione', case b.trasferta_modalita when 'forfait' then 'Trasferta forfait' else 'Trasferta' end,
             'quantita', case b.trasferta_modalita when 'forfait' then b.giornate_trasferta else b.km end,
             'unita', case b.trasferta_modalita when 'forfait' then 'g' else 'km' end, 'importo', b.importo_trasferta)
       where b.importo_trasferta > 0
      union all
      select 4, 0, jsonb_build_object('descrizione', 'Tassa discarica', 'quantita', b.discarica_quantita, 'unita', b.discarica_unita, 'importo', b.importo_discarica)
       where b.importo_discarica > 0
    ) t(o, o2, r);

    insert into public.fatture_bollettini (fattura_id, lavoro_id, ordine, titolo, righe, importo)
    values (v_id, b.id, v_ord,
            b.descrizione || ' · ' || to_char(b.data_inizio, 'DD.MM.YYYY')
              || case when b.data_fine > b.data_inizio then ' – ' || to_char(b.data_fine, 'DD.MM.YYYY') else '' end
              || ' · bollettino ' || b.id,
            v_righe, b.totale);
  end loop;

  select sum(importo) into v_netto from public.fatture_bollettini where fattura_id = v_id;
  v_iva := round(v_netto * imp.aliquota_iva / 100 * 20) / 20;
  update public.fatture set totale_netto = v_netto, importo_iva = v_iva, totale = v_netto + v_iva where id = v_id;
  return v_num;
end;
$$;

-- 18h. Invio, riferimento contabile, pagamento, annullamento
create or replace function public.fattura_inviata(p_numero text, p_data date, p_modo text)
returns void language plpgsql security definer set search_path = public
as $$
begin
  if not public.fn_staff() then raise exception 'Non autorizzato'; end if;
  update public.fatture set stato = 'inviata', inviata_il = p_data, modo_invio = p_modo
   where numero = p_numero and stato in ('emessa', 'inviata');
  if not found then raise exception 'Fattura inesistente, gia'' pagata o annullata'; end if;
end;
$$;

create or replace function public.fattura_rif_contabile(p_numero text, p_rif text)
returns void language plpgsql security definer set search_path = public
as $$
begin
  if not public.fn_staff() then raise exception 'Non autorizzato'; end if;
  update public.fatture set rif_contabile = nullif(trim(p_rif), '') where numero = p_numero and stato <> 'annullata';
  if not found then raise exception 'Fattura inesistente o annullata'; end if;
end;
$$;

create or replace function public.fattura_pagata(p_numero text, p_data date)
returns void language plpgsql security definer set search_path = public
as $$
begin
  if not public.fn_staff() then raise exception 'Non autorizzato'; end if;
  update public.fatture set stato = 'pagata', pagata_il = p_data where numero = p_numero and stato = 'inviata';
  if not found then raise exception 'Si possono segnare pagate solo fatture inviate'; end if;
end;
$$;

create or replace function public.annulla_fattura(p_numero text, p_motivo text)
returns void language plpgsql security definer set search_path = public
as $$
declare v_id bigint;
begin
  if not public.fn_staff() then raise exception 'Non autorizzato'; end if;
  if coalesce(trim(p_motivo), '') = '' then raise exception 'Indica il motivo dell''annullamento'; end if;
  update public.fatture set stato = 'annullata', annullata_il = now(), motivo_annullamento = trim(p_motivo)
   where numero = p_numero and stato in ('emessa', 'inviata')
  returning id into v_id;
  if v_id is null then raise exception 'Si possono annullare solo fatture non pagate'; end if;
  update public.fatture_bollettini set attiva = false where fattura_id = v_id;   -- i bollettini tornano da fatturare
end;
$$;

-- 18i. Blocco dei bollettini fatturati
create or replace function public.trg_blocco_fatturato_reg()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if public.fn_lavoro_fatturato(coalesce(new.lavoro_id, old.lavoro_id))
     or (tg_op = 'UPDATE' and public.fn_lavoro_fatturato(old.lavoro_id)) then
    raise exception 'Bollettino gia'' fatturato: annullare prima la fattura';
  end if;
  return coalesce(new, old);
end;
$$;
create trigger blocco_fatturato_reg before insert or update or delete on public.registrazioni
for each row execute function public.trg_blocco_fatturato_reg();

create or replace function public.trg_blocco_fatturato_uso()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if exists (select 1 from public.registrazioni r
              where r.id in (new.registrazione_id, old.registrazione_id) and public.fn_lavoro_fatturato(r.lavoro_id)) then
    raise exception 'Bollettino gia'' fatturato: annullare prima la fattura';
  end if;
  return coalesce(new, old);
end;
$$;
create trigger blocco_fatturato_uso before insert or update or delete on public.uso_macchinari
for each row execute function public.trg_blocco_fatturato_uso();

create or replace function public.trg_blocco_fatturato_lavoro()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if public.fn_lavoro_fatturato(old.id) and
     (old.stato, old.cliente_id, old.data_inizio, old.data_fine, old.trasferta_tipo, old.discarica_quantita, old.discarica_unita, old.approvato_il)
     is distinct from
     (new.stato, new.cliente_id, new.data_inizio, new.data_fine, new.trasferta_tipo, new.discarica_quantita, new.discarica_unita, new.approvato_il) then
    raise exception 'Bollettino gia'' fatturato: annullare prima la fattura';
  end if;
  return new;
end;
$$;
create trigger blocco_fatturato_lavoro before update on public.lavori
for each row execute function public.trg_blocco_fatturato_lavoro();

create or replace function public.trg_blocco_fatturato_extra()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if public.fn_lavoro_fatturato(coalesce(new.lavoro_id, old.lavoro_id)) then
    raise exception 'Bollettino gia'' fatturato: annullare prima la fattura';
  end if;
  return coalesce(new, old);
end;
$$;
create trigger blocco_fatturato_extra before insert or update or delete on public.lavori_costi_extra
for each row execute function public.trg_blocco_fatturato_extra();

-- 18j. L'amministrazione vede (solo in lettura) anche i bollettini non ancora
--      approvati: completati o con data di fine passata. Non puo' modificarli
--      (nessuna policy di scrittura) ne' fatturarli (crea_fattura li rifiuta).
drop policy lavori_sel on public.lavori;
create policy lavori_sel on public.lavori for select to authenticated using (
  public.fn_admin()
  or (public.fn_staff() and (approvato_il is not null or stato = 'completato' or data_fine < current_date))
  or public.fn_assegnato(id)
);

-- 18k. Elenco fatture
create or replace view public.v_fatture with (security_invoker = true) as
select f.*, c.cognome as cliente_cognome,
       (select string_agg(fb.lavoro_id, ', ' order by fb.ordine) from public.fatture_bollettini fb where fb.fattura_id = f.id) as bollettini,
       (f.stato = 'inviata' and f.scadenza < current_date) as scaduta
from public.fatture f
join public.clienti c on c.id = f.cliente_id;

-- 18l. Chi puo' chiamare cosa
revoke execute on function public.trg_blocco_fatturato_reg(), public.trg_blocco_fatturato_uso(),
  public.trg_blocco_fatturato_lavoro(), public.trg_blocco_fatturato_extra() from public, anon, authenticated;
revoke execute on function public.crea_fattura(text[], date, text), public.fattura_inviata(text, date, text),
  public.fattura_rif_contabile(text, text), public.fattura_pagata(text, date), public.annulla_fattura(text, text),
  public.fn_lavoro_fatturato(text) from public, anon;
grant execute on function public.crea_fattura(text[], date, text), public.fattura_inviata(text, date, text),
  public.fattura_rif_contabile(text, text), public.fattura_pagata(text, date), public.annulla_fattura(text, text),
  public.fn_lavoro_fatturato(text) to authenticated;

-- ---------------------------------------------------------------------
-- 19. Sconto sul bollettino (percentuale o importo una tantum sul totale)
--     Lo decide l'amministratore; finisce nel bollettino e nella fattura.
--     v_bollettini.totale e' il totale finale, sconto compreso;
--     subtotale e importo_sconto mostrano il dettaglio.
-- ---------------------------------------------------------------------
alter table public.lavori_costi_extra
  add column sconto_tipo   text check (sconto_tipo in ('percentuale', 'importo')),
  add column sconto_valore numeric(10,2) check (sconto_valore > 0),
  add column sconto_motivo text,
  add constraint lavori_costi_extra_sconto check ((sconto_tipo is null) = (sconto_valore is null)),
  add constraint lavori_costi_extra_sconto_pct check (sconto_tipo is distinct from 'percentuale' or sconto_valore <= 100);

create or replace view public.v_bollettini with (security_invoker = true) as
with ore as (
  select r.lavoro_id,
         sum(r.minuti) as minuti, sum(r.km) as km,
         (round(sum(r.minuti / 60.0 * coalesce(c.tariffa_operaio, 0)) * 20) / 20)::numeric(10,2) as importo_lavoro,
         (round(sum(r.km * coalesce(c.tariffa_km, 0)) * 20) / 20)::numeric(10,2) as importo_km,
         count(distinct r.data) filter (where r.trasferta or r.km > 0) as giornate_trasferta,
         max(coalesce(c.tariffa_forfait, 0)) as tariffa_forfait
  from public.registrazioni r
  left join public.registrazioni_costi c on c.registrazione_id = r.id
  group by r.lavoro_id
),
mac as (
  select r.lavoro_id,
         (round(sum(u.minuti / 60.0 * coalesce(uc.tariffa_oraria, 0)) * 20) / 20)::numeric(10,2) as importo_macchinari
  from public.uso_macchinari u
  join public.registrazioni r on r.id = u.registrazione_id
  left join public.uso_macchinari_costi uc on uc.uso_id = u.id
  group by r.lavoro_id
),
base as (
  select l.*, cl.nome as cliente, cl.indirizzo, cl.telefono,
         coalesce(l.trasferta_tipo,
           case (select valore from public.impostazioni where chiave = 'trasferta_tipo_predefinito')
             when 2 then 'forfait' when 0 then 'nessuna' else 'km' end) as trasferta_modalita
  from public.lavori l
  join public.clienti cl on cl.id = l.cliente_id
),
calc as (
  select b.*, o.minuti as o_minuti, o.km as o_km, o.giornate_trasferta as o_giornate,
         coalesce(o.importo_lavoro, 0)::numeric(10,2) as i_lavoro,
         coalesce(m.importo_macchinari, 0)::numeric(10,2) as i_macchinari,
         (case b.trasferta_modalita
            when 'km' then coalesce(o.importo_km, 0)
            when 'forfait' then coalesce(o.giornate_trasferta, 0) * coalesce(o.tariffa_forfait, 0)
            else 0 end)::numeric(10,2) as i_trasferta,
         coalesce(x.discarica_chf, 0)::numeric(10,2) as i_discarica,
         x.sconto_tipo, x.sconto_valore, x.sconto_motivo
  from base b
  left join ore o on o.lavoro_id = b.id
  left join mac m on m.lavoro_id = b.id
  left join public.lavori_costi_extra x on x.lavoro_id = b.id
),
tot as (
  select c.*, (c.i_lavoro + c.i_macchinari + c.i_trasferta + c.i_discarica)::numeric(10,2) as subtot
  from calc c
),
sc as (
  select t.*, (case t.sconto_tipo
                 when 'percentuale' then round(t.subtot * t.sconto_valore / 100 * 20) / 20
                 when 'importo' then least(t.sconto_valore, t.subtot)
                 else 0 end)::numeric(10,2) as i_sconto
  from tot t
)
select s.id, s.data_inizio, s.data_fine, s.stato, s.descrizione,
       s.cliente, s.indirizzo, s.telefono,
       coalesce(s.o_minuti, 0)::int as minuti,
       coalesce(s.o_km, 0) as km,
       s.trasferta_modalita,
       coalesce(s.o_giornate, 0)::int as giornate_trasferta,
       s.i_lavoro as importo_lavoro,
       s.i_macchinari as importo_macchinari,
       s.i_trasferta as importo_trasferta,
       s.discarica_quantita, s.discarica_unita,
       s.i_discarica as importo_discarica,
       (s.subtot - s.i_sconto)::numeric(10,2) as totale,          -- totale finale, sconto compreso
       s.approvato_il, s.approvato_da,
       s.subtot as subtotale,                                      -- prima dello sconto
       s.sconto_tipo, s.sconto_valore, s.sconto_motivo,
       s.i_sconto as importo_sconto
from sc s;

-- crea_fattura: aggiunge la riga dello sconto in fondo al blocco del bollettino
create or replace function public.crea_fattura(p_lavori text[], p_data date default current_date, p_note text default null)
returns text language plpgsql security definer set search_path = public
as $$
declare
  imp public.impostazioni_fattura;
  cl  public.clienti;
  v_cliente bigint; v_num text; v_id bigint; v_netto numeric(10,2); v_iva numeric(10,2);
  b record; v_ord int := 0; v_righe jsonb;
begin
  if not public.fn_staff() then raise exception 'Solo amministratore e amministrazione possono creare fatture'; end if;
  if coalesce(array_length(p_lavori, 1), 0) = 0 then raise exception 'Nessun bollettino selezionato'; end if;
  if (select count(*) from public.lavori where id = any(p_lavori)) <> (select count(distinct x) from unnest(p_lavori) x) then
    raise exception 'Bollettino inesistente';
  end if;
  if exists (select 1 from public.lavori where id = any(p_lavori) and approvato_il is null) then
    raise exception 'Si possono fatturare solo bollettini approvati';
  end if;
  if exists (select 1 from public.fatture_bollettini where lavoro_id = any(p_lavori) and attiva) then
    raise exception 'Uno dei bollettini e'' gia'' fatturato';
  end if;
  select min(cliente_id) into v_cliente from public.lavori where id = any(p_lavori);
  if exists (select 1 from public.lavori where id = any(p_lavori) and cliente_id <> v_cliente) then
    raise exception 'I bollettini di una fattura devono essere dello stesso cliente';
  end if;

  select * into imp from public.impostazioni_fattura where id for update;
  select * into cl from public.clienti where id = v_cliente;
  v_num := imp.prefisso_numero || lpad(imp.prossimo_numero::text, imp.cifre_numero, '0');
  update public.impostazioni_fattura set prossimo_numero = prossimo_numero + 1 where id;

  insert into public.fatture (numero, cliente_id, data_fattura, scadenza, dest_nome, dest_via, dest_npa, dest_localita, dest_paese,
                              aliquota_iva, totale_netto, importo_iva, totale, note)
  values (v_num, v_cliente, p_data, p_data + imp.giorni_pagamento,
          coalesce(nullif(cl.fatt_nome, ''), trim(coalesce(cl.nome, '') || ' ' || coalesce(cl.cognome, ''))),
          coalesce(nullif(cl.fatt_via, ''), coalesce(cl.indirizzo, '')), coalesce(cl.fatt_npa, ''), coalesce(cl.fatt_localita, ''), cl.fatt_paese,
          imp.aliquota_iva, 0, 0, 0, p_note)
  returning id into v_id;

  for b in select * from public.v_bollettini where id = any(p_lavori) order by data_inizio, id loop
    v_ord := v_ord + 1;
    select coalesce(jsonb_agg(r order by o, o2), '[]') into v_righe from (
      select 1 as o, q.ordine::int as o2, jsonb_build_object('descrizione', q.qualifica || case when q.persone > 1 then ' (' || q.persone || ' persone)' else '' end,
             'quantita', round(q.minuti / 60.0, 2), 'unita', 'h',
             'prezzo', case when q.minuti > 0 then round(q.importo / (q.minuti / 60.0), 2) end, 'importo', q.importo) as r
        from public.v_bollettino_qualifiche q where q.lavoro_id = b.id
      union all
      select 2, m.id::int, jsonb_build_object('descrizione', m.nome, 'quantita', round(sum(u.minuti) / 60.0, 2), 'unita', 'h',
             'prezzo', max(uc.tariffa_oraria), 'importo', (round(sum(u.minuti / 60.0 * coalesce(uc.tariffa_oraria, 0)) * 20) / 20)::numeric(10,2))
        from public.uso_macchinari u
        join public.registrazioni rg on rg.id = u.registrazione_id
        join public.macchinari m on m.id = u.macchinario_id
        left join public.uso_macchinari_costi uc on uc.uso_id = u.id
       where rg.lavoro_id = b.id group by m.id, m.nome
      union all
      select 3, 0, jsonb_build_object('descrizione', case b.trasferta_modalita when 'forfait' then 'Trasferta forfait' else 'Trasferta' end,
             'quantita', case b.trasferta_modalita when 'forfait' then b.giornate_trasferta else b.km end,
             'unita', case b.trasferta_modalita when 'forfait' then 'g' else 'km' end, 'importo', b.importo_trasferta)
       where b.importo_trasferta > 0
      union all
      select 4, 0, jsonb_build_object('descrizione', 'Tassa discarica', 'quantita', b.discarica_quantita, 'unita', b.discarica_unita, 'importo', b.importo_discarica)
       where b.importo_discarica > 0
      union all
      select 5, 0, jsonb_build_object('descrizione', 'Sconto'
               || case when b.sconto_tipo = 'percentuale' then ' ' || trim(to_char(b.sconto_valore, 'FM990.##')) || '%' else '' end
               || coalesce(' (' || nullif(trim(b.sconto_motivo), '') || ')', ''),
             'importo', -b.importo_sconto, 'sconto', true)
       where b.importo_sconto > 0
    ) t(o, o2, r);

    insert into public.fatture_bollettini (fattura_id, lavoro_id, ordine, titolo, righe, importo)
    values (v_id, b.id, v_ord,
            b.descrizione || ' · ' || to_char(b.data_inizio, 'DD.MM.YYYY')
              || case when b.data_fine > b.data_inizio then ' – ' || to_char(b.data_fine, 'DD.MM.YYYY') else '' end
              || ' · bollettino ' || b.id,
            v_righe, b.totale);
  end loop;

  select sum(importo) into v_netto from public.fatture_bollettini where fattura_id = v_id;
  v_iva := round(v_netto * imp.aliquota_iva / 100 * 20) / 20;
  update public.fatture set totale_netto = v_netto, importo_iva = v_iva, totale = v_netto + v_iva where id = v_id;
  return v_num;
end;
$$;
revoke execute on function public.crea_fattura(text[], date, text) from public, anon;
grant execute on function public.crea_fattura(text[], date, text) to authenticated;

-- ---------------------------------------------------------------------
-- 20. Sicurezza degli account
-- ---------------------------------------------------------------------
-- 20a. Un account creato fuori dalla funzione dell'amministratore (es. registrazione
--      pubblica lasciata aperta per errore) nasce DISATTIVATO e senza accesso ai dati.
--      La funzione gestione-utenti mette app_metadata.creato_da_admin = true,
--      che un utente non puo' impostare da solo.
create or replace function public.trg_nuovo_utente()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profili (id, nome, cognome, username, attivo)
  values (
    new.id,
    coalesce(nullif(new.raw_user_meta_data ->> 'nome', ''), split_part(new.email, '@', 1)),
    coalesce(new.raw_user_meta_data ->> 'cognome', ''),
    lower(split_part(new.email, '@', 1)),
    coalesce((new.raw_app_meta_data ->> 'creato_da_admin')::boolean, false)
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

-- 20b. Email (= nome utente) e telefono dell'account non si cambiano dall'app:
--      solo dal database (postgres / supabase_admin).
create or replace function public.trg_blocca_cambio_email()
returns trigger language plpgsql set search_path = public
as $$
begin
  if current_user in ('postgres', 'supabase_admin') then return new; end if;
  if new.email is distinct from old.email
     or coalesce(new.email_change, '') is distinct from coalesce(old.email_change, '')
     or new.phone is distinct from old.phone
     or coalesce(new.phone_change, '') is distinct from coalesce(old.phone_change, '') then
    raise exception 'Il nome utente si cambia solo dal database' using errcode = '42501';
  end if;
  return new;
end;
$$;
create trigger blocca_cambio_email before update of email, email_change, phone, phone_change on auth.users
for each row execute function public.trg_blocca_cambio_email();
revoke execute on function public.trg_blocca_cambio_email() from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- 21. Anagrafica clienti e luoghi di lavoro
-- ---------------------------------------------------------------------
-- 21. Anagrafica clienti: un cliente (chi paga) puo' avere piu' luoghi di lavoro (dove si lavora)
create table public.luoghi_lavoro (
  id            bigint generated always as identity primary key,
  cliente_id    bigint not null references public.clienti(id) on delete cascade,
  nome          text not null default 'Principale',      -- es. Stabile A, Casa di vacanza
  indirizzo     text not null,                           -- via, numero, localita' (come oggi in clienti.indirizzo)
  note_accesso  text,                                    -- es. chiave dal custode, cane in giardino
  contatto      text,                                    -- persona e telefono sul posto
  ordine        int not null default 1,
  attivo        boolean not null default true,
  created_at    timestamptz not null default now(),
  unique (cliente_id, nome)
);
create index luoghi_lavoro_cliente_idx on public.luoghi_lavoro (cliente_id);

alter table public.clienti add column note text;   -- note fisse sul cliente (oltre a note_fisse esistente)

alter table public.lavori add column luogo_id bigint references public.luoghi_lavoro(id);
create index lavori_luogo_idx on public.lavori (luogo_id);

-- dati esistenti: un luogo "Principale" per ogni cliente con il suo indirizzo
insert into public.luoghi_lavoro (cliente_id, nome, indirizzo)
select id, 'Principale', coalesce(indirizzo, '') from public.clienti;
update public.lavori l set luogo_id = g.id
from public.luoghi_lavoro g where g.cliente_id = l.cliente_id and g.nome = 'Principale' and l.luogo_id is null;

-- un nuovo cliente riceve subito il luogo principale
create or replace function public.trg_cliente_luogo_principale()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.luoghi_lavoro (cliente_id, nome, indirizzo) values (new.id, 'Principale', coalesce(new.indirizzo, ''))
  on conflict (cliente_id, nome) do nothing;
  return new;
end;
$$;
create trigger cliente_luogo_principale after insert on public.clienti
for each row execute function public.trg_cliente_luogo_principale();

-- il luogo del lavoro deve essere del suo cliente; se manca, si usa il primo luogo attivo
create or replace function public.trg_lavori_luogo()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if new.luogo_id is null then
    select id into new.luogo_id from public.luoghi_lavoro
     where cliente_id = new.cliente_id and attivo order by ordine, id limit 1;
  elsif not exists (select 1 from public.luoghi_lavoro where id = new.luogo_id and cliente_id = new.cliente_id) then
    raise exception 'Il luogo di lavoro non appartiene a questo cliente';
  end if;
  return new;
end;
$$;
create trigger lavori_luogo before insert or update of luogo_id, cliente_id on public.lavori
for each row execute function public.trg_lavori_luogo();

-- il luogo fa parte del bollettino: cambiarlo su un lavoro fatturato e' bloccato, e ritira l'approvazione
create or replace function public.trg_blocco_fatturato_lavoro()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if public.fn_lavoro_fatturato(old.id) and
     (old.stato, old.cliente_id, old.luogo_id, old.data_inizio, old.data_fine, old.trasferta_tipo, old.discarica_quantita, old.discarica_unita, old.approvato_il)
     is distinct from
     (new.stato, new.cliente_id, new.luogo_id, new.data_inizio, new.data_fine, new.trasferta_tipo, new.discarica_quantita, new.discarica_unita, new.approvato_il) then
    raise exception 'Bollettino gia'' fatturato: annullare prima la fattura';
  end if;
  return new;
end;
$$;

-- permessi: admin tutto; amministrazione legge; l'operaio vede solo i luoghi dei suoi lavori
alter table public.luoghi_lavoro enable row level security;
create policy luoghi_sel on public.luoghi_lavoro for select to authenticated using (
  public.fn_staff()
  or exists (select 1 from public.lavori l where l.luogo_id = luoghi_lavoro.id and public.fn_assegnato(l.id))
);
create policy luoghi_adm on public.luoghi_lavoro for all to authenticated using (public.fn_admin()) with check (public.fn_admin());

-- l'amministrazione puo' aggiornare solo indirizzo di fatturazione ed e-mail
create or replace function public.aggiorna_fatturazione_cliente(p_cliente_id bigint, p_nome text, p_via text, p_npa text, p_localita text, p_paese text default 'CH', p_email text default null)
returns void language plpgsql security definer set search_path = public
as $$
begin
  if not public.fn_staff() then raise exception 'Non autorizzato'; end if;
  update public.clienti
     set fatt_nome = nullif(trim(p_nome), ''), fatt_via = nullif(trim(p_via), ''), fatt_npa = nullif(trim(p_npa), ''),
         fatt_localita = nullif(trim(p_localita), ''), fatt_paese = coalesce(nullif(trim(p_paese), ''), 'CH'), email = nullif(trim(p_email), '')
   where id = p_cliente_id;
  if not found then raise exception 'Cliente inesistente'; end if;
end;
$$;

-- crea_fattura: se manca l'indirizzo di fatturazione usa il luogo principale
create or replace function public.fn_destinatario_cliente(p_cliente_id bigint)
returns table (nome text, via text, npa text, localita text, paese text)
language sql stable security definer set search_path = public
as $$
  select coalesce(nullif(c.fatt_nome, ''), trim(coalesce(c.nome, '') || ' ' || coalesce(c.cognome, ''))),
         coalesce(nullif(c.fatt_via, ''), (select g.indirizzo from public.luoghi_lavoro g where g.cliente_id = c.id order by g.ordine, g.id limit 1), c.indirizzo, ''),
         coalesce(c.fatt_npa, ''), coalesce(c.fatt_localita, ''), c.fatt_paese
  from public.clienti c where c.id = p_cliente_id
$$;

-- bollettini: l'indirizzo e' quello del luogo di lavoro; nome del luogo in fondo
create or replace view public.v_bollettini with (security_invoker = true) as
with ore as (
  select r.lavoro_id,
         sum(r.minuti) as minuti, sum(r.km) as km,
         (round(sum(r.minuti / 60.0 * coalesce(c.tariffa_operaio, 0)) * 20) / 20)::numeric(10,2) as importo_lavoro,
         (round(sum(r.km * coalesce(c.tariffa_km, 0)) * 20) / 20)::numeric(10,2) as importo_km,
         count(distinct r.data) filter (where r.trasferta or r.km > 0) as giornate_trasferta,
         max(coalesce(c.tariffa_forfait, 0)) as tariffa_forfait
  from public.registrazioni r
  left join public.registrazioni_costi c on c.registrazione_id = r.id
  group by r.lavoro_id
),
mac as (
  select r.lavoro_id,
         (round(sum(u.minuti / 60.0 * coalesce(uc.tariffa_oraria, 0)) * 20) / 20)::numeric(10,2) as importo_macchinari
  from public.uso_macchinari u
  join public.registrazioni r on r.id = u.registrazione_id
  left join public.uso_macchinari_costi uc on uc.uso_id = u.id
  group by r.lavoro_id
),
base as (
  select l.*, cl.nome as cliente, coalesce(g.indirizzo, cl.indirizzo) as indirizzo_lavoro, g.nome as luogo_nome, cl.telefono,
         coalesce(l.trasferta_tipo,
           case (select valore from public.impostazioni where chiave = 'trasferta_tipo_predefinito')
             when 2 then 'forfait' when 0 then 'nessuna' else 'km' end) as trasferta_modalita
  from public.lavori l
  join public.clienti cl on cl.id = l.cliente_id
  left join public.luoghi_lavoro g on g.id = l.luogo_id
),
calc as (
  select b.*, o.minuti as o_minuti, o.km as o_km, o.giornate_trasferta as o_giornate,
         coalesce(o.importo_lavoro, 0)::numeric(10,2) as i_lavoro,
         coalesce(m.importo_macchinari, 0)::numeric(10,2) as i_macchinari,
         (case b.trasferta_modalita
            when 'km' then coalesce(o.importo_km, 0)
            when 'forfait' then coalesce(o.giornate_trasferta, 0) * coalesce(o.tariffa_forfait, 0)
            else 0 end)::numeric(10,2) as i_trasferta,
         coalesce(x.discarica_chf, 0)::numeric(10,2) as i_discarica,
         x.sconto_tipo, x.sconto_valore, x.sconto_motivo
  from base b
  left join ore o on o.lavoro_id = b.id
  left join mac m on m.lavoro_id = b.id
  left join public.lavori_costi_extra x on x.lavoro_id = b.id
),
tot as (
  select c.*, (c.i_lavoro + c.i_macchinari + c.i_trasferta + c.i_discarica)::numeric(10,2) as subtot from calc c
),
sc as (
  select t.*, (case t.sconto_tipo
                 when 'percentuale' then round(t.subtot * t.sconto_valore / 100 * 20) / 20
                 when 'importo' then least(t.sconto_valore, t.subtot)
                 else 0 end)::numeric(10,2) as i_sconto
  from tot t
)
select s.id, s.data_inizio, s.data_fine, s.stato, s.descrizione,
       s.cliente, s.indirizzo_lavoro as indirizzo, s.telefono,
       coalesce(s.o_minuti, 0)::int as minuti,
       coalesce(s.o_km, 0) as km,
       s.trasferta_modalita,
       coalesce(s.o_giornate, 0)::int as giornate_trasferta,
       s.i_lavoro as importo_lavoro,
       s.i_macchinari as importo_macchinari,
       s.i_trasferta as importo_trasferta,
       s.discarica_quantita, s.discarica_unita,
       s.i_discarica as importo_discarica,
       (s.subtot - s.i_sconto)::numeric(10,2) as totale,
       s.approvato_il, s.approvato_da,
       s.subtot as subtotale,
       s.sconto_tipo, s.sconto_valore, s.sconto_motivo,
       s.i_sconto as importo_sconto,
       s.luogo_id, s.luogo_nome
from sc s;

-- elenco clienti con riepilogo (admin e amministrazione)
create or replace view public.v_clienti with (security_invoker = true) as
select c.id, c.cognome, c.nome, c.telefono, c.email,
       (select count(*) from public.luoghi_lavoro g where g.cliente_id = c.id and g.attivo) as luoghi,
       (select string_agg(g.nome || ': ' || g.indirizzo, ' | ' order by g.ordine, g.id) from public.luoghi_lavoro g where g.cliente_id = c.id and g.attivo) as indirizzi,
       (select count(*) from public.lavori l where l.cliente_id = c.id) as lavori,
       (select max(l.data_inizio) from public.lavori l where l.cliente_id = c.id) as ultimo_lavoro,
       (select count(*) from public.lavori l where l.cliente_id = c.id and l.approvato_il is not null
          and not public.fn_lavoro_fatturato(l.id)) as bollettini_da_fatturare,
       coalesce((select sum(f.totale) from public.fatture f where f.cliente_id = c.id and f.stato in ('emessa', 'inviata')), 0)::numeric(10,2) as fatture_aperte_chf,
       coalesce((select sum(f.totale) from public.fatture f where f.cliente_id = c.id and f.stato <> 'annullata'), 0)::numeric(10,2) as fatturato_chf
from public.clienti c
where public.fn_staff();

revoke execute on function public.trg_cliente_luogo_principale(), public.trg_lavori_luogo() from public, anon, authenticated;
revoke execute on function public.aggiorna_fatturazione_cliente(bigint, text, text, text, text, text, text), public.fn_destinatario_cliente(bigint) from public, anon;
grant execute on function public.aggiorna_fatturazione_cliente(bigint, text, text, text, text, text, text), public.fn_destinatario_cliente(bigint) to authenticated;

-- 21b. La fattura prende il destinatario da fn_destinatario_cliente
create or replace function public.fn_destinatario_cliente(p_cliente_id bigint)
returns table (nome text, via text, npa text, localita text, paese text)
language sql stable security definer set search_path = public
as $$
  select coalesce(nullif(c.fatt_nome, ''), trim(coalesce(c.nome, '') || ' ' || coalesce(c.cognome, ''))),
         coalesce(nullif(c.fatt_via, ''), (select g.indirizzo from public.luoghi_lavoro g where g.cliente_id = c.id order by g.ordine, g.id limit 1), c.indirizzo, ''),
         coalesce(c.fatt_npa, ''), coalesce(c.fatt_localita, ''), c.fatt_paese
  from public.clienti c where c.id = p_cliente_id and public.fn_staff()
$$;

do $$
declare d text; o text := $o$          coalesce(nullif(cl.fatt_nome, ''), trim(coalesce(cl.nome, '') || ' ' || coalesce(cl.cognome, ''))),
          coalesce(nullif(cl.fatt_via, ''), coalesce(cl.indirizzo, '')), coalesce(cl.fatt_npa, ''), coalesce(cl.fatt_localita, ''), cl.fatt_paese,$o$;
begin
  d := pg_get_functiondef('public.crea_fattura(text[], date, text)'::regprocedure);
  if position(o in d) = 0 then raise exception 'blocco destinatario non trovato'; end if;
  d := replace(d, o, $n$          (select x.nome from public.fn_destinatario_cliente(v_cliente) x), (select x.via from public.fn_destinatario_cliente(v_cliente) x),
          (select x.npa from public.fn_destinatario_cliente(v_cliente) x), (select x.localita from public.fn_destinatario_cliente(v_cliente) x), cl.fatt_paese,$n$);
  execute d;
end $$;

-- ---------------------------------------------------------------------
-- 22. L'amministratore puo' approvare un bollettino anche se il lavoro non era ancora chiuso:
--     l'approvazione lo segna come completato. Serve almeno una registrazione di ore.
-- ---------------------------------------------------------------------
create or replace function public.approva_bollettino(p_lavoro_id text, p_approva boolean default true)
returns void language plpgsql security definer set search_path = public
as $$
begin
  if not public.fn_admin() then
    raise exception 'Solo l''amministratore puo'' approvare i bollettini';
  end if;
  if p_approva then
    if not exists (select 1 from public.lavori where id = p_lavoro_id) then raise exception 'Lavoro inesistente'; end if;
    if not exists (select 1 from public.registrazioni where lavoro_id = p_lavoro_id) then
      raise exception 'Nessuna ora registrata: aggiungi le ore prima di approvare';
    end if;
    update public.lavori set stato = 'completato' where id = p_lavoro_id and stato <> 'completato';
    update public.lavori set approvato_da = auth.uid(), approvato_il = now() where id = p_lavoro_id;
  else
    update public.lavori set approvato_da = null, approvato_il = null where id = p_lavoro_id;
  end if;
end;
$$;

-- ---------------------------------------------------------------------
-- 17. Primo amministratore (dopo aver creato l'utente in Authentication)
-- ---------------------------------------------------------------------
-- Dashboard Supabase > Authentication > Users > Add user > Create new user:
--   email: <username>@utenti.gestionale-giardiniere.ch, password a scelta, "Auto Confirm User" attivo
-- poi:
-- (gli account creati dalla dashboard nascono disattivati: attivo = true li abilita)
-- update public.profili set ruolo = 'admin', attivo = true, nome = 'Nome', cognome = 'Cognome'
-- where username = '<username>';
