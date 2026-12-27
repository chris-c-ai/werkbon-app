-- WerkbonPro: afscherming, veilig bewaren en geen dubbele klanten.
-- Verwijdert geen gegevens. Uit te voeren als één migratie.

-- 1. Wie is medewerker, wie is beheerder?
create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to authenticated;

create or replace function private.is_medewerker() returns boolean
language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.users where id = (select auth.uid())) $$;

create or replace function private.is_beheerder() returns boolean
language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.users where id = (select auth.uid()) and rol in ('admin','manager')) $$;

revoke all on function private.is_medewerker(), private.is_beheerder() from public;
grant execute on function private.is_medewerker(), private.is_beheerder() to authenticated;

-- 2. Oude, te ruime regels weg en afscherming aan
drop policy if exists "klanten ingelogd" on public.klanten;
drop policy if exists "eigen bons" on public.werkbonnen;
drop policy if exists "werkzaamheden via bon" on public.werkzaamheden;
drop policy if exists "handtekeningen via bon" on public.handtekeningen;
drop policy if exists "users volledig" on public.users;

alter table public.klanten enable row level security;
alter table public.users enable row level security;
alter table public.werkbonnen enable row level security;
alter table public.werkzaamheden enable row level security;
alter table public.handtekeningen enable row level security;
alter table public.tarieven enable row level security;

revoke all on public.klanten, public.users, public.werkbonnen, public.werkzaamheden,
  public.handtekeningen, public.tarieven from anon, authenticated;
grant select, insert, update, delete on public.klanten, public.users, public.werkbonnen,
  public.werkzaamheden, public.handtekeningen, public.tarieven to authenticated;

-- Gebruikers: medewerkers lezen, beheerders beheren
create policy users_lezen on public.users for select to authenticated using ((select private.is_medewerker()));
create policy users_toevoegen on public.users for insert to authenticated with check ((select private.is_beheerder()));
create policy users_wijzigen on public.users for update to authenticated using ((select private.is_beheerder())) with check ((select private.is_beheerder()));
create policy users_wissen on public.users for delete to authenticated using ((select private.is_beheerder()));

-- Tarieven: medewerkers lezen, beheerders beheren
create policy tarieven_lezen on public.tarieven for select to authenticated using ((select private.is_medewerker()));
create policy tarieven_toevoegen on public.tarieven for insert to authenticated with check ((select private.is_beheerder()));
create policy tarieven_wijzigen on public.tarieven for update to authenticated using ((select private.is_beheerder())) with check ((select private.is_beheerder()));
create policy tarieven_wissen on public.tarieven for delete to authenticated using ((select private.is_beheerder()));

-- Klanten: medewerkers lezen, toevoegen en wijzigen; wissen enkel door beheerders
create policy klanten_lezen on public.klanten for select to authenticated using ((select private.is_medewerker()));
create policy klanten_toevoegen on public.klanten for insert to authenticated with check ((select private.is_medewerker()));
create policy klanten_wijzigen on public.klanten for update to authenticated using ((select private.is_medewerker())) with check ((select private.is_medewerker()));
create policy klanten_wissen on public.klanten for delete to authenticated using ((select private.is_beheerder()));

-- Werkbonnen: technicus enkel zijn eigen bonnen, beheerder alles
create policy werkbonnen_lezen on public.werkbonnen for select to authenticated
  using ((select private.is_beheerder()) or (technicus_id = (select auth.uid()) and (select private.is_medewerker())));
create policy werkbonnen_toevoegen on public.werkbonnen for insert to authenticated
  with check ((select private.is_beheerder()) or (technicus_id = (select auth.uid()) and (select private.is_medewerker())));
create policy werkbonnen_wijzigen on public.werkbonnen for update to authenticated
  using ((select private.is_beheerder()) or (technicus_id = (select auth.uid()) and (select private.is_medewerker())))
  with check ((select private.is_beheerder()) or (technicus_id = (select auth.uid()) and (select private.is_medewerker())));
create policy werkbonnen_wissen on public.werkbonnen for delete to authenticated using ((select private.is_beheerder()));

-- Uren en handtekeningen volgen de rechten op de bon
create policy werkzaamheden_via_bon on public.werkzaamheden for all to authenticated
  using (exists (select 1 from public.werkbonnen b where b.id = werkbon_id))
  with check (exists (select 1 from public.werkbonnen b where b.id = werkbon_id));
create policy handtekeningen_via_bon on public.handtekeningen for all to authenticated
  using (exists (select 1 from public.werkbonnen b where b.id = werkbon_id))
  with check (exists (select 1 from public.werkbonnen b where b.id = werkbon_id));

create index if not exists werkbonnen_technicus_idx on public.werkbonnen (technicus_id);
create index if not exists werkbonnen_klant_idx on public.werkbonnen (klant_id);
create index if not exists werkzaamheden_werkbon_idx on public.werkzaamheden (werkbon_id);

-- 3. Geen dubbele klanten (hoofdletters en spaties tellen niet mee)
create unique index if not exists klanten_naam_uniek on public.klanten (lower(btrim(bedrijfsnaam)));

-- 4. Functies
create or replace function public.next_bonnummer() returns text
language plpgsql set search_path = '' as $$
begin
  return 'WB-' || to_char(current_date,'YYYY') || '-' || lpad(nextval('public.bonnummer_seq')::text,4,'0');
end $$;
revoke all on function public.next_bonnummer() from public, anon;
grant execute on function public.next_bonnummer() to authenticated;
revoke all on sequence public.bonnummer_seq from anon;
grant usage on sequence public.bonnummer_seq to authenticated;
revoke all on function public.rls_auto_enable() from public, anon, authenticated;

-- Bewaart klant, bon, uren en handtekening samen: alles of niets.
-- De app maakt het id, zodat opnieuw proberen nooit een dubbele bon geeft.
create or replace function public.bewaar_werkbon(
  p_id uuid, p_bon jsonb, p_klant jsonb, p_regels jsonb, p_handtekening text
) returns jsonb language plpgsql set search_path = '' as $$
declare
  v_klant uuid;
  v_nr text;
  v_naam text := btrim(p_klant->>'bedrijfsnaam');
begin
  if coalesce(v_naam,'') = '' then raise exception 'Vul een bedrijfsnaam in.'; end if;

  select id into v_klant from public.klanten where lower(btrim(bedrijfsnaam)) = lower(v_naam);
  if v_klant is null then
    insert into public.klanten (bedrijfsnaam, contactpersoon, email, adres, telefoon)
    values (v_naam, p_klant->>'contactpersoon', p_klant->>'email', p_klant->>'adres', p_klant->>'telefoon')
    returning id into v_klant;
  elsif coalesce((p_klant->>'bijwerken')::boolean, false) then
    update public.klanten set contactpersoon = p_klant->>'contactpersoon', email = p_klant->>'email',
      adres = p_klant->>'adres', telefoon = p_klant->>'telefoon' where id = v_klant;
  end if;

  update public.werkbonnen set klant_id = v_klant, datum = (p_bon->>'datum')::date,
    probleemomschrijving = p_bon->>'probleemomschrijving', materialen = p_bon->>'materialen',
    opmerkingen_klant = p_bon->>'opmerkingen_klant', status = p_bon->>'status'
  where id = p_id returning bonnummer into v_nr;

  if v_nr is null then
    v_nr := public.next_bonnummer();
    insert into public.werkbonnen (id, bonnummer, technicus_id, klant_id, datum, probleemomschrijving,
      materialen, opmerkingen_klant, status, latitude, longitude, locatie_naam)
    values (p_id, v_nr, (select auth.uid()), v_klant, (p_bon->>'datum')::date, p_bon->>'probleemomschrijving',
      p_bon->>'materialen', p_bon->>'opmerkingen_klant', p_bon->>'status',
      (p_bon->>'latitude')::numeric, (p_bon->>'longitude')::numeric, p_bon->>'locatie_naam');
  end if;

  delete from public.werkzaamheden where werkbon_id = p_id;
  insert into public.werkzaamheden (werkbon_id, omschrijving, uren, uurtarief)
  select p_id, r->>'omschrijving', (r->>'uren')::numeric, (r->>'uurtarief')::numeric
  from jsonb_array_elements(coalesce(p_regels,'[]'::jsonb)) r;

  delete from public.handtekeningen where werkbon_id = p_id;
  if p_handtekening is not null then
    insert into public.handtekeningen (werkbon_id, sig_storage_path) values (p_id, p_handtekening);
  end if;

  return jsonb_build_object('id', p_id, 'bonnummer', v_nr);
end $$;
revoke all on function public.bewaar_werkbon(uuid,jsonb,jsonb,jsonb,text) from public, anon;
grant execute on function public.bewaar_werkbon(uuid,jsonb,jsonb,jsonb,text) to authenticated;

-- 5. Afgeschermde opslag voor handtekeningen.
-- De app gebruikte 'werkbon-bestanden', maar die map bestond niet: er is nooit een beeld bewaard.
insert into storage.buckets (id, name, public) values ('werkbon-bestanden','werkbon-bestanden',false)
on conflict (id) do nothing;
create policy werkbon_bestanden_toevoegen on storage.objects for insert to authenticated
  with check (bucket_id = 'werkbon-bestanden' and (select private.is_medewerker()));
create policy werkbon_bestanden_lezen on storage.objects for select to authenticated
  using (bucket_id = 'werkbon-bestanden' and ((select private.is_beheerder())
    or (owner_id = (select auth.uid())::text and (select private.is_medewerker()))));
