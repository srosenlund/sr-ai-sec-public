# telegram-telescope

Forbereder Telegram-overvågning med [controllocked/TeleScope](https://github.com/controllocked/TeleScope) og kanallister fra [fastfire/deepdarkCTI](https://github.com/fastfire/deepdarkCTI).

## Hvad der er verificeret (2026-12-25)

- TeleScope er et Python-projekt (`pip install -r requirements.txt && pip install -e .`, kommando `telescope run`). Det har **ingen** Dockerfile, intet docker-compose og intet publiceret image. Derfor ligger det her som git submodule `vendor/TeleScope` (pinnet til `ccf03c0302ca1763a59adb098ba15eda9b3d2f5b`), og `Dockerfile` bygger det lokalt efter upstreams egen installationsvejledning.
- TeleScope læser `config.json` i projektroden og `.env` med `API_ID`, `API_HASH`, `SESSION_NAME`. Login sker med bruger-session (QR eller telefonkode), ikke bot-token.
- Source keys: `@kanal` for offentlige kanaler, `chat_id:-100...` for private. Invite-links (`t.me/+...`, `t.me/joinchat/...`) kan ikke bruges som source key.
- TeleScope ser kun kanaler, som kontoen allerede er medlem af.

## Filer

| Fil | Formål |
|---|---|
| `sync_deepdarkcti.py` | Henter de to deepdarkCTI-lister og skriver `data/deepdarkcti_telegram_seed.json`. |
| `config/config.example.json` | TeleScope-config med watchlist-, stealer-, combolist-, CVE- og IAB-regler. Notifikation til Saved Messages. |
| `.env.example` | Skabelon til Telegram API-credentials. |
| `Dockerfile`, `docker-compose.yml` | Lokal build af submodule. |

## Sync

```bash
uv run python services/telegram-telescope/sync_deepdarkcti.py \
  --telescope-config services/telegram-telescope/config/config.draft.json
```

Draften indeholder aktive offentlige kanaler som `sources`, alle `enabled: false`.

## Burner-konto, når den er klar

1. Opret en dedikeret Telegram-konto, der ikke er knyttet til private chats.
2. Log ind på https://my.telegram.org med den konto og opret en app. Kopiér `API_ID` og `API_HASH`.
3. `cp .env.example .env` og udfyld værdierne. `SESSION_NAME=/data/telescope` lægger sessionen i `data/`.
4. Meld kontoen ind i de kanaler, du vil følge, via linkene i seed-filen. Start med få infostealer-kanaler.
5. `cp config/config.draft.json config/config.json` og sæt `enabled: true` på de kanaler, kontoen er medlem af. Tilføj watchlist-domæner i reglen "Watchlist domain or brand mention".
6. Første login er interaktivt: `docker compose run --rm telescope telescope run` og scan QR-koden. Session-filen er en credential.
7. Derefter `docker compose up -d`. Matches gemmes i SQLite på `data/`.
8. For private grupper: arkivér dem i Telegram og kør `docker compose run --rm telescope telescope discover` for at få `chat_id:`-keys.

Uden Docker kan TeleScope køres direkte fra submodulet efter upstreams README. Brug kun en dedikeret konto, hvis du slår login-baseret overvågning til.

Læs TeleScopes `ETHICAL_USE.md` før brug. Kun defensiv brug.
