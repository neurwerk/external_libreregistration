# Private client training

## Administration

1. Log in at `/admin/login` using the environment-seeded admin account.
2. Open **Clients** and create a client with a name, shared password, and default
   language: English, German, Dutch, or French. No client email is required.
3. Create an event using the client's **New event** link, or select the client in
   the event form. Each new event requires a client.
4. Share the client's URL and password with their attendees:
   - `/clients/{client-uuid}/` lists that client's events.
   - `/clients/{client-uuid}/{event-uuid}` opens one event.

The home page is empty. There is no public client directory, account registration,
user account area, manager login, or public event feed. The admin alone creates
clients/events and changes client passwords. Blank passwords on the client edit
form keep the current password. A password change invalidates existing visitor
access. Passwords are hashed; they cannot be read back from the admin interface.

## Attendee experience

The invitation page reveals no client name or event details. Entering the shared
password grants access to that client's pages for the browser session (up to seven
days). Only one client is unlocked at a time. Client access never grants admin rights.

The client default language is used before and after unlocking. Visitors can switch
languages; that preference is saved for the individual client, not across clients.
Attendees register without accounts. **Name and valid email are required**;
comments are optional. No CAPTCHA is required behind the password gate.

When SMTP is configured, registration confirmation emails include a cancellation
link. Cancellation requires the client's password and an explicit confirmation;
opening the link alone does not cancel the registration.

## Private resources

- `/clients/{client-uuid}/events.ics` — client calendar download.
- `/clients/{client-uuid}/events.json` — client event data.
- `/clients/{client-uuid}/{event-uuid}/ical` — one event's calendar download.
- `/clients/{client-uuid}/{event-uuid}/media/{filename}` — event images.

All require the same client password session, including direct requests. Event IDs
are checked against the client. Pages are marked `noindex` and `private, no-store`.
Old `/event/{slug}`, global feeds, and public `/uploads/` paths are disabled.
Calendar downloads use private UUID URLs; external calendar software cannot fetch
these endpoints without the browser's authenticated session.

## Database and build

Use a fresh database for this edition; no old-data transfer is needed. Schema
creation uses the existing migration runner and runs automatically on startup.
The legacy `slug` database column is internal only; new entries contain the event
UUID and there is no editable slug or slug-based public URL.

```sh
go run github.com/a-h/templ/cmd/templ@v0.3.1020 generate
go test ./...
go vet ./...
go build -o bin/server ./cmd/server
```

Use the existing standalone Tailwind build, or locally:

```sh
npm install --no-save --package-lock=false tailwindcss @tailwindcss/cli @tailwindcss/typography
npx tailwindcss -i static/css/input.css -o static/css/output.css --minify
```

Generated templates, CSS, and binaries are ignored by Git. The parent website
repository builds this checkout using `events/Dockerfile`. Its deployment
environment files are `events/.env` and `events/.env.example` in that repository.
