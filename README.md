# SalaGuard — Moduł 1

Aplikacja webowa do rezerwacji sal dydaktycznych zrealizowana w **ASP.NET Core 8 (Razor Pages) + Entity Framework Core + SQLite**


Domyślny adres: `https://localhost:7150` lub `http://localhost:5150`.

## Konta startowe (Stałe konto ADMIN + 6 użytkowników testowych)

| Login | Hasło startowe | Rola | Uwagi |
| :--- | :--- | :--- | :--- |
| `ADMIN` | `AdminSalaGuard2026!` | Administrator | Stałe konto systemowe (chronione przed usunięciem/blokadą) |
| `admin_test` | `TestAdminPass2026!` | Administrator | Konto testowe administratora |
| `pracownik1` | `PracownikJeden2026!` | Pracownik | Ma utworzone przykładowe rezerwacje |
| `pracownik2` | `PracownikDwa2026!` | Pracownik | Do testu próby anulowania cudzej rezerwacji (`403`) |
| `pracownik_nowy` | `StartOtp2026Ab` | Pracownik | Hasło jednorazowe (14 znaków, 24 h) — wymusza zmianę przy pierwszym logowaniu |
| `gosc1` | `GoscPodglad2026!` | Gość | Tylko odczyt — wejście na `/Admin/Users` lub `/Reservations/Create` zwraca `403` |
| `gosc_zablokowany` | `GoscZablokowany2026!` | Gość | Konto zablokowane — zwraca jednolity komunikat `Login lub hasło niepoprawne` |


# SalaGuard — Moduł 2 (Wariant 5)

Rozbudowa aplikacji **SalaGuard** z Modułu 1 o wszystkie wymagane mechanizmy **Modułu 2**

## Zaimplementowane zabezpieczenia (Moduł 2)

1. **Limit błędnych logowań + blokada konta na 15 min:** konfigurowalny limit prób w panelu `Polityka` (domyślnie `5`), po przekroczeniu konto zostaje zablokowane na `15 minut`, a ekran logowania wyświetla dokładny pozostały czas blokady (`HTTP 423`).
2. **CAPTCHA przy logowaniu (Wariant 5 — ASCII Art):** losowy 5-znakowy kod rysowany znakami ASCII (`AsciiCaptchaService`). Wyzwania zapisywane w bazie są **jednorazowe** (zużywane przy pierwszej próbie, również błędnej) i mają ograniczony czas ważności (domyślnie `180 s`).
3. **reCAPTCHA / Cloudflare Turnstile przy zmianie hasła:** strony `/Account/ChangePassword` oraz `/Account/ForceChangePassword` weryfikują token po stronie serwera (`ExternalCaptchaService`). Brak tokenu lub niepoprawny token skutkuje odrzuceniem formularza (`HTTP 400`). Domyślnie skonfigurowany jest **Cloudflare Turnstile** z oficjalnymi kluczami testowymi (można wkleić własne klucze Turnstile lub przełączyć na `"Provider": "RecaptchaV2"` w `appsettings.json`).
4. **Pułapka na boty (Honeypot):** ukryte przez CSS pole `Input.Website` w formularzu logowania. Jego wypełnienie natychmiast odrzuca próbę i loguje zdarzenie `BOT_HONEYPOT_TRIGGERED`.
5. **Canarytokens (konto-pułapka):** stałe konto-pułapka `svc_backup_admin`. Każda próba logowania wywołuje URL Web Bug z `canarytokens.org` (wklejany w panelu `Admin -> Polityka`), wysyła alert e-mail i loguje `HONEYTOKEN_ACCOUNT_USED`.
6. **Zadanie dodatkowe (Password Spraying):** limit prób logowania z jednego adresu IP niezależnie od loginu (`IpLoginAttempts`, domyślnie `10` prób / `15 min`), zwracający `HTTP 429 Too Many Requests`.


