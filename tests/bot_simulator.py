#!/usr/bin/env python3
"""
Skrypt symulujący zautomatyzowane ataki bota na WŁASNĄ lokalną aplikację SalaGuard (Moduł 2).
Wykorzystuje wyłącznie bibliotekę standardową Pythona 3 (nie wymaga pip install).

UWAGA: Uruchamiać wyłącznie przeciwko własnej lokalnej instancji aplikacji!
Użycie:
    python tests/bot_simulator.py
    python tests/bot_simulator.py http://localhost:5150
"""

import http.cookiejar
import html
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

# Mapa glifów ASCII Art (symuluje bota wyposażonego w prosty OCR dla własnej CAPTCHA)
GLYPHS = {
    "2": (" ### ", "#   #", "  ## ", " #   ", "#####"),
    "3": ("#### ", "    #", " ### ", "    #", "#### "),
    "4": ("#   #", "#   #", "#####", "    #", "    #"),
    "5": ("#####", "#    ", "#### ", "    #", "#### "),
    "6": (" ### ", "#    ", "#### ", "#   #", " ### "),
    "7": ("#####", "   # ", "  #  ", " #   ", " #   "),
    "8": (" ### ", "#   #", " ### ", "#   #", " ### "),
    "9": (" ### ", "#   #", " ####", "    #", " ### "),
    "A": (" ### ", "#   #", "#####", "#   #", "#   #"),
    "B": ("#### ", "#   #", "#### ", "#   #", "#### "),
    "C": (" ####", "#    ", "#    ", "#    ", " ####"),
    "D": ("#### ", "#   #", "#   #", "#   #", "#### "),
    "E": ("#####", "#    ", "#### ", "#    ", "#####"),
    "F": ("#####", "#    ", "#### ", "#    ", "#    "),
    "H": ("#   #", "#   #", "#####", "#   #", "#   #"),
    "K": ("#   #", "#  # ", "###  ", "#  # ", "#   #"),
    "M": ("#   #", "## ##", "# # #", "#   #", "#   #"),
    "N": ("#   #", "##  #", "# # #", "#  ##", "#   #"),
    "P": ("#### ", "#   #", "#### ", "#    ", "#    "),
    "Q": (" ### ", "#   #", "#   #", "#  ##", " ####"),
    "R": ("#### ", "#   #", "#### ", "#  # ", "#   #"),
    "S": (" ####", "#    ", " ### ", "    #", "#### "),
    "T": ("#####", "  #  ", "  #  ", "  #  ", "  #  "),
    "U": ("#   #", "#   #", "#   #", "#   #", " ### "),
    "V": ("#   #", "#   #", "#   #", " # # ", "  #  "),
    "W": ("#   #", "#   #", "# # #", "## ##", "#   #"),
    "X": ("#   #", " # # ", "  #  ", " # # ", "#   #"),
    "Y": ("#   #", " # # ", "  #  ", "  #  ", "  #  "),
    "Z": ("#####", "   # ", "  #  ", " #   ", "#####"),
}
REVERSE_GLYPHS = {v: k for k, v in GLYPHS.items()}


def solve_ascii_captcha(ascii_block: str) -> str:
    """Prosty parser ASCII Art — demonstruje, dlaczego własna CAPTCHA nie może być jedyną warstwą ochrony."""
    lines = [line for line in ascii_block.replace("\r\n", "\n").split("\n") if line.strip() != ""]
    if len(lines) != 5:
        return ""
    # Każdy znak ma szerokość 5, odstęp między znakami = 2 (krok = 7)
    max_len = max(len(l) for l in lines)
    padded = [l.ljust(max_len) for l in lines]
    result = []
    pos = 0
    while pos + 5 <= max_len:
        glyph = tuple(row[pos:pos + 5] for row in padded)
        if glyph in REVERSE_GLYPHS:
            result.append(REVERSE_GLYPHS[glyph])
            pos += 7
        else:
            pos += 1
    return "".join(result)


class BotClient:
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self.cj = http.cookiejar.CookieJar()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj),
            urllib.request.HTTPSHandler(context=ctx),
        )
        self.opener.addheaders = [("User-Agent", "SalaGuard-BotSimulator/2.0")]

    def get(self, path: str):
        url = self.base_url + path
        try:
            with self.opener.open(url, timeout=8) as resp:
                return resp.getcode(), resp.geturl(), resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, e.geturl(), e.read().decode("utf-8", errors="replace")

    def post(self, path: str, data: dict):
        url = self.base_url + path
        encoded = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(url, data=encoded, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with self.opener.open(req, timeout=8) as resp:
                return resp.getcode(), resp.geturl(), resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, e.geturl(), e.read().decode("utf-8", errors="replace")


def extract_login_form(page_html: str) -> dict:
    token_m = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', page_html)
    cid_m = re.search(r'name="Input\.CaptchaChallengeId"[^>]*value="([^"]+)"', page_html)
    art_m = re.search(r'<pre[^>]*class="ascii-captcha"[^>]*>(.*?)</pre>', page_html, re.S)
    ascii_art = html.unescape(art_m.group(1)) if art_m else ""
    return {
        "csrf": token_m.group(1) if token_m else "",
        "challenge_id": cid_m.group(1) if cid_m else "",
        "ascii_art": ascii_art,
        "solved_captcha": solve_ascii_captcha(ascii_art) if ascii_art else "",
    }


def detect_base_url() -> str:
    if len(sys.argv) > 1:
        return sys.argv[1].rstrip("/")
    for candidate in ("https://localhost:7150", "http://localhost:5150"):
        try:
            bot = BotClient(candidate)
            code, _, _ = bot.get("/Account/Login")
            if code in (200, 429):
                return candidate
        except Exception:
            continue
    print("[BŁĄD] Nie udało się połączyć z aplikacją SalaGuard (sprawdź, czy projekt działa w Visual Studio).")
    sys.exit(1)


def main():
    base_url = detect_base_url()
    print("=" * 78)
    print(f"  SalaGuard — Symulator ataków bota (Moduł 2) | Cel: {base_url}")
    print("=" * 78)
    print("WSKAZÓWKA: Jeśli powtarzasz test, kliknij wcześniej w panelu ADMIN -> Polityka:")
    print("           'Wyczyść blokady IP' oraz 'Odblokuj konta czasowo'.\n")

    summary = []

    # ------------------------------------------------------------------
    # TEST 1: Pułapka na boty (Honeypot)
    # ------------------------------------------------------------------
    bot1 = BotClient(base_url)
    _, _, body = bot1.get("/Account/Login")
    form = extract_login_form(body)
    code, url, resp = bot1.post("/Account/Login", {
        "__RequestVerificationToken": form["csrf"],
        "Input.Username": "pracownik1",
        "Input.Password": "PracownikJeden2026!",  # nawet poprawne hasło!
        "Input.CaptchaChallengeId": form["challenge_id"],
        "Input.CaptchaAnswer": form["solved_captcha"],
        "Input.Website": "https://spam-bot.example",  # wypełnione ukryte pole honeypot
    })
    ok1 = (code == 400) and ("/Account/Login" in url)
    summary.append(("1. Honeypot (ukryte pole)", "ZADZIAŁAŁO" if ok1 else "NIE ZADZIAŁAŁO",
                    f"HTTP {code}, odrzucono mimo poprawnego hasła"))
    print(f"[TEST 1] Honeypot -> HTTP {code} ({'ZABLOKOWANO BOTA' if ok1 else 'UWAGA: PRZEPUSZCZONO'})")

    # ------------------------------------------------------------------
    # TEST 2: ASCII Art CAPTCHA — błędna odpowiedź oraz próba ponownego użycia (replay)
    # ------------------------------------------------------------------
    bot2 = BotClient(base_url)
    _, _, body = bot2.get("/Account/Login")
    form = extract_login_form(body)
    code_bad, _, resp_bad = bot2.post("/Account/Login", {
        "__RequestVerificationToken": form["csrf"],
        "Input.Username": "pracownik1",
        "Input.Password": "PracownikJeden2026!",
        "Input.CaptchaChallengeId": form["challenge_id"],
        "Input.CaptchaAnswer": "ZZZZZ",  # zły kod
        "Input.Website": "",
    })
    # Próba powtórnego użycia tego samego ChallengeId z poprawnym rozwiązaniem (test jednorazowości!)
    form_after = extract_login_form(resp_bad)
    code_replay, _, resp_replay = bot2.post("/Account/Login", {
        "__RequestVerificationToken": form_after["csrf"] or form["csrf"],
        "Input.Username": "pracownik1",
        "Input.Password": "PracownikJeden2026!",
        "Input.CaptchaChallengeId": form["challenge_id"],  # STARE ID
        "Input.CaptchaAnswer": form["solved_captcha"],     # poprawna odpowiedź do starego ID
        "Input.Website": "",
    })
    ok2 = (code_bad == 400) and (code_replay == 400) and ("zużyte" in resp_replay or "nieprawidłowe" in resp_replay)
    summary.append(("2. ASCII CAPTCHA (błąd + jednorazowość)", "ZADZIAŁAŁO" if ok2 else "NIE ZADZIAŁAŁO",
                    f"Zły kod: HTTP {code_bad}, Replay ID: HTTP {code_replay}"))
    print(f"[TEST 2] ASCII CAPTCHA (błąd + replay) -> HTTP {code_bad} / HTTP {code_replay}")

    # ------------------------------------------------------------------
    # TEST 3: Zmiana hasła bez tokenu Cloudflare Turnstile / Google reCAPTCHA
    # ------------------------------------------------------------------
    bot3 = BotClient(base_url)
    _, _, body = bot3.get("/Account/Login")
    form = extract_login_form(body)
    code_login, url_login, _ = bot3.post("/Account/Login", {
        "__RequestVerificationToken": form["csrf"],
        "Input.Username": "pracownik2",
        "Input.Password": "PracownikDwa2026!",
        "Input.CaptchaChallengeId": form["challenge_id"],
        "Input.CaptchaAnswer": form["solved_captcha"],
        "Input.Website": "",
    })
    if "/Account/Login" not in url_login:
        _, _, cp_html = bot3.get("/Account/ChangePassword")
        csrf_m = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', cp_html)
        code_cp, _, resp_cp = bot3.post("/Account/ChangePassword", {
            "__RequestVerificationToken": csrf_m.group(1) if csrf_m else "",
            "Input.CurrentPassword": "PracownikDwa2026!",
            "Input.NewPassword": "NoweSilneHasloTest2026!",
            "Input.ConfirmPassword": "NoweSilneHasloTest2026!",
            # CELOWY BRAK tokenu cf-turnstile-response / g-recaptcha-response
        })
        ok3 = (code_cp == 400) and ("CAPTCHA" in resp_cp or "tokenu" in resp_cp)
        summary.append(("3. Zmiana hasła bez tokenu CAPTCHA", "ZADZIAŁAŁO" if ok3 else "NIE ZADZIAŁAŁO",
                        f"HTTP {code_cp}, odrzucono formularz bez tokenu"))
        print(f"[TEST 3] ChangePassword bez tokenu -> HTTP {code_cp}")
    else:
        summary.append(("3. Zmiana hasła bez tokenu CAPTCHA", "POMINIĘTO", f"Nie udało się zalogować pracownik2 (HTTP {code_login})"))
        print(f"[TEST 3] Pominięto — nie zalogowano pracownik2 (HTTP {code_login})")

    # ------------------------------------------------------------------
    # TEST 4: Konto-pułapka Canarytoken (svc_backup_admin)
    # ------------------------------------------------------------------
    bot4 = BotClient(base_url)
    _, _, body = bot4.get("/Account/Login")
    form = extract_login_form(body)
    code_ht, url_ht, _ = bot4.post("/Account/Login", {
        "__RequestVerificationToken": form["csrf"],
        "Input.Username": "svc_backup_admin",
        "Input.Password": "ProbeBackupPass123!",
        "Input.CaptchaChallengeId": form["challenge_id"],
        "Input.CaptchaAnswer": form["solved_captcha"],
        "Input.Website": "",
    })
    ok4 = ("/Account/Login" in url_ht) and code_ht in (200, 429)
    summary.append(("4. Konto-pułapka Canarytoken", "WYZWOLONO" if ok4 else "BŁĄD",
                    "Próba na svc_backup_admin -> sprawdź AuditLogs i e-mail"))
    print(f"[TEST 4] Konto-pułapka (svc_backup_admin) -> HTTP {code_ht} (alert wysłany, jeśli URL skonfigurowany)")

    # ------------------------------------------------------------------
    # TEST 5: Brute Force na jedno konto (gosc1) -> blokada na 15 minut
    # ------------------------------------------------------------------
    bot5 = BotClient(base_url)
    locked_detected = False
    lock_attempt = 0
    lock_excerpt = ""
    for i in range(1, 8):
        _, _, body = bot5.get("/Account/Login")
        form = extract_login_form(body)
        code_bf, _, resp_bf = bot5.post("/Account/Login", {
            "__RequestVerificationToken": form["csrf"],
            "Input.Username": "gosc1",
            "Input.Password": f"BledneHasloBruteForce_{i}",
            "Input.CaptchaChallengeId": form["challenge_id"],
            "Input.CaptchaAnswer": form["solved_captcha"],
            "Input.Website": "",
        })
        print(f"   [BruteForce #{i}] gosc1 (CAPTCHA={form['solved_captcha']}) -> HTTP {code_bf}")
        if code_bf == 423 or "Pozostały czas blokady" in resp_bf:
            locked_detected = True
            lock_attempt = i
            m = re.search(r"Pozostały czas blokady:[^<]+", resp_bf)
            lock_excerpt = m.group(0) if m else "Blokada 15 min aktywna"
            break
        if code_bf == 429:
            lock_excerpt = "Zatrzymano wcześniej limitem IP (HTTP 429)"
            break

    summary.append(("5. Brute Force -> blokada konta (15 min)", "ZADZIAŁAŁO" if locked_detected else "ZATRZYMANO INACZEJ",
                    f"Próba #{lock_attempt}: {lock_excerpt}" if locked_detected else lock_excerpt))

    # ------------------------------------------------------------------
    # TEST 6: Password Spraying -> limit prób z jednego IP (HTTP 429)
    # ------------------------------------------------------------------
    bot6 = BotClient(base_url)
    ip_blocked = False
    spray_attempt = 0
    targets = ["pracownik1", "admin_test", "nieistniejacy1", "nieistniejacy2",
               "nieistniejacy3", "nieistniejacy4", "nieistniejacy5", "nieistniejacy6",
               "nieistniejacy7", "nieistniejacy8", "nieistniejacy9", "nieistniejacy10"]
    for idx, user in enumerate(targets, 1):
        _, _, body = bot6.get("/Account/Login")
        form = extract_login_form(body)
        code_ps, _, resp_ps = bot6.post("/Account/Login", {
            "__RequestVerificationToken": form["csrf"],
            "Input.Username": user,
            "Input.Password": "Lato2026!",  # jedno popularne hasło na wielu kontach
            "Input.CaptchaChallengeId": form["challenge_id"],
            "Input.CaptchaAnswer": form["solved_captcha"],
            "Input.Website": "",
        })
        print(f"   [PasswordSpray #{idx}] {user} -> HTTP {code_ps}")
        if code_ps == 429:
            ip_blocked = True
            spray_attempt = idx
            break

    summary.append(("6. Password Spraying -> limit IP (429)", "ZADZIAŁAŁO" if ip_blocked else "NIE ZADZIAŁAŁO",
                    f"Zablokowano IP przy próbie #{spray_attempt} (HTTP 429)" if ip_blocked else "Nie osiągnięto limitu IP"))

    # ------------------------------------------------------------------
    # ZESTAWIENIE KOŃCOWE
    # ------------------------------------------------------------------
    print("\n" + "=" * 78)
    print(f"{'ZABEZPIECZENIE':<40} | {'STATUS':<15} | SZCZEGÓŁY")
    print("-" * 78)
    for name, status, details in summary:
        print(f"{name:<40} | {status:<15} | {details}")
    print("=" * 78)
    print("Wskazówka: Zaloguj się z innego IP lub po wyczyszczeniu blokad jako ADMIN")
    print("           i sprawdź zakładkę 'Dziennik' (/Admin/Audit) — widać tam wszystkie zdarzenia.")


if __name__ == "__main__":
    main()
