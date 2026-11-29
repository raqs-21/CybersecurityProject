using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Security;
using SalaGuard.Services;

namespace SalaGuard.Pages.Account;

[AllowAnonymous]
public class LoginModel : PageModel
{
    private const string GenericLoginError = "Login lub hasło niepoprawne";

    private readonly AppDbContext _db;
    private readonly IPasswordHasherService _hasher;
    private readonly ISessionService _sessions;
    private readonly IAuditService _audit;
    private readonly IPasswordPolicyService _policyService;
    private readonly IAsciiCaptchaService _asciiCaptcha;
    private readonly ICanarytokenService _canary;
    private readonly IRateLimitService _rateLimit;

    public LoginModel(
        AppDbContext db,
        IPasswordHasherService hasher,
        ISessionService sessions,
        IAuditService audit,
        IPasswordPolicyService policyService,
        IAsciiCaptchaService asciiCaptcha,
        ICanarytokenService canary,
        IRateLimitService rateLimit)
    {
        _db = db;
        _hasher = hasher;
        _sessions = sessions;
        _audit = audit;
        _policyService = policyService;
        _asciiCaptcha = asciiCaptcha;
        _canary = canary;
        _rateLimit = rateLimit;
    }

    [BindProperty]
    public LoginInput Input { get; set; } = new();

    public bool IsCaptchaEnabled { get; private set; }
    public AsciiCaptchaView? Captcha { get; private set; }
    public string? InfoBanner { get; private set; }
    public string? ErrorMessage { get; private set; }
    public string? LockoutBanner { get; private set; }

    public class LoginInput
    {
        [Required(ErrorMessage = "Podaj login.")]
        public string Username { get; set; } = string.Empty;

        [Required(ErrorMessage = "Podaj hasło.")]
        [DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        // Moduł 2 — Wariant 5: ASCII Art CAPTCHA
        public string? CaptchaChallengeId { get; set; }
        public string? CaptchaAnswer { get; set; }

        // Moduł 2 — Pułapka na boty (honeypot): pole ukryte CSS, człowiek nigdy go nie wypełnia
        public string? Website { get; set; }
    }

    public async Task<IActionResult> OnGetAsync(string? reason = null)
    {
        if (User.Identity?.IsAuthenticated == true)
            return RedirectToPage("/Index");

        if (reason == "timeout")
            InfoBanner = "Twoja sesja wygasła z powodu bezczynności. Zaloguj się ponownie.";
        else if (reason == "logout")
            InfoBanner = "Wylogowano pomyślnie.";

        await PrepareCaptchaAsync();
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var policy = await _policyService.GetPolicyAsync();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var ua = HttpContext.Request.Headers.UserAgent.ToString();

        // WARSTWA 1 (zadanie dodatkowe): limit prób logowania z jednego IP niezależnie od loginu (ochrona przed password spraying)
        var ipStatus = await _rateLimit.CheckIpLimitAsync(ip, policy.IpRateLimitMaxAttempts, policy.IpRateLimitWindowMinutes);
        if (ipStatus.IsBlocked)
        {
            await _audit.LogAsync(Input.Username?.Trim() ?? "", "IP_RATE_LIMIT_EXCEEDED",
                $"Zablokowano IP {ip} po {ipStatus.CurrentCount}/{ipStatus.MaxAttempts} próbach w oknie {policy.IpRateLimitWindowMinutes} min.",
                false, ip);
            Response.StatusCode = StatusCodes.Status429TooManyRequests;
            Response.Headers["Retry-After"] = ipStatus.RetryAfterSeconds.ToString();
            LockoutBanner = $"Przekroczono limit prób logowania z Twojego adresu IP ({ipStatus.MaxAttempts} prób / {policy.IpRateLimitWindowMinutes} min). Spróbuj ponownie za {FormatDuration(ipStatus.RetryAfterSeconds)}.";
            await PrepareCaptchaAsync();
            return Page();
        }

        // WARSTWA 2: Pułapka na boty (honeypot) — wypełnienie ukrytego pola oznacza automat
        if (!string.IsNullOrWhiteSpace(Input.Website))
        {
            await _rateLimit.RecordFailedAttemptAsync(ip, Input.Username ?? "", "HONEYPOT");
            await _audit.LogAsync(Input.Username?.Trim() ?? "", "BOT_HONEYPOT_TRIGGERED",
                $"Wykryto bota — wypełniono ukryte pole honeypot ('{Truncate(Input.Website, 40)}').", false, ip);
            Response.StatusCode = StatusCodes.Status400BadRequest;
            ErrorMessage = GenericLoginError;
            await PrepareCaptchaAsync();
            return Page();
        }

        // WARSTWA 3: Jednorazowa CAPTCHA ASCII Art (Wariant 5) z ograniczonym czasem ważności
        if (policy.EnableLoginCaptcha)
        {
            var captchaCheck = await _asciiCaptcha.ValidateAndConsumeAsync(Input.CaptchaChallengeId, Input.CaptchaAnswer);
            if (!captchaCheck.IsValid)
            {
                await _rateLimit.RecordFailedAttemptAsync(ip, Input.Username ?? "", "CAPTCHA_FAILED");
                await _audit.LogAsync(Input.Username?.Trim() ?? "", "LOGIN_CAPTCHA_FAILED",
                    captchaCheck.ErrorMessage ?? "Błąd CAPTCHA.", false, ip);
                Response.StatusCode = StatusCodes.Status400BadRequest;
                ErrorMessage = captchaCheck.ErrorMessage;
                Input.CaptchaAnswer = string.Empty;
                await PrepareCaptchaAsync();
                return Page();
            }
        }

        if (!ModelState.IsValid)
        {
            ErrorMessage = GenericLoginError;
            await PrepareCaptchaAsync();
            return Page();
        }

        var normalized = Input.Username.Trim().ToUpperInvariant();
        var user = await _db.Users
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.NormalizedUsername == normalized);

        if (user is null)
        {
            _hasher.VerifyDummy(Input.Password);
            await _rateLimit.RecordFailedAttemptAsync(ip, Input.Username.Trim(), "UNKNOWN_USER");
            await _audit.LogAsync(Input.Username.Trim(), "LOGIN_FAILED", "Niepoprawny login.", false, ip);
            ErrorMessage = GenericLoginError;
            await PrepareCaptchaAsync();
            return Page();
        }

        // WARSTWA 4: Konto-pułapka (Canarytoken) — każde użycie wyzwala alert i nigdy nie loguje
        if (user.IsHoneytokenAccount)
        {
            _hasher.VerifyDummy(Input.Password);
            await _canary.TriggerHoneytokenAccountAlertAsync(user.Username, ip, ua);
            await _rateLimit.RecordFailedAttemptAsync(ip, user.Username, "HONEYTOKEN");
            ErrorMessage = GenericLoginError;
            await PrepareCaptchaAsync();
            return Page();
        }

        // WARSTWA 5: Sprawdzenie aktywnej czasowej blokady konta (15 min)
        var now = DateTime.UtcNow;
        if (user.LockoutEndUtc.HasValue && user.LockoutEndUtc.Value > now)
        {
            int remainingSec = Math.Max(1, (int)Math.Ceiling((user.LockoutEndUtc.Value - now).TotalSeconds));
            await _rateLimit.RecordFailedAttemptAsync(ip, user.Username, "ACCOUNT_LOCKED");
            await _audit.LogAsync(user.Username, "LOGIN_LOCKED_OUT",
                $"Próba logowania na tymczasowo zablokowane konto. Pozostało: {FormatDuration(remainingSec)}.", false, ip);
            Response.StatusCode = StatusCodes.Status423Locked;
            LockoutBanner = $"Konto zostało tymczasowo zablokowane po przekroczeniu limitu błędnych logowań. Pozostały czas blokady: {FormatDuration(remainingSec)}.";
            await PrepareCaptchaAsync();
            return Page();
        }

        // Jeśli poprzednia blokada już wygasła, resetujemy licznik przed sprawdzeniem hasła
        if (user.LockoutEndUtc.HasValue && user.LockoutEndUtc.Value <= now)
        {
            user.LockoutEndUtc = null;
            user.FailedLoginAttempts = 0;
        }

        bool passwordOk = _hasher.VerifyPassword(Input.Password, user.PasswordHash);
        if (!passwordOk)
        {
            user.FailedLoginAttempts++;
            await _rateLimit.RecordFailedAttemptAsync(ip, user.Username, "BAD_PASSWORD");

            int maxAttempts = Math.Max(1, policy.MaxFailedLoginAttempts);
            int lockMinutes = Math.Max(1, policy.AccountLockoutMinutes);

            if (user.FailedLoginAttempts >= maxAttempts)
            {
                user.LockoutEndUtc = now.AddMinutes(lockMinutes);
                await _db.SaveChangesAsync();
                await _audit.LogAsync(user.Username, "ACCOUNT_LOCKED_OUT",
                    $"Konto zablokowane na {lockMinutes} min po {user.FailedLoginAttempts} nieudanych próbach.", false, ip);
                Response.StatusCode = StatusCodes.Status423Locked;
                LockoutBanner = $"Przekroczono limit {maxAttempts} nieudanych prób logowania. Konto zostało zablokowane. Pozostały czas blokady: {FormatDuration(lockMinutes * 60)}.";
            }
            else
            {
                await _db.SaveChangesAsync();
                await _audit.LogAsync(user.Username, "LOGIN_FAILED",
                    $"Niepoprawne hasło (próba {user.FailedLoginAttempts}/{maxAttempts}).", false, ip);
                ErrorMessage = GenericLoginError;
            }

            await PrepareCaptchaAsync();
            return Page();
        }

        if (user.IsBlocked)
        {
            await _rateLimit.RecordFailedAttemptAsync(ip, user.Username, "ADMIN_BLOCKED");
            await _audit.LogAsync(user.Username, "LOGIN_FAILED", "Próba logowania na konto zablokowane przez administratora.", false, ip);
            ErrorMessage = GenericLoginError;
            await PrepareCaptchaAsync();
            return Page();
        }

        if (user.IsOneTimePassword && user.OneTimePasswordExpiresUtc.HasValue && now > user.OneTimePasswordExpiresUtc.Value)
        {
            await _rateLimit.RecordFailedAttemptAsync(ip, user.Username, "OTP_EXPIRED");
            await _audit.LogAsync(user.Username, "LOGIN_FAILED", "Hasło jednorazowe wygasło.", false, ip);
            ErrorMessage = GenericLoginError;
            await PrepareCaptchaAsync();
            return Page();
        }

        // Poprawne logowanie zeruje licznik błędnych prób
        if (user.FailedLoginAttempts > 0 || user.LockoutEndUtc.HasValue)
        {
            user.FailedLoginAttempts = 0;
            user.LockoutEndUtc = null;
            await _db.SaveChangesAsync();
        }

        if (user.TwoFactorEnabled && !string.IsNullOrEmpty(user.ProtectedTwoFactorSecret))
        {
            var preClaims = new[] { new Claim(CustomClaimTypes.PreAuthUserId, user.Id.ToString()) };
            var preIdentity = new ClaimsIdentity(preClaims, AuthSchemes.TwoFactorPreAuth);
            await HttpContext.SignInAsync(AuthSchemes.TwoFactorPreAuth, new ClaimsPrincipal(preIdentity));
            await _audit.LogAsync(user.Username, "LOGIN_STEP1_OK", "Poprawne hasło, oczekiwanie na kod TOTP.", true, ip);
            return RedirectToPage("/Account/Verify2fa");
        }

        await _sessions.CreateSessionAndSignInAsync(HttpContext, user);
        await _audit.LogAsync(user.Username, "LOGIN_SUCCESS", "Zalogowano pomyślnie.", true, ip);

        if (user.MustChangePassword)
            return RedirectToPage("/Account/ForceChangePassword");

        return RedirectToPage("/Index");
    }

    private async Task PrepareCaptchaAsync()
    {
        var policy = await _policyService.GetPolicyAsync();
        IsCaptchaEnabled = policy.EnableLoginCaptcha;
        if (IsCaptchaEnabled)
        {
            var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
            Captcha = await _asciiCaptcha.CreateChallengeAsync(ip, policy.CaptchaTtlSeconds);
            Input.CaptchaChallengeId = Captcha.ChallengeId;
        }
    }

    private static string FormatDuration(int totalSeconds)
    {
        int mins = totalSeconds / 60;
        int secs = totalSeconds % 60;
        return mins > 0 ? $"{mins} min {secs:D2} s" : $"{secs} s";
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];
}
