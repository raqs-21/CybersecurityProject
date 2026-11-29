using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SalaGuard.Data;
using SalaGuard.Models;
using SalaGuard.Security;
using SalaGuard.Services;

namespace SalaGuard.Pages.Account;

[Authorize]
public class ChangePasswordModel : PageModel
{
    private readonly AppDbContext _db;
    private readonly IPasswordPolicyService _policyService;
    private readonly IPasswordHasherService _hasher;
    private readonly ISessionService _sessions;
    private readonly IAuditService _audit;
    private readonly IExternalCaptchaService _externalCaptcha;

    public ChangePasswordModel(
        AppDbContext db,
        IPasswordPolicyService policyService,
        IPasswordHasherService hasher,
        ISessionService sessions,
        IAuditService audit,
        IExternalCaptchaService externalCaptcha)
    {
        _db = db;
        _policyService = policyService;
        _hasher = hasher;
        _sessions = sessions;
        _audit = audit;
        _externalCaptcha = externalCaptcha;
    }

    public SecurityPolicy CurrentPolicy { get; private set; } = new();
    public ExternalCaptchaClientConfig CaptchaConfig { get; private set; } = null!;
    public List<string> ValidationErrors { get; private set; } = new();

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public class InputModel
    {
        [Required(ErrorMessage = "Podaj aktualne hasło.")]
        [DataType(DataType.Password)]
        public string CurrentPassword { get; set; } = string.Empty;

        [Required(ErrorMessage = "Podaj nowe hasło.")]
        [DataType(DataType.Password)]
        public string NewPassword { get; set; } = string.Empty;

        [Required(ErrorMessage = "Powtórz nowe hasło.")]
        [DataType(DataType.Password)]
        public string ConfirmPassword { get; set; } = string.Empty;
    }

    public async Task OnGetAsync()
    {
        CurrentPolicy = await _policyService.GetPolicyAsync();
        CaptchaConfig = _externalCaptcha.GetClientConfig();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        CurrentPolicy = await _policyService.GetPolicyAsync();
        CaptchaConfig = _externalCaptcha.GetClientConfig();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        // Moduł 2: obowiązkowa weryfikacja tokenu reCAPTCHA / Cloudflare Turnstile po stronie serwera
        string? captchaToken = Request.Form[CaptchaConfig.ResponseFieldName].FirstOrDefault();
        var captchaResult = await _externalCaptcha.VerifyTokenAsync(captchaToken, ip);
        if (!captchaResult.Success)
        {
            ValidationErrors.Add(captchaResult.ErrorMessage ?? "Wymagana jest poprawna weryfikacja CAPTCHA.");
            await _audit.LogAsync(User.Identity?.Name ?? "", "PASSWORD_CHANGE_CAPTCHA_FAILED",
                $"Odrzucono próbę zmiany hasła ({CaptchaConfig.Provider}): {captchaResult.ErrorMessage}", false, ip);
            Response.StatusCode = StatusCodes.Status400BadRequest;
            return Page();
        }

        if (!ModelState.IsValid)
        {
            ValidationErrors.Add("Wypełnij wszystkie pola formularza.");
            return Page();
        }

        if (Input.NewPassword != Input.ConfirmPassword)
        {
            ValidationErrors.Add("Nowe hasło i jego powtórzenie muszą być identyczne.");
            return Page();
        }

        var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var user = await _db.Users.FindAsync(userId);
        if (user is null) return RedirectToPage("/Account/Login");

        if (!_hasher.VerifyPassword(Input.CurrentPassword, user.PasswordHash))
        {
            ValidationErrors.Add("Aktualne hasło jest niepoprawne.");
            await _audit.LogAsync(user.Username, "PASSWORD_CHANGE_FAILED",
                "Podano niepoprawne obecne hasło.", false, ip);
            return Page();
        }

        var check = await _policyService.ValidateNewPasswordAsync(userId, Input.NewPassword);
        if (!check.IsValid)
        {
            ValidationErrors = check.Errors;
            return Page();
        }

        var newHash = _hasher.HashPassword(Input.NewPassword);
        var now = DateTime.UtcNow;

        user.PasswordHash = newHash;
        user.MustChangePassword = false;
        user.IsOneTimePassword = false;
        user.OneTimePasswordExpiresUtc = null;
        user.PasswordChangedUtc = now;

        _db.PasswordHistories.Add(new PasswordHistory
        {
            UserId = user.Id,
            PasswordHash = newHash,
            CreatedUtc = now
        });

        await _db.SaveChangesAsync();

        var currentSid = User.FindFirstValue(CustomClaimTypes.SessionId);
        await _sessions.RevokeAllUserSessionsAsync(user.Id, exceptSessionId: currentSid);
        await _audit.LogAsync(user.Username, "PASSWORD_CHANGED",
            $"Użytkownik zmienił swoje hasło (zweryfikowano {CaptchaConfig.Provider}).", true, ip);

        TempData["SuccessMessage"] = "Hasło zostało pomyślnie zmienione.";
        return RedirectToPage("/Index");
    }
}
