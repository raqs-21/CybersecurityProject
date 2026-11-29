using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SalaGuard.Data;
using SalaGuard.Models;
using SalaGuard.Services;

namespace SalaGuard.Pages.Account;

[Authorize]
public class TwoFactorModel : PageModel
{
    private readonly AppDbContext _db;
    private readonly ITotpService _totp;
    private readonly IPasswordHasherService _hasher;
    private readonly IAuditService _audit;

    public TwoFactorModel(
        AppDbContext db,
        ITotpService totp,
        IPasswordHasherService hasher,
        IAuditService audit)
    {
        _db = db;
        _totp = totp;
        _hasher = hasher;
        _audit = audit;
    }

    public bool IsEnabled { get; private set; }
    public string? PendingSecret { get; private set; }
    public string? QrCodeDataUri { get; private set; }
    public string? ErrorMessage { get; private set; }

    [BindProperty]
    public string VerificationCode { get; set; } = string.Empty;

    [BindProperty]
    public string? PendingSecretInput { get; set; }

    [BindProperty]
    public string? CurrentPasswordForDisable { get; set; }

    public async Task OnGetAsync()
    {
        var user = await GetCurrentUserAsync();
        if (user is null) return;

        IsEnabled = user.TwoFactorEnabled;
        if (!IsEnabled)
        {
            PendingSecret = _totp.GenerateBase32Secret();
            PendingSecretInput = PendingSecret;
            var uri = _totp.BuildOtpAuthUri(user.Username, PendingSecret);
            QrCodeDataUri = _totp.GenerateQrCodeDataUri(uri);
        }
    }

    public async Task<IActionResult> OnPostEnableAsync()
    {
        var user = await GetCurrentUserAsync();
        if (user is null) return RedirectToPage("/Account/Login");

        if (string.IsNullOrWhiteSpace(PendingSecretInput))
            return RedirectToPage();

        if (!_totp.VerifyCode(PendingSecretInput, VerificationCode, null, out var matchedStep))
        {
            IsEnabled = false;
            PendingSecret = PendingSecretInput;
            QrCodeDataUri = _totp.GenerateQrCodeDataUri(_totp.BuildOtpAuthUri(user.Username, PendingSecret));
            ErrorMessage = "Niepoprawny kod weryfikacyjny. Sprawdź czas w telefonie i spróbuj ponownie.";
            return Page();
        }

        user.ProtectedTwoFactorSecret = _totp.ProtectSecret(PendingSecretInput);
        user.TwoFactorEnabled = true;
        user.LastTotpTimeStep = matchedStep;
        await _db.SaveChangesAsync();

        await _audit.LogAsync(user.Username, "2FA_ENABLED", "Aktywowano uwierzytelnianie dwuskładnikowe TOTP.", true, HttpContext.Connection.RemoteIpAddress?.ToString());
        TempData["SuccessMessage"] = "Uwierzytelnianie dwuskładnikowe (TOTP) zostało włączone.";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostDisableAsync()
    {
        var user = await GetCurrentUserAsync();
        if (user is null) return RedirectToPage("/Account/Login");

        if (string.IsNullOrEmpty(CurrentPasswordForDisable)
            || !_hasher.VerifyPassword(CurrentPasswordForDisable, user.PasswordHash))
        {
            IsEnabled = true;
            ErrorMessage = "Niepoprawne hasło. Nie wyłączono 2FA.";
            return Page();
        }

        user.TwoFactorEnabled = false;
        user.ProtectedTwoFactorSecret = null;
        user.LastTotpTimeStep = null;
        await _db.SaveChangesAsync();

        await _audit.LogAsync(user.Username, "2FA_DISABLED", "Wyłączono uwierzytelnianie dwuskładnikowe TOTP.", true, HttpContext.Connection.RemoteIpAddress?.ToString());
        TempData["SuccessMessage"] = "Uwierzytelnianie dwuskładnikowe (TOTP) zostało wyłączone.";
        return RedirectToPage();
    }

    private async Task<User?> GetCurrentUserAsync()
    {
        var idStr = User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (!int.TryParse(idStr, out var id)) return null;
        return await _db.Users.FindAsync(id);
    }
}
