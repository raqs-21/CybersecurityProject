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
public class Verify2faModel : PageModel
{
    private readonly AppDbContext _db;
    private readonly ITotpService _totp;
    private readonly ISessionService _sessions;
    private readonly IAuditService _audit;

    public Verify2faModel(AppDbContext db, ITotpService totp, ISessionService sessions, IAuditService audit)
    {
        _db = db;
        _totp = totp;
        _sessions = sessions;
        _audit = audit;
    }

    [BindProperty]
    [Required(ErrorMessage = "Wpisz 6-cyfrowy kod z aplikacji uwierzytelniającej.")]
    public string Code { get; set; } = string.Empty;

    public string? ErrorMessage { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var preAuth = await HttpContext.AuthenticateAsync(AuthSchemes.TwoFactorPreAuth);
        if (!preAuth.Succeeded)
            return RedirectToPage("/Account/Login");

        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var preAuth = await HttpContext.AuthenticateAsync(AuthSchemes.TwoFactorPreAuth);
        if (!preAuth.Succeeded)
            return RedirectToPage("/Account/Login");

        var userIdStr = preAuth.Principal?.FindFirstValue(CustomClaimTypes.PreAuthUserId);
        if (!int.TryParse(userIdStr, out var userId))
            return RedirectToPage("/Account/Login");

        var user = await _db.Users.Include(u => u.Role).FirstOrDefaultAsync(u => u.Id == userId);
        if (user is null || user.IsBlocked || !user.TwoFactorEnabled || string.IsNullOrEmpty(user.ProtectedTwoFactorSecret))
        {
            await HttpContext.SignOutAsync(AuthSchemes.TwoFactorPreAuth);
            return RedirectToPage("/Account/Login");
        }

        string plainSecret = _totp.UnprotectSecret(user.ProtectedTwoFactorSecret);
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        if (!_totp.VerifyCode(plainSecret, Code, user.LastTotpTimeStep, out var matchedStep))
        {
            await _audit.LogAsync(user.Username, "LOGIN_2FA_FAILED", "Niepoprawny lub już użyty kod TOTP.", false, ip);
            ErrorMessage = "Niepoprawny kod weryfikacyjny. Spróbuj ponownie.";
            return Page();
        }

        user.LastTotpTimeStep = matchedStep;
        await _db.SaveChangesAsync();

        await HttpContext.SignOutAsync(AuthSchemes.TwoFactorPreAuth);
        await _sessions.CreateSessionAndSignInAsync(HttpContext, user);
        await _audit.LogAsync(user.Username, "LOGIN_2FA_SUCCESS", "Zalogowano pomyślnie z TOTP.", true, ip);

        if (user.MustChangePassword)
            return RedirectToPage("/Account/ForceChangePassword");

        return RedirectToPage("/Index");
    }
}
