using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Models;
using SalaGuard.Security;
using SalaGuard.Services;

namespace SalaGuard.Pages.Admin;

[Authorize(Policy = Permissions.UsersManage)]
public class UsersModel : PageModel
{
    private readonly AppDbContext _db;
    private readonly IPasswordHasherService _hasher;
    private readonly IOneTimePasswordGenerator _otpGen;
    private readonly ISessionService _sessions;
    private readonly IAuditService _audit;

    public UsersModel(
        AppDbContext db,
        IPasswordHasherService hasher,
        IOneTimePasswordGenerator otpGen,
        ISessionService sessions,
        IAuditService audit)
    {
        _db = db;
        _hasher = hasher;
        _otpGen = otpGen;
        _sessions = sessions;
        _audit = audit;
    }

    public List<User> Users { get; private set; } = new();
    public List<Role> Roles { get; private set; } = new();

    [BindProperty]
    public CreateUserInput NewUser { get; set; } = new();

    public class CreateUserInput
    {
        [Required(ErrorMessage = "Podaj login."), MaxLength(64)]
        public string Username { get; set; } = string.Empty;

        [Required(ErrorMessage = "Podaj imię i nazwisko."), MaxLength(120)]
        public string FullName { get; set; } = string.Empty;

        [EmailAddress(ErrorMessage = "Niepoprawny adres e-mail."), MaxLength(160)]
        public string? Email { get; set; }

        [Required]
        public int RoleId { get; set; }
    }

    public async Task OnGetAsync()
    {
        await LoadDataAsync();
    }

    public async Task<IActionResult> OnPostCreateAsync()
    {
        await LoadDataAsync();
        if (!ModelState.IsValid) return Page();

        var cleanUsername = NewUser.Username.Trim();
        var normalized = cleanUsername.ToUpperInvariant();

        if (await _db.Users.AnyAsync(u => u.NormalizedUsername == normalized))
        {
            TempData["ErrorMessage"] = $"Użytkownik '{cleanUsername}' już istnieje.";
            return RedirectToPage();
        }

        string otp = _otpGen.Generate();
        DateTime expiresUtc = _otpGen.GetExpirationUtc();
        string hash = _hasher.HashPassword(otp);
        var now = DateTime.UtcNow;

        var user = new User
        {
            Username = cleanUsername,
            NormalizedUsername = normalized,
            FullName = NewUser.FullName.Trim(),
            Email = NewUser.Email?.Trim() ?? string.Empty,
            RoleId = NewUser.RoleId,
            PasswordHash = hash,
            MustChangePassword = true,
            IsOneTimePassword = true,
            OneTimePasswordExpiresUtc = expiresUtc,
            PasswordChangedUtc = now,
            CreatedUtc = now
        };
        user.PasswordHistories.Add(new PasswordHistory { PasswordHash = hash, CreatedUtc = now });

        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(User.Identity!.Name!, "USER_CREATED",
            $"Utworzono konto '{cleanUsername}' z hasłem jednorazowym (ważne 24 h).", true, HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["GeneratedOtpUser"] = cleanUsername;
        TempData["GeneratedOtpValue"] = otp;
        TempData["GeneratedOtpExpires"] = expiresUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostUnlockTempAsync(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user is null) return RedirectToPage();

        user.LockoutEndUtc = null;
        user.FailedLoginAttempts = 0;
        await _db.SaveChangesAsync();

        await _audit.LogAsync(User.Identity!.Name!, "USER_LOCKOUT_CLEARED",
            $"Zdjęto czasową blokadę logowania dla konta '{user.Username}'.", true, HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["SuccessMessage"] = $"Zdjęto czasową blokadę dla konta '{user.Username}'.";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostToggleBlockAsync(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user is null) return RedirectToPage();

        if (user.IsSystemAccount || user.IsHoneytokenAccount)
        {
            TempData["ErrorMessage"] = "Nie można zablokować konta systemowego ADMIN ani konta-pułapki.";
            return RedirectToPage();
        }

        var currentUserId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        if (user.Id == currentUserId)
        {
            TempData["ErrorMessage"] = "Nie możesz zablokować własnego konta.";
            return RedirectToPage();
        }

        user.IsBlocked = !user.IsBlocked;
        await _db.SaveChangesAsync();

        if (user.IsBlocked)
            await _sessions.RevokeAllUserSessionsAsync(user.Id);

        await _audit.LogAsync(User.Identity!.Name!, user.IsBlocked ? "USER_BLOCKED" : "USER_UNBLOCKED",
            $"Zmieniono status konta '{user.Username}' na {(user.IsBlocked ? "zablokowane" : "aktywne")}.", true, HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["SuccessMessage"] = $"Konto '{user.Username}' zostało {(user.IsBlocked ? "zablokowane" : "odblokowane")}.";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostResetPasswordAsync(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user is null) return RedirectToPage();

        if (user.IsHoneytokenAccount)
        {
            TempData["ErrorMessage"] = "Konto-pułapka nie obsługuje resetu hasła.";
            return RedirectToPage();
        }

        string otp = _otpGen.Generate();
        DateTime expiresUtc = _otpGen.GetExpirationUtc();
        string hash = _hasher.HashPassword(otp);
        var now = DateTime.UtcNow;

        user.PasswordHash = hash;
        user.MustChangePassword = true;
        user.IsOneTimePassword = true;
        user.OneTimePasswordExpiresUtc = expiresUtc;
        user.PasswordChangedUtc = now;
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;

        _db.PasswordHistories.Add(new PasswordHistory { UserId = user.Id, PasswordHash = hash, CreatedUtc = now });
        await _db.SaveChangesAsync();

        await _sessions.RevokeAllUserSessionsAsync(user.Id);
        await _audit.LogAsync(User.Identity!.Name!, "USER_PASSWORD_RESET",
            $"Wygenerowano nowe hasło jednorazowe (24 h) dla '{user.Username}'.", true, HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["GeneratedOtpUser"] = user.Username;
        TempData["GeneratedOtpValue"] = otp;
        TempData["GeneratedOtpExpires"] = expiresUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostDeleteAsync(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user is null) return RedirectToPage();

        if (user.IsSystemAccount || user.IsHoneytokenAccount)
        {
            TempData["ErrorMessage"] = "Nie można usunąć stałego konta ADMIN ani konta-pułapki.";
            return RedirectToPage();
        }

        var currentUserId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        if (user.Id == currentUserId)
        {
            TempData["ErrorMessage"] = "Nie możesz usunąć aktualnie zalogowanego konta.";
            return RedirectToPage();
        }

        _db.Users.Remove(user);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(User.Identity!.Name!, "USER_DELETED",
            $"Usunięto konto '{user.Username}'.", true, HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["SuccessMessage"] = $"Konto '{user.Username}' zostało usunięte.";
        return RedirectToPage();
    }

    private async Task LoadDataAsync()
    {
        Users = await _db.Users.Include(u => u.Role).OrderBy(u => u.Id).AsNoTracking().ToListAsync();
        Roles = await _db.Roles.OrderBy(r => r.Id).AsNoTracking().ToListAsync();
    }
}
