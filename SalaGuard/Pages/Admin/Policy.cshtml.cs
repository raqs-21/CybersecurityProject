using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Security;
using SalaGuard.Services;

namespace SalaGuard.Pages.Admin;

[Authorize(Policy = Permissions.SecurityPolicyManage)]
public class PolicyModel : PageModel
{
    private readonly AppDbContext _db;
    private readonly IPasswordPolicyService _policyService;
    private readonly IRateLimitService _rateLimit;
    private readonly ICanarytokenService _canary;
    private readonly IAuditService _audit;

    public PolicyModel(
        AppDbContext db,
        IPasswordPolicyService policyService,
        IRateLimitService rateLimit,
        ICanarytokenService canary,
        IAuditService audit)
    {
        _db = db;
        _policyService = policyService;
        _rateLimit = rateLimit;
        _canary = canary;
        _audit = audit;
    }

    [BindProperty]
    public PolicyInput Input { get; set; } = new();

    public DateTime UpdatedUtc { get; private set; }
    public int RecentIpAttemptsCount { get; private set; }
    public int LockedUsersCount { get; private set; }

    public class PolicyInput
    {
        // Moduł 1
        [Range(8, 64, ErrorMessage = "Minimalna długość hasła musi mieścić się w zakresie 8–64.")]
        public int MinPasswordLength { get; set; }

        public bool EnableHibpCheck { get; set; }

        [Range(0, 3650, ErrorMessage = "Ważność hasła w dniach musi być z zakresu 0–3650 (0 = wyłączona).")]
        public int PasswordExpirationDays { get; set; }

        [Range(1, 1440, ErrorMessage = "Czas bezczynności sesji musi wynosić od 1 do 1440 minut.")]
        public int SessionIdleTimeoutMinutes { get; set; }

        // Moduł 2
        [Range(1, 20, ErrorMessage = "Limit błędnych prób logowania musi wynosić od 1 do 20.")]
        public int MaxFailedLoginAttempts { get; set; }

        [Range(1, 120, ErrorMessage = "Czas blokady konta musi wynosić od 1 do 120 minut (domyślnie 15).")]
        public int AccountLockoutMinutes { get; set; }

        public bool EnableLoginCaptcha { get; set; }

        [Range(30, 600, ErrorMessage = "Czas ważności CAPTCHA musi wynosić od 30 do 600 sekund.")]
        public int CaptchaTtlSeconds { get; set; }

        [Range(3, 200, ErrorMessage = "Limit prób z jednego IP musi wynosić od 3 do 200.")]
        public int IpRateLimitMaxAttempts { get; set; }

        [Range(1, 120, ErrorMessage = "Okno czasu dla limitu IP musi wynosić od 1 do 120 minut.")]
        public int IpRateLimitWindowMinutes { get; set; }

        [MaxLength(512)]
        public string? HoneytokenAlertUrl { get; set; }
    }

    public async Task OnGetAsync()
    {
        await LoadStateAsync();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid)
        {
            await LoadCountersAsync();
            return Page();
        }

        var p = await _policyService.GetPolicyAsync();
        p.MinPasswordLength = Input.MinPasswordLength;
        p.EnableHibpCheck = Input.EnableHibpCheck;
        p.PasswordExpirationDays = Input.PasswordExpirationDays;
        p.SessionIdleTimeoutMinutes = Input.SessionIdleTimeoutMinutes;

        p.MaxFailedLoginAttempts = Input.MaxFailedLoginAttempts;
        p.AccountLockoutMinutes = Input.AccountLockoutMinutes;
        p.EnableLoginCaptcha = Input.EnableLoginCaptcha;
        p.CaptchaTtlSeconds = Input.CaptchaTtlSeconds;
        p.IpRateLimitMaxAttempts = Input.IpRateLimitMaxAttempts;
        p.IpRateLimitWindowMinutes = Input.IpRateLimitWindowMinutes;
        p.HoneytokenAlertUrl = string.IsNullOrWhiteSpace(Input.HoneytokenAlertUrl) ? null : Input.HoneytokenAlertUrl.Trim();
        p.UpdatedUtc = DateTime.UtcNow;

        await _db.SaveChangesAsync();
        await _audit.LogAsync(User.Identity!.Name!, "POLICY_UPDATED",
            $"MinLen={p.MinPasswordLength}, HIBP={p.EnableHibpCheck}, MaxFail={p.MaxFailedLoginAttempts}, LockMin={p.AccountLockoutMinutes}, Captcha={p.EnableLoginCaptcha}, IpLimit={p.IpRateLimitMaxAttempts}/{p.IpRateLimitWindowMinutes}m",
            true, HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["SuccessMessage"] = "Zapisano nową politykę bezpieczeństwa (Moduł 1 i 2).";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostClearIpLimitsAsync()
    {
        int removed = await _rateLimit.ClearAllIpAttemptsAsync();
        await _audit.LogAsync(User.Identity!.Name!, "IP_RATE_LIMITS_CLEARED",
            $"Administrator wyczyścił historię prób IP ({removed} wpisów).", true, HttpContext.Connection.RemoteIpAddress?.ToString());
        TempData["SuccessMessage"] = $"Wyczyszczono blokady IP (usunięto {removed} wpisów prób logowania).";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostUnlockAllAccountsAsync()
    {
        var locked = await _db.Users
            .Where(u => u.LockoutEndUtc != null || u.FailedLoginAttempts > 0)
            .ToListAsync();

        foreach (var u in locked)
        {
            u.LockoutEndUtc = null;
            u.FailedLoginAttempts = 0;
        }
        await _db.SaveChangesAsync();

        await _audit.LogAsync(User.Identity!.Name!, "ACCOUNT_LOCKOUTS_CLEARED",
            $"Administrator wyczyścił czasowe blokady kont ({locked.Count} kont).", true, HttpContext.Connection.RemoteIpAddress?.ToString());
        TempData["SuccessMessage"] = $"Odblokowano czasowo {locked.Count} kont i wyzerowano liczniki prób.";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostTestCanaryAsync()
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var result = await _canary.TriggerHoneytokenAccountAlertAsync("svc_backup_admin (TEST)", ip, "AdminPanel-Test");
        if (result.AlertDispatched)
            TempData["SuccessMessage"] = result.StatusMessage + " Sprawdź swoją skrzynkę e-mail.";
        else
            TempData["ErrorMessage"] = result.StatusMessage;

        return RedirectToPage();
    }

    private async Task LoadStateAsync()
    {
        var p = await _policyService.GetPolicyAsync();
        UpdatedUtc = p.UpdatedUtc;
        Input = new PolicyInput
        {
            MinPasswordLength = p.MinPasswordLength,
            EnableHibpCheck = p.EnableHibpCheck,
            PasswordExpirationDays = p.PasswordExpirationDays,
            SessionIdleTimeoutMinutes = p.SessionIdleTimeoutMinutes,
            MaxFailedLoginAttempts = p.MaxFailedLoginAttempts,
            AccountLockoutMinutes = p.AccountLockoutMinutes,
            EnableLoginCaptcha = p.EnableLoginCaptcha,
            CaptchaTtlSeconds = p.CaptchaTtlSeconds,
            IpRateLimitMaxAttempts = p.IpRateLimitMaxAttempts,
            IpRateLimitWindowMinutes = p.IpRateLimitWindowMinutes,
            HoneytokenAlertUrl = p.HoneytokenAlertUrl
        };
        await LoadCountersAsync();
    }

    private async Task LoadCountersAsync()
    {
        var p = await _policyService.GetPolicyAsync();
        var windowStart = DateTime.UtcNow.AddMinutes(-Math.Max(1, p.IpRateLimitWindowMinutes));
        RecentIpAttemptsCount = await _db.IpLoginAttempts.CountAsync(a => a.TimestampUtc >= windowStart);
        LockedUsersCount = await _db.Users.CountAsync(u => u.LockoutEndUtc != null && u.LockoutEndUtc > DateTime.UtcNow);
    }
}
