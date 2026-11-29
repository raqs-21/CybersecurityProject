using System.ComponentModel.DataAnnotations;

namespace SalaGuard.Models;

public class SecurityPolicy
{
    public int Id { get; set; }

    // Moduł 1 — Wariant 5
    public int MinPasswordLength { get; set; } = 12;
    public bool EnableHibpCheck { get; set; } = true;
    public int PasswordExpirationDays { get; set; } = 0;
    public int SessionIdleTimeoutMinutes { get; set; } = 15;

    // Moduł 2 — Ochrona przed botami i atakami na logowanie
    public int MaxFailedLoginAttempts { get; set; } = 5;
    public int AccountLockoutMinutes { get; set; } = 15;
    public bool EnableLoginCaptcha { get; set; } = true;
    public int CaptchaTtlSeconds { get; set; } = 180;

    // Moduł 2 (zadanie dodatkowe) — ochrona przed password spraying (limit prób z jednego IP)
    public int IpRateLimitMaxAttempts { get; set; } = 10;
    public int IpRateLimitWindowMinutes { get; set; } = 15;

    // Moduł 2 — Canarytoken URL (Web Bug) wyzwalany przy użyciu konta-pułapki
    [MaxLength(512)]
    public string? HoneytokenAlertUrl { get; set; }

    public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;
}
