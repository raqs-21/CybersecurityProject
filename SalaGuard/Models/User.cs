using System.ComponentModel.DataAnnotations;

namespace SalaGuard.Models;

public class User
{
    public int Id { get; set; }

    [Required, MaxLength(64)]
    public string Username { get; set; } = string.Empty;

    [Required, MaxLength(64)]
    public string NormalizedUsername { get; set; } = string.Empty;

    [Required, MaxLength(120)]
    public string FullName { get; set; } = string.Empty;

    [MaxLength(160)]
    public string Email { get; set; } = string.Empty;

    [Required]
    public string PasswordHash { get; set; } = string.Empty;

    public int RoleId { get; set; }
    public Role Role { get; set; } = null!;

    public bool IsSystemAccount { get; set; }
    public bool IsBlocked { get; set; }
    public bool MustChangePassword { get; set; }
    public bool IsOneTimePassword { get; set; }
    public DateTime? OneTimePasswordExpiresUtc { get; set; }
    public DateTime PasswordChangedUtc { get; set; } = DateTime.UtcNow;

    // Moduł 2: limit błędnych logowań + czasowa blokada konta (15 min) + konto-pułapka
    public int FailedLoginAttempts { get; set; }
    public DateTime? LockoutEndUtc { get; set; }
    public bool IsHoneytokenAccount { get; set; }

    // Moduł 1 (zadanie dodatkowe): 2FA TOTP
    public bool TwoFactorEnabled { get; set; }
    public string? ProtectedTwoFactorSecret { get; set; }
    public long? LastTotpTimeStep { get; set; }

    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;

    public ICollection<PasswordHistory> PasswordHistories { get; set; } = new List<PasswordHistory>();
    public ICollection<UserSession> Sessions { get; set; } = new List<UserSession>();
    public ICollection<Reservation> Reservations { get; set; } = new List<Reservation>();
}
