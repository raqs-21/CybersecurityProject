using System.ComponentModel.DataAnnotations;

namespace SalaGuard.Models;

public class CaptchaChallenge
{
    [Key, MaxLength(64)]
    public string Id { get; set; } = string.Empty;

    [Required, MaxLength(16)]
    public string ExpectedAnswer { get; set; } = string.Empty;

    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public DateTime ExpiresUtc { get; set; }
    public bool IsUsed { get; set; }

    [MaxLength(64)]
    public string? IpAddress { get; set; }
}
