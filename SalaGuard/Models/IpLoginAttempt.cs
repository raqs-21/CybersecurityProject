using System.ComponentModel.DataAnnotations;

namespace SalaGuard.Models;

public class IpLoginAttempt
{
    public int Id { get; set; }

    [Required, MaxLength(64)]
    public string IpAddress { get; set; } = string.Empty;

    [MaxLength(64)]
    public string UsernameAttempted { get; set; } = string.Empty;

    [MaxLength(64)]
    public string Reason { get; set; } = string.Empty;

    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}
