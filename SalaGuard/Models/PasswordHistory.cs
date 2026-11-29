using System.ComponentModel.DataAnnotations;

namespace SalaGuard.Models;

public class PasswordHistory
{
    public int Id { get; set; }
    public int UserId { get; set; }
    public User User { get; set; } = null!;

    [Required]
    public string PasswordHash { get; set; } = string.Empty;

    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
}
