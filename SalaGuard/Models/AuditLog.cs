using System.ComponentModel.DataAnnotations;

namespace SalaGuard.Models;

// Tabela przygotowana od Modułu 1 pod rozbudowę w Modułach 2 i 3
public class AuditLog
{
    public int Id { get; set; }
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;

    [MaxLength(64)]
    public string Username { get; set; } = string.Empty;

    [Required, MaxLength(64)]
    public string Action { get; set; } = string.Empty;

    [MaxLength(400)]
    public string Details { get; set; } = string.Empty;

    [MaxLength(64)]
    public string? IpAddress { get; set; }

    public bool Success { get; set; }
}
