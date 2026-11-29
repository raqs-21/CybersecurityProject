using SalaGuard.Data;
using SalaGuard.Models;

namespace SalaGuard.Services;

public interface IAuditService
{
    Task LogAsync(string username, string action, string details, bool success, string? ipAddress = null);
}

public sealed class AuditService : IAuditService
{
    private readonly AppDbContext _db;

    public AuditService(AppDbContext db)
    {
        _db = db;
    }

    public async Task LogAsync(string username, string action, string details, bool success, string? ipAddress = null)
    {
        _db.AuditLogs.Add(new AuditLog
        {
            TimestampUtc = DateTime.UtcNow,
            Username = string.IsNullOrWhiteSpace(username) ? "(anonim)" : username,
            Action = action,
            Details = details.Length > 390 ? details[..390] : details,
            IpAddress = ipAddress,
            Success = success
        });
        await _db.SaveChangesAsync();
    }
}
