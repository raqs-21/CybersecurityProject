using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Models;

namespace SalaGuard.Services;

public sealed record IpRateLimitStatus(bool IsBlocked, int CurrentCount, int MaxAttempts, int RetryAfterSeconds);

public interface IRateLimitService
{
    Task<IpRateLimitStatus> CheckIpLimitAsync(string ipAddress, int maxAttempts, int windowMinutes);
    Task RecordFailedAttemptAsync(string ipAddress, string usernameAttempted, string reason);
    Task<int> ClearAllIpAttemptsAsync();
}

/// <summary>
/// Moduł 2 (zadanie dodatkowe): limit prób logowania z jednego adresu IP niezależnie od loginu.
/// Chroni przed atakiem password spraying (wiele kont, jedno popularne hasło).
/// </summary>
public sealed class RateLimitService : IRateLimitService
{
    private readonly AppDbContext _db;

    public RateLimitService(AppDbContext db)
    {
        _db = db;
    }

    public async Task<IpRateLimitStatus> CheckIpLimitAsync(string ipAddress, int maxAttempts, int windowMinutes)
    {
        if (maxAttempts <= 0) maxAttempts = 10;
        if (windowMinutes <= 0) windowMinutes = 15;

        var now = DateTime.UtcNow;
        var windowStart = now.AddMinutes(-windowMinutes);

        var attempts = await _db.IpLoginAttempts
            .AsNoTracking()
            .Where(a => a.IpAddress == ipAddress && a.TimestampUtc >= windowStart)
            .OrderBy(a => a.TimestampUtc)
            .Select(a => a.TimestampUtc)
            .ToListAsync();

        if (attempts.Count >= maxAttempts)
        {
            var oldestRelevant = attempts[attempts.Count - maxAttempts];
            var unlockUtc = oldestRelevant.AddMinutes(windowMinutes);
            int retrySec = Math.Max(1, (int)Math.Ceiling((unlockUtc - now).TotalSeconds));
            return new IpRateLimitStatus(true, attempts.Count, maxAttempts, retrySec);
        }

        return new IpRateLimitStatus(false, attempts.Count, maxAttempts, 0);
    }

    public async Task RecordFailedAttemptAsync(string ipAddress, string usernameAttempted, string reason)
    {
        _db.IpLoginAttempts.Add(new IpLoginAttempt
        {
            IpAddress = string.IsNullOrWhiteSpace(ipAddress) ? "unknown" : ipAddress,
            UsernameAttempted = (usernameAttempted ?? string.Empty) is { Length: > 64 } u ? u[..64] : (usernameAttempted ?? string.Empty),
            Reason = reason.Length > 64 ? reason[..64] : reason,
            TimestampUtc = DateTime.UtcNow
        });

        // Sprzątanie wpisów starszych niż 24 h
        var cutoff = DateTime.UtcNow.AddHours(-24);
        var oldRows = await _db.IpLoginAttempts.Where(a => a.TimestampUtc < cutoff).ToListAsync();
        if (oldRows.Count > 0)
        {
            _db.IpLoginAttempts.RemoveRange(oldRows);
        }

        await _db.SaveChangesAsync();
    }

    public async Task<int> ClearAllIpAttemptsAsync()
    {
        var all = await _db.IpLoginAttempts.ToListAsync();
        int count = all.Count;
        if (count > 0)
        {
            _db.IpLoginAttempts.RemoveRange(all);
            await _db.SaveChangesAsync();
        }
        return count;
    }
}
