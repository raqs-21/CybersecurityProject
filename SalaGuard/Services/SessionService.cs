using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Models;
using SalaGuard.Security;

namespace SalaGuard.Services;

public interface ISessionService
{
    Task<UserSession> CreateSessionAndSignInAsync(HttpContext httpContext, User user);
    Task RevokeSessionAsync(string sessionId);
    Task RevokeAllUserSessionsAsync(int userId, string? exceptSessionId = null);
    Task<(bool Active, int RemainingSeconds)> GetSessionStatusAsync(string sessionId);
}

public sealed class SessionService : ISessionService
{
    private readonly AppDbContext _db;

    public SessionService(AppDbContext db)
    {
        _db = db;
    }

    public async Task<UserSession> CreateSessionAndSignInAsync(HttpContext httpContext, User user)
    {
        var sessionId = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var now = DateTime.UtcNow;

        var session = new UserSession
        {
            Id = sessionId,
            UserId = user.Id,
            CreatedUtc = now,
            LastActivityUtc = now,
            IsRevoked = false,
            IpAddress = httpContext.Connection.RemoteIpAddress?.ToString(),
            UserAgent = httpContext.Request.Headers.UserAgent.ToString() is { Length: > 250 } ua
                ? ua[..250]
                : httpContext.Request.Headers.UserAgent.ToString()
        };

        _db.UserSessions.Add(session);
        await _db.SaveChangesAsync();

        var roleName = user.Role?.Name
            ?? await _db.Roles.Where(r => r.Id == user.RoleId).Select(r => r.Name).FirstAsync();

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.Username),
            new(ClaimTypes.GivenName, user.FullName),
            new(ClaimTypes.Role, roleName),
            new(CustomClaimTypes.SessionId, sessionId)
        };

        var identity = new ClaimsIdentity(claims, AuthSchemes.MainCookie);
        var principal = new ClaimsPrincipal(identity);

        await httpContext.SignInAsync(
            AuthSchemes.MainCookie,
            principal,
            new AuthenticationProperties
            {
                IsPersistent = false,
                AllowRefresh = true,
                IssuedUtc = now
            });

        return session;
    }

    public async Task RevokeSessionAsync(string sessionId)
    {
        var session = await _db.UserSessions.FirstOrDefaultAsync(s => s.Id == sessionId);
        if (session is not null && !session.IsRevoked)
        {
            session.IsRevoked = true;
            await _db.SaveChangesAsync();
        }
    }

    public async Task RevokeAllUserSessionsAsync(int userId, string? exceptSessionId = null)
    {
        var sessions = await _db.UserSessions
            .Where(s => s.UserId == userId && !s.IsRevoked && (exceptSessionId == null || s.Id != exceptSessionId))
            .ToListAsync();

        foreach (var s in sessions)
        {
            s.IsRevoked = true;
        }

        if (sessions.Count > 0)
        {
            await _db.SaveChangesAsync();
        }
    }

    public async Task<(bool Active, int RemainingSeconds)> GetSessionStatusAsync(string sessionId)
    {
        var session = await _db.UserSessions
            .Include(s => s.User)
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.Id == sessionId);

        if (session is null || session.IsRevoked || session.User.IsBlocked)
        {
            return (false, 0);
        }

        var timeoutMinutes = await _db.SecurityPolicies
            .AsNoTracking()
            .Select(p => p.SessionIdleTimeoutMinutes)
            .FirstOrDefaultAsync();

        if (timeoutMinutes <= 0) timeoutMinutes = 15;

        var expiresAt = session.LastActivityUtc.AddMinutes(timeoutMinutes);
        var remaining = (int)Math.Floor((expiresAt - DateTime.UtcNow).TotalSeconds);

        if (remaining <= 0)
        {
            await RevokeSessionAsync(sessionId);
            return (false, 0);
        }

        return (true, remaining);
    }
}
