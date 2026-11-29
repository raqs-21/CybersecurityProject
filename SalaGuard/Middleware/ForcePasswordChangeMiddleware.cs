using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;

namespace SalaGuard.Middleware;

public sealed class ForcePasswordChangeMiddleware
{
    private readonly RequestDelegate _next;

    private static readonly string[] AllowedPrefixes =
    [
        "/Account/ForceChangePassword",
        "/Account/Logout",
        "/Account/SessionStatus",
        "/Account/Login",
        "/Error",
        "/css",
        "/js",
        "/favicon.ico"
    ];

    public ForcePasswordChangeMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context, AppDbContext db)
    {
        if (context.User.Identity?.IsAuthenticated == true)
        {
            var path = context.Request.Path.Value ?? string.Empty;
            bool isAllowed = AllowedPrefixes.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase));

            if (!isAllowed)
            {
                var userIdStr = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
                if (int.TryParse(userIdStr, out int userId))
                {
                    var user = await db.Users
                        .AsNoTracking()
                        .Select(u => new { u.Id, u.MustChangePassword, u.PasswordChangedUtc })
                        .FirstOrDefaultAsync(u => u.Id == userId);

                    if (user is not null)
                    {
                        var expDays = await db.SecurityPolicies
                            .AsNoTracking()
                            .Select(p => p.PasswordExpirationDays)
                            .FirstOrDefaultAsync();

                        bool isExpired = expDays > 0
                            && DateTime.UtcNow > user.PasswordChangedUtc.AddDays(expDays);

                        if (user.MustChangePassword || isExpired)
                        {
                            context.Response.Redirect("/Account/ForceChangePassword");
                            return;
                        }
                    }
                }
            }
        }

        await _next(context);
    }
}
