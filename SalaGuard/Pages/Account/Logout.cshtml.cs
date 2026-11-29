using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SalaGuard.Security;
using SalaGuard.Services;

namespace SalaGuard.Pages.Account;

[Authorize]
public class LogoutModel : PageModel
{
    private readonly ISessionService _sessions;
    private readonly IAuditService _audit;

    public LogoutModel(ISessionService sessions, IAuditService audit)
    {
        _sessions = sessions;
        _audit = audit;
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var sid = User.FindFirstValue(CustomClaimTypes.SessionId);
        var username = User.Identity?.Name ?? "";

        if (!string.IsNullOrEmpty(sid))
            await _sessions.RevokeSessionAsync(sid);

        await HttpContext.SignOutAsync(AuthSchemes.MainCookie);
        await _audit.LogAsync(username, "LOGOUT", "Ręczne wylogowanie użytkownika.", true, HttpContext.Connection.RemoteIpAddress?.ToString());

        return RedirectToPage("/Account/Login", new { reason = "logout" });
    }
}
