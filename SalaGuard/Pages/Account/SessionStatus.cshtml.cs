using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SalaGuard.Security;
using SalaGuard.Services;

namespace SalaGuard.Pages.Account;

[AllowAnonymous]
public class SessionStatusModel : PageModel
{
    private readonly ISessionService _sessions;

    public SessionStatusModel(ISessionService sessions)
    {
        _sessions = sessions;
    }

    public async Task<IActionResult> OnGetAsync()
    {
        if (User.Identity?.IsAuthenticated != true)
            return new JsonResult(new { active = false, remainingSeconds = 0 });

        var sid = User.FindFirstValue(CustomClaimTypes.SessionId);
        if (string.IsNullOrEmpty(sid))
            return new JsonResult(new { active = false, remainingSeconds = 0 });

        var (active, remaining) = await _sessions.GetSessionStatusAsync(sid);
        return new JsonResult(new { active, remainingSeconds = remaining });
    }
}
