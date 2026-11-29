using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Models;
using SalaGuard.Security;

namespace SalaGuard.Pages.Admin;

[Authorize(Policy = Permissions.AuditView)]
public class AuditModel : PageModel
{
    private readonly AppDbContext _db;
    public AuditModel(AppDbContext db) => _db = db;

    public List<AuditLog> Logs { get; private set; } = new();

    public async Task OnGetAsync()
    {
        Logs = await _db.AuditLogs
            .OrderByDescending(l => l.TimestampUtc)
            .Take(100)
            .AsNoTracking()
            .ToListAsync();
    }
}
