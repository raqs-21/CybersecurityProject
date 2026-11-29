using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Models;
using SalaGuard.Security;
using SalaGuard.Services;

namespace SalaGuard.Pages;

[Authorize(Policy = Permissions.RoomsView)]
public class IndexModel : PageModel
{
    private readonly AppDbContext _db;
    private readonly IAuditService _audit;

    public IndexModel(AppDbContext db, IAuditService audit)
    {
        _db = db;
        _audit = audit;
    }

    public List<Reservation> Reservations { get; private set; } = new();
    public int CurrentUserId { get; private set; }
    public bool CanCreateReservation { get; private set; }
    public bool CanManageAllReservations { get; private set; }

    public async Task OnGetAsync()
    {
        CurrentUserId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var role = User.FindFirstValue(ClaimTypes.Role);
        CanCreateReservation = role is RoleNames.Administrator or RoleNames.Employee;
        CanManageAllReservations = role == RoleNames.Administrator;

        Reservations = await _db.Reservations
            .Include(r => r.Room)
            .Include(r => r.User)
            .OrderBy(r => r.StartUtc)
            .AsNoTracking()
            .ToListAsync();
    }

    public async Task<IActionResult> OnPostDeleteAsync(int id)
    {
        var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var user = await _db.Users.Include(u => u.Role).ThenInclude(r => r.Permissions)
            .FirstOrDefaultAsync(u => u.Id == userId);

        if (user is null) return Forbid();

        var perms = user.Role.Permissions.Select(p => p.PermissionCode).ToHashSet();
        bool canManageAll = perms.Contains(Permissions.ReservationsManageAll);
        bool canCancelOwn = perms.Contains(Permissions.ReservationsCancelOwn);

        var reservation = await _db.Reservations.FirstOrDefaultAsync(r => r.Id == id);
        if (reservation is null)
        {
            TempData["ErrorMessage"] = "Rezerwacja nie istnieje.";
            return RedirectToPage();
        }

        // Egzekwowanie zasady najmniejszych uprawnień po stronie serwera (403 dla Gościa lub cudzej rezerwacji Pracownika)
        if (!canManageAll && !(canCancelOwn && reservation.UserId == userId))
        {
            await _audit.LogAsync(user.Username, "RESERVATION_DELETE_DENIED",
                $"Próba anulowania rezerwacji #{id} bez uprawnień.", false, HttpContext.Connection.RemoteIpAddress?.ToString());
            return Forbid();
        }

        _db.Reservations.Remove(reservation);
        await _db.SaveChangesAsync();
        await _audit.LogAsync(user.Username, "RESERVATION_DELETED",
            $"Anulowano rezerwację #{id} ({reservation.Title}).", true, HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["SuccessMessage"] = "Rezerwacja została anulowana.";
        return RedirectToPage();
    }
}
