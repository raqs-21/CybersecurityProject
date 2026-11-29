using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Models;
using SalaGuard.Security;
using SalaGuard.Services;

namespace SalaGuard.Pages.Rooms;

[Authorize(Policy = Permissions.RoomsView)]
public class IndexModel : PageModel
{
    private readonly AppDbContext _db;
    private readonly IAuthorizationService _authz;
    private readonly IAuditService _audit;

    public IndexModel(AppDbContext db, IAuthorizationService authz, IAuditService audit)
    {
        _db = db;
        _authz = authz;
        _audit = audit;
    }

    public List<Room> Rooms { get; private set; } = new();
    public bool CanManageRooms { get; private set; }

    [BindProperty]
    public NewRoomInput NewRoom { get; set; } = new();

    public class NewRoomInput
    {
        [Required, MaxLength(100)]
        public string Name { get; set; } = string.Empty;

        [Range(1, 1000)]
        public int Capacity { get; set; } = 20;

        [MaxLength(256)]
        public string Equipment { get; set; } = string.Empty;
    }

    public async Task OnGetAsync()
    {
        CanManageRooms = (await _authz.AuthorizeAsync(User, Permissions.RoomsManage)).Succeeded;
        Rooms = await _db.Rooms.OrderBy(r => r.Name).AsNoTracking().ToListAsync();
    }

    public async Task<IActionResult> OnPostAddAsync()
    {
        if (!(await _authz.AuthorizeAsync(User, Permissions.RoomsManage)).Succeeded)
            return Forbid();

        if (!ModelState.IsValid)
        {
            await OnGetAsync();
            return Page();
        }

        if (await _db.Rooms.AnyAsync(r => r.Name == NewRoom.Name.Trim()))
        {
            TempData["ErrorMessage"] = "Sala o takiej nazwie już istnieje.";
            return RedirectToPage();
        }

        _db.Rooms.Add(new Room
        {
            Name = NewRoom.Name.Trim(),
            Capacity = NewRoom.Capacity,
            Equipment = NewRoom.Equipment?.Trim() ?? string.Empty
        });
        await _db.SaveChangesAsync();

        await _audit.LogAsync(User.Identity!.Name!, "ROOM_CREATED",
            $"Dodano salę '{NewRoom.Name.Trim()}'.", true, HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["SuccessMessage"] = "Dodano nową salę.";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostDeleteAsync(int id)
    {
        if (!(await _authz.AuthorizeAsync(User, Permissions.RoomsManage)).Succeeded)
            return Forbid();

        var room = await _db.Rooms.FindAsync(id);
        if (room is not null)
        {
            _db.Rooms.Remove(room);
            await _db.SaveChangesAsync();
            await _audit.LogAsync(User.Identity!.Name!, "ROOM_DELETED",
                $"Usunięto salę '{room.Name}'.", true, HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["SuccessMessage"] = "Sala została usunięta.";
        }
        return RedirectToPage();
    }
}
