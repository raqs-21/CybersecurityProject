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

namespace SalaGuard.Pages.Reservations;

[Authorize(Policy = Permissions.ReservationsCreate)]
public class CreateModel : PageModel
{
    private readonly AppDbContext _db;
    private readonly IAuditService _audit;

    public CreateModel(AppDbContext db, IAuditService audit)
    {
        _db = db;
        _audit = audit;
    }

    public List<Room> Rooms { get; private set; } = new();

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public class InputModel
    {
        [Required(ErrorMessage = "Wybierz salę.")]
        public int RoomId { get; set; }

        [Required(ErrorMessage = "Podaj tytuł spotkania/zajęć."), MaxLength(120)]
        public string Title { get; set; } = string.Empty;

        [Required]
        public DateTime StartLocal { get; set; } = DateTime.Now.Date.AddDays(1).AddHours(9);

        [Required]
        public DateTime EndLocal { get; set; } = DateTime.Now.Date.AddDays(1).AddHours(11);
    }

    public async Task OnGetAsync()
    {
        Rooms = await _db.Rooms.OrderBy(r => r.Name).AsNoTracking().ToListAsync();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        Rooms = await _db.Rooms.OrderBy(r => r.Name).AsNoTracking().ToListAsync();

        if (!ModelState.IsValid) return Page();

        if (Input.EndLocal <= Input.StartLocal)
        {
            ModelState.AddModelError(string.Empty, "Godzina zakończenia musi być późniejsza niż godzina rozpoczęcia.");
            return Page();
        }

        var startUtc = DateTime.SpecifyKind(Input.StartLocal, DateTimeKind.Local).ToUniversalTime();
        var endUtc = DateTime.SpecifyKind(Input.EndLocal, DateTimeKind.Local).ToUniversalTime();

        bool conflict = await _db.Reservations.AnyAsync(r =>
            r.RoomId == Input.RoomId &&
            r.StartUtc < endUtc &&
            r.EndUtc > startUtc);

        if (conflict)
        {
            ModelState.AddModelError(string.Empty, "Wybrana sala jest już zarezerwowana w tym przedziale czasu.");
            return Page();
        }

        var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        _db.Reservations.Add(new Reservation
        {
            RoomId = Input.RoomId,
            UserId = userId,
            Title = Input.Title.Trim(),
            StartUtc = startUtc,
            EndUtc = endUtc,
            CreatedUtc = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        await _audit.LogAsync(User.Identity!.Name!, "RESERVATION_CREATED",
            $"Utworzono rezerwację '{Input.Title.Trim()}' w sali #{Input.RoomId}.", true, HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["SuccessMessage"] = "Rezerwacja została utworzona.";
        return RedirectToPage("/Index");
    }
}
