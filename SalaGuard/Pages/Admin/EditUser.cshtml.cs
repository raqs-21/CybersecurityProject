using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Models;
using SalaGuard.Security;
using SalaGuard.Services;

namespace SalaGuard.Pages.Admin;

[Authorize(Policy = Permissions.UsersManage)]
public class EditUserModel : PageModel
{
    private readonly AppDbContext _db;
    private readonly IAuditService _audit;

    public EditUserModel(AppDbContext db, IAuditService audit)
    {
        _db = db;
        _audit = audit;
    }

    public List<Role> Roles { get; private set; } = new();
    public bool IsSystemAccount { get; private set; }
    public string Username { get; private set; } = string.Empty;

    [BindProperty]
    public EditInput Input { get; set; } = new();

    public class EditInput
    {
        public int Id { get; set; }

        [Required, MaxLength(120)]
        public string FullName { get; set; } = string.Empty;

        [EmailAddress, MaxLength(160)]
        public string? Email { get; set; }

        public int RoleId { get; set; }
    }

    public async Task<IActionResult> OnGetAsync(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user is null) return NotFound();

        Roles = await _db.Roles.OrderBy(r => r.Id).AsNoTracking().ToListAsync();
        IsSystemAccount = user.IsSystemAccount;
        Username = user.Username;

        Input = new EditInput
        {
            Id = user.Id,
            FullName = user.FullName,
            Email = user.Email,
            RoleId = user.RoleId
        };
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await _db.Users.FindAsync(Input.Id);
        if (user is null) return NotFound();

        Roles = await _db.Roles.OrderBy(r => r.Id).AsNoTracking().ToListAsync();
        IsSystemAccount = user.IsSystemAccount;
        Username = user.Username;

        if (!ModelState.IsValid) return Page();

        user.FullName = Input.FullName.Trim();
        user.Email = Input.Email?.Trim() ?? string.Empty;

        if (!user.IsSystemAccount)
        {
            user.RoleId = Input.RoleId;
        }

        await _db.SaveChangesAsync();
        await _audit.LogAsync(User.Identity!.Name!, "USER_EDITED",
            $"Zaktualizowano dane konta '{user.Username}'.", true, HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["SuccessMessage"] = $"Zapisano zmiany dla użytkownika '{user.Username}'.";
        return RedirectToPage("/Admin/Users");
    }
}
