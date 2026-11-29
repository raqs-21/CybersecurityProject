using Microsoft.EntityFrameworkCore;
using SalaGuard.Models;
using SalaGuard.Security;
using SalaGuard.Services;

namespace SalaGuard.Data;

public static class DataSeeder
{
    public static async Task SeedAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasherService>();
        var config = scope.ServiceProvider.GetRequiredService<IConfiguration>();

        await db.Database.EnsureCreatedAsync();

        if (!await db.SecurityPolicies.AnyAsync())
        {
            db.SecurityPolicies.Add(new SecurityPolicy
            {
                MinPasswordLength = 12,
                EnableHibpCheck = true,
                PasswordExpirationDays = 0,
                SessionIdleTimeoutMinutes = 15,
                MaxFailedLoginAttempts = 5,
                AccountLockoutMinutes = 15,
                EnableLoginCaptcha = true,
                CaptchaTtlSeconds = 180,
                IpRateLimitMaxAttempts = 10,
                IpRateLimitWindowMinutes = 15,
                HoneytokenAlertUrl = config["Canarytokens:DefaultHoneytokenUrl"],
                UpdatedUtc = DateTime.UtcNow
            });
            await db.SaveChangesAsync();
        }

        if (!await db.Roles.AnyAsync())
        {
            var adminRole = new Role
            {
                Name = RoleNames.Administrator,
                Description = "Pełne zarządzanie systemem, użytkownikami, polityką haseł, salami i rezerwacjami."
            };
            var employeeRole = new Role
            {
                Name = RoleNames.Employee,
                Description = "Przeglądanie sal, tworzenie rezerwacji oraz anulowanie własnych rezerwacji."
            };
            var guestRole = new Role
            {
                Name = RoleNames.Guest,
                Description = "Wyłącznie podgląd listy sal i harmonogramu rezerwacji (tylko odczyt)."
            };

            db.Roles.AddRange(adminRole, employeeRole, guestRole);
            await db.SaveChangesAsync();

            void Grant(Role role, params string[] perms)
            {
                foreach (var p in perms)
                    db.RolePermissions.Add(new RolePermission { RoleId = role.Id, PermissionCode = p });
            }

            Grant(adminRole, Permissions.All);
            Grant(employeeRole, Permissions.RoomsView, Permissions.ReservationsCreate, Permissions.ReservationsCancelOwn);
            Grant(guestRole, Permissions.RoomsView);

            await db.SaveChangesAsync();
        }

        if (!await db.Users.AnyAsync())
        {
            var roles = await db.Roles.ToDictionaryAsync(r => r.Name, r => r.Id);
            var now = DateTime.UtcNow;

            User BuildUser(
                string username,
                string fullName,
                string email,
                string plainPassword,
                string roleName,
                bool isSystem = false,
                bool isBlocked = false,
                bool mustChange = false,
                bool isOtp = false,
                bool isHoneytoken = false)
            {
                var hash = hasher.HashPassword(plainPassword);
                var user = new User
                {
                    Username = username,
                    NormalizedUsername = username.ToUpperInvariant(),
                    FullName = fullName,
                    Email = email,
                    PasswordHash = hash,
                    RoleId = roles[roleName],
                    IsSystemAccount = isSystem,
                    IsBlocked = isBlocked,
                    MustChangePassword = mustChange,
                    IsOneTimePassword = isOtp,
                    OneTimePasswordExpiresUtc = isOtp ? now.AddHours(24) : null,
                    IsHoneytokenAccount = isHoneytoken,
                    PasswordChangedUtc = now,
                    CreatedUtc = now
                };
                user.PasswordHistories.Add(new PasswordHistory
                {
                    PasswordHash = hash,
                    CreatedUtc = now
                });
                return user;
            }

            // Stałe konto ADMIN + 6 kont testowych (Moduł 1) + konto-pułapka Canarytoken (Moduł 2)
            var users = new[]
            {
                BuildUser("ADMIN", "Administrator Systemu", "admin@salaguard.local", "AdminSalaGuard2026!", RoleNames.Administrator, isSystem: true),
                BuildUser("admin_test", "Jan Kowalski (Admin)", "j.kowalski@salaguard.local", "TestAdminPass2026!", RoleNames.Administrator),
                BuildUser("pracownik1", "Anna Nowak", "a.nowak@salaguard.local", "PracownikJeden2026!", RoleNames.Employee),
                BuildUser("pracownik2", "Piotr Wiśniewski", "p.wisniewski@salaguard.local", "PracownikDwa2026!", RoleNames.Employee),
                BuildUser("pracownik_nowy", "Maria Zielińska", "m.zielinska@salaguard.local", "StartOtp2026Ab", RoleNames.Employee, mustChange: true, isOtp: true),
                BuildUser("gosc1", "Tomasz Wójcik", "t.wojcik@salaguard.local", "GoscPodglad2026!", RoleNames.Guest),
                BuildUser("gosc_zablokowany", "Kamil Kamiński", "k.kaminski@salaguard.local", "GoscZablokowany2026!", RoleNames.Guest, isBlocked: true),
                // Konto-pułapka (Moduł 2): każde użycie wyzwala alert Canarytokens i nigdy nie loguje
                BuildUser("svc_backup_admin", "Konto serwisowe backupu (PUŁAPKA)", "backup-trap@salaguard.local", "NiedostepneHasloPulapka!9876", RoleNames.Administrator, isHoneytoken: true)
            };

            db.Users.AddRange(users);
            await db.SaveChangesAsync();
        }

        if (!await db.Rooms.AnyAsync())
        {
            var rooms = new[]
            {
                new Room { Name = "Sala 101 - Lab Cyberbezpieczeństwa", Capacity = 24, Equipment = "24 stanowiska PC, projektor 4K, sieć izolowana" },
                new Room { Name = "Sala 102 - Pracownia Sieciowa", Capacity = 18, Equipment = "Szafy rack Cisco/MikroTik, tablica interaktywna" },
                new Room { Name = "Aula A1", Capacity = 120, Equipment = "Nagłośnienie, 2 projektory, kamera wykładowa" },
                new Room { Name = "Sala 204 - Seminaryjna", Capacity = 30, Equipment = "Projektor, tablica suchościeralna" }
            };
            db.Rooms.AddRange(rooms);
            await db.SaveChangesAsync();

            var p1 = await db.Users.FirstAsync(u => u.NormalizedUsername == "PRACOWNIK1");
            var p2 = await db.Users.FirstAsync(u => u.NormalizedUsername == "PRACOWNIK2");
            var tomorrow = DateTime.UtcNow.Date.AddDays(1);

            db.Reservations.AddRange(
                new Reservation
                {
                    RoomId = rooms[0].Id,
                    UserId = p1.Id,
                    Title = "Laboratorium: Uwierzytelnianie i RBAC",
                    StartUtc = tomorrow.AddHours(8),
                    EndUtc = tomorrow.AddHours(10)
                },
                new Reservation
                {
                    RoomId = rooms[1].Id,
                    UserId = p2.Id,
                    Title = "Ćwiczenia: Konfiguracja VLAN",
                    StartUtc = tomorrow.AddHours(10),
                    EndUtc = tomorrow.AddHours(12)
                },
                new Reservation
                {
                    RoomId = rooms[2].Id,
                    UserId = p1.Id,
                    Title = "Wykład: Ochrona przed botami i Canarytokens",
                    StartUtc = tomorrow.AddHours(12),
                    EndUtc = tomorrow.AddHours(14)
                }
            );
            await db.SaveChangesAsync();
        }
    }
}
