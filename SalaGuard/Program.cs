using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Middleware;
using SalaGuard.Security;
using SalaGuard.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages();

//Połączenie z bazą
builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("DefaultConnection")));

//Trwałe klucze DataProtection
var keysDir = new DirectoryInfo(Path.Combine(builder.Environment.ContentRootPath, "DataProtectionKeys"));
keysDir.Create();
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(keysDir)
    .SetApplicationName("SalaGuard");


builder.Services.AddHttpClient("Hibp", client =>
{
    client.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    client.Timeout = TimeSpan.FromSeconds(5);
    client.DefaultRequestHeaders.UserAgent.ParseAdd("SalaGuard-CyberLab/1.0");
});


builder.Services.AddHttpClient("ExternalCaptcha", client =>
{
    client.Timeout = TimeSpan.FromSeconds(6);
});


builder.Services.AddHttpClient("Canarytoken", client =>
{
    client.Timeout = TimeSpan.FromSeconds(5);
});


builder.Services.AddSingleton<IPasswordHasherService, Argon2PasswordHasher>();
builder.Services.AddSingleton<IOneTimePasswordGenerator, OneTimePasswordGenerator>();
builder.Services.AddScoped<IHibpService, HibpService>();
builder.Services.AddScoped<IPasswordPolicyService, PasswordPolicyService>();
builder.Services.AddScoped<ISessionService, SessionService>();
builder.Services.AddScoped<ITotpService, TotpService>();
builder.Services.AddScoped<IAuditService, AuditService>();


builder.Services.AddScoped<IAsciiCaptchaService, AsciiCaptchaService>();
builder.Services.AddScoped<IExternalCaptchaService, ExternalCaptchaService>();
builder.Services.AddScoped<ICanarytokenService, CanarytokenService>();
builder.Services.AddScoped<IRateLimitService, RateLimitService>();


builder.Services.AddSingleton<IAuthorizationPolicyProvider, PermissionPolicyProvider>();
builder.Services.AddScoped<IAuthorizationHandler, PermissionAuthorizationHandler>();


builder.Services.AddAuthentication(options =>
    {
        options.DefaultScheme = AuthSchemes.MainCookie;
        options.DefaultChallengeScheme = AuthSchemes.MainCookie;
        options.DefaultForbidScheme = AuthSchemes.MainCookie;
    })
    .AddCookie(AuthSchemes.MainCookie, options =>
    {
        options.Cookie.Name = "SalaGuard.Session";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        options.LoginPath = "/Account/Login";
        options.AccessDeniedPath = "/Error/403";

        options.Events = new CookieAuthenticationEvents
        {
            OnValidatePrincipal = async context =>
            {
                var sessionId = context.Principal?.FindFirstValue(CustomClaimTypes.SessionId);
                if (string.IsNullOrEmpty(sessionId))
                {
                    context.RejectPrincipal();
                    return;
                }

                var db = context.HttpContext.RequestServices.GetRequiredService<AppDbContext>();
                var session = await db.UserSessions
                    .Include(s => s.User)
                    .ThenInclude(u => u.Role)
                    .FirstOrDefaultAsync(s => s.Id == sessionId);

                if (session is null || session.IsRevoked || session.User.IsBlocked || session.User.IsHoneytokenAccount)
                {
                    context.RejectPrincipal();
                    await context.HttpContext.SignOutAsync(AuthSchemes.MainCookie);
                    return;
                }

                var timeoutMinutes = await db.SecurityPolicies
                    .AsNoTracking()
                    .Select(p => p.SessionIdleTimeoutMinutes)
                    .FirstOrDefaultAsync();
                if (timeoutMinutes <= 0) timeoutMinutes = 15;

                var now = DateTime.UtcNow;
                if (now - session.LastActivityUtc > TimeSpan.FromMinutes(timeoutMinutes))
                {
                    session.IsRevoked = true;
                    await db.SaveChangesAsync();
                    context.HttpContext.Items["SessionExpired"] = true;
                    context.RejectPrincipal();
                    await context.HttpContext.SignOutAsync(AuthSchemes.MainCookie);
                    return;
                }

                if (!context.HttpContext.Request.Path.StartsWithSegments("/Account/SessionStatus"))
                {
                    session.LastActivityUtc = now;
                    await db.SaveChangesAsync();
                }

                var currentRoleClaim = context.Principal?.FindFirstValue(ClaimTypes.Role);
                if (currentRoleClaim != session.User.Role.Name)
                {
                    var identity = (ClaimsIdentity)context.Principal!.Identity!;
                    var oldClaim = identity.FindFirst(ClaimTypes.Role);
                    if (oldClaim is not null) identity.RemoveClaim(oldClaim);
                    identity.AddClaim(new Claim(ClaimTypes.Role, session.User.Role.Name));
                    context.ShouldRenew = true;
                }
            },
            OnRedirectToLogin = context =>
            {
                var redirectUri = context.RedirectUri;
                if (context.HttpContext.Items.ContainsKey("SessionExpired"))
                {
                    var sep = redirectUri.Contains('?') ? "&" : "?";
                    redirectUri += $"{sep}reason=timeout";
                }
                context.Response.Redirect(redirectUri);
                return Task.CompletedTask;
            },
            OnRedirectToAccessDenied = context =>
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return Task.CompletedTask;
            }
        };
    })
    .AddCookie(AuthSchemes.TwoFactorPreAuth, options =>
    {
        options.Cookie.Name = "SalaGuard.Pre2FA";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        options.ExpireTimeSpan = TimeSpan.FromMinutes(5);
        options.SlidingExpiration = false;
    });

builder.Services.AddAuthorization();

var app = builder.Build();

await DataSeeder.SeedAsync(app.Services);

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error/500");
    app.UseHsts();
}

app.UseStaticFiles();
app.UseStatusCodePagesWithReExecute("/Error/{0}");

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.UseMiddleware<ForcePasswordChangeMiddleware>();

app.MapRazorPages();

app.Run();
