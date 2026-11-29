namespace SalaGuard.Security;

public static class RoleNames
{
    public const string Administrator = "Administrator";
    public const string Employee = "Pracownik";
    public const string Guest = "Gość";
}

public static class Permissions
{
    public const string RoomsView = "Rooms.View";
    public const string RoomsManage = "Rooms.Manage";
    public const string ReservationsCreate = "Reservations.Create";
    public const string ReservationsCancelOwn = "Reservations.CancelOwn";
    public const string ReservationsManageAll = "Reservations.ManageAll";
    public const string UsersManage = "Users.Manage";
    public const string SecurityPolicyManage = "SecurityPolicy.Manage";
    public const string AuditView = "Audit.View";

    public static readonly string[] All =
    [
        RoomsView,
        RoomsManage,
        ReservationsCreate,
        ReservationsCancelOwn,
        ReservationsManageAll,
        UsersManage,
        SecurityPolicyManage,
        AuditView
    ];
}

public static class CustomClaimTypes
{
    public const string SessionId = "salaguard:sid";
    public const string PreAuthUserId = "salaguard:preauth_uid";
}

public static class AuthSchemes
{
    public const string MainCookie = "SalaGuardCookie";
    public const string TwoFactorPreAuth = "SalaGuard2faPreAuth";
}
