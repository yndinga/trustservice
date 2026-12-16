using System.Security.Claims;

namespace ApiGateway.Middleware;

public sealed class AuthenticatedUserHeadersMiddleware
{
    private static readonly string[] ForwardedIdentityHeaders =
    [
        "X-User-Code",
        "X-User-Name",
        "X-User-Roles",
        "X-User-Permissions",
        "X-Organisation-Code",
        "X-Organisation-Name",
        "X-Auth-Method"
    ];

    private readonly RequestDelegate _next;

    public AuthenticatedUserHeadersMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        foreach (var header in ForwardedIdentityHeaders)
        {
            context.Request.Headers.Remove(header);
        }

        if (context.User.Identity?.IsAuthenticated == true)
        {
            var userCode =
                context.User.FindFirstValue("userCode") ??
                context.User.FindFirstValue(ClaimTypes.NameIdentifier) ??
                context.User.FindFirstValue("sub") ??
                context.User.Identity.Name;

            var userName =
                context.User.FindFirstValue(ClaimTypes.Name) ??
                context.User.Identity.Name ??
                userCode;

            var roles = context.User.Claims
                .Where(c => c.Type == ClaimTypes.Role || c.Type == "role")
                .Select(c => c.Value)
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Distinct(StringComparer.OrdinalIgnoreCase);

            var authMethod = context.User.FindFirstValue("authMethod") ?? context.User.FindFirstValue("auth_method") ?? "jwt";
            var permissions = context.User.Claims
                .Where(c => c.Type is "permission" or "permissions")
                .Select(c => c.Value)
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Distinct(StringComparer.OrdinalIgnoreCase);
            var organisationCode = context.User.FindFirstValue("organisationCode");
            var organisationName = context.User.FindFirstValue("organisationName");

            if (!string.IsNullOrWhiteSpace(userCode))
            {
                context.Request.Headers["X-User-Code"] = userCode;
            }

            if (!string.IsNullOrWhiteSpace(userName))
            {
                context.Request.Headers["X-User-Name"] = userName;
            }

            context.Request.Headers["X-User-Roles"] = string.Join(",", roles);
            context.Request.Headers["X-User-Permissions"] = string.Join(",", permissions);
            if (!string.IsNullOrWhiteSpace(organisationCode))
            {
                context.Request.Headers["X-Organisation-Code"] = organisationCode;
            }

            if (!string.IsNullOrWhiteSpace(organisationName))
            {
                context.Request.Headers["X-Organisation-Name"] = organisationName;
            }

            context.Request.Headers["X-Auth-Method"] = authMethod;
        }

        await _next(context);
    }
}
