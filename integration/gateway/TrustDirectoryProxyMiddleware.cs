using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;

namespace ApiGateway.Middleware;

// Dedicated service surface. The service credential never authenticates normal Ocelot routes.
public sealed class TrustDirectoryProxyMiddleware(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext context, IConfiguration configuration, IHostEnvironment environment,
        IHttpClientFactory clients)
    {
        if (!context.Request.Path.StartsWithSegments("/internal/trust/acteurs")) { await next(context); return; }
        context.Response.Headers.CacheControl = "no-store";
        if (!configuration.GetValue<bool>("TrustDirectory:Enabled")) { context.Response.StatusCode = 404; return; }
        if (!context.Request.IsHttps && !(environment.IsDevelopment() && configuration.GetValue<bool>("TrustDirectory:AllowHttpInDevelopment")))
        { context.Response.StatusCode = 403; return; }
        var secret = configuration["TrustDirectory:ServiceToken"];
        if (secret is null || secret.Length < 32) { context.Response.StatusCode = 503; return; }
        var header = context.Request.Headers.Authorization.ToString();
        if (!AuthenticationHeaderValue.TryParse(header, out var authorization) || authorization.Scheme != "Service" ||
            authorization.Parameter is null || !CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(Encoding.UTF8.GetBytes(authorization.Parameter)), SHA256.HashData(Encoding.UTF8.GetBytes(secret))))
        { context.Response.StatusCode = 401; return; }
        if (!HttpMethods.IsGet(context.Request.Method)) { context.Response.StatusCode = 405; return; }
        string downstream;
        var path = context.Request.Path.Value;
        if (path == "/internal/trust/acteurs/utilisateurs")
        {
            var page = context.Request.Query["pageNumber"].ToString();
            var size = context.Request.Query["pageSize"].ToString();
            if (page.Length == 0) page = "1";
            if (size.Length == 0) size = "200";
            if (!int.TryParse(page, out var number) || number < 1 || number > 100 ||
                !int.TryParse(size, out var count) || count < 1 || count > 200 ||
                context.Request.Query.Keys.Any(k => k is not ("pageNumber" or "pageSize")))
            { context.Response.StatusCode = 400; return; }
            downstream = "api/v1/utilisateurs?pageNumber=" + number + "&pageSize=" + count;
        }
        else if (path is not null && path.StartsWith("/internal/trust/acteurs/acteurs/", StringComparison.Ordinal) &&
                 Guid.TryParse(path["/internal/trust/acteurs/acteurs/".Length..], out var actorId) && actorId != Guid.Empty &&
                 context.Request.Query.Count == 0)
            downstream = "api/v1/acteurs/" + actorId;
        else { context.Response.StatusCode = 404; return; }
        if (!Uri.TryCreate(configuration["TrustDirectory:ActorsBaseUrl"], UriKind.Absolute, out var server) ||
            server.UserInfo.Length != 0 || server.Query.Length != 0 || server.Fragment.Length != 0 ||
            (server.Scheme != "https" && !(server.Scheme == "http" && environment.IsDevelopment() &&
                configuration.GetValue<bool>("TrustDirectory:AllowHttpInDevelopment"))))
        { context.Response.StatusCode = 503; return; }
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(server.AbsoluteUri.TrimEnd('/') + "/" + downstream));
            // No incoming Authorization or identity headers are forwarded to the downstream service.
            using var response = await clients.CreateClient("TrustDirectory").SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode == System.Net.HttpStatusCode.NotFound) { context.Response.StatusCode = 404; return; }
            if (!response.IsSuccessStatusCode) { context.Response.StatusCode = 502; return; }
            using var input = await response.Content.ReadAsStreamAsync(timeout.Token);
            using var output = new MemoryStream();
            var buffer = new byte[8192];
            int read;
            while ((read = await input.ReadAsync(buffer, timeout.Token)) != 0)
            {
                if (output.Length + read > 2 * 1024 * 1024) { context.Response.StatusCode = 502; return; }
                output.Write(buffer, 0, read);
            }
            context.Response.ContentType = "application/json";
            await context.Response.Body.WriteAsync(output.ToArray(), context.RequestAborted);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException || (ex is OperationCanceledException && !context.RequestAborted.IsCancellationRequested))
        { context.Response.StatusCode = 503; }
    }
}
